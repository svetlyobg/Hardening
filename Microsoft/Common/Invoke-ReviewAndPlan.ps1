<#
.SYNOPSIS
  Unified -Review / -SavePlan / -ApplyPlan orchestrator across Registry, Policy, and Modular engines.
  -Review runs read-only Audits, displays one Risk-annotated table of what would change, optionally
  writes plan.json, and on confirmation executes the exact in-memory plan through the same ApplyPlan
  path (including stale-value and rule-changed checks, one shared restore point, and one backup summary).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Windows11', 'Server2025')][string]$TargetOS,
    [Parameter(Mandatory)][string]$OsDir,
    [string]$ProfileName,
    [string]$ProfileFile,
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [ValidateSet('Audit', 'Account', 'Right')][string[]]$PolicyType = @('Audit', 'Account'),
    [string[]]$RuleType,
    [ValidateSet('Member', 'DC')][string]$Role = 'Member',
    [switch]$Review,
    [switch]$NoPrompt,
    [string]$SavePlan,
    [string]$ApplyPlan,
    [switch]$SkipRestorePoint,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Get-SystemEnvironment.ps1')
. (Join-Path $PSScriptRoot 'Get-HardeningProfile.ps1')

$msg = if ($Language -eq 'bg') {
    @{
        NeedAdminApply    = 'Стартирайте PowerShell като администратор, за да приложите плана.'
        PolicySkippedWarn = 'Не сте администратор — правилата за политики (auditpol/secedit) са пропуснати в прегледа.'
        NothingToChange   = 'Няма настройки за промяна — системата вече отговаря на избраните правила.'
        ReviewTitle       = 'Преглед на планираните промени ({0} елемента):'
        PlanSaved         = 'Планът е запазен: {0}'
        PlanNotFound      = 'Файлът с план не е намерен: {0}'
        WhatIfReviewNote  = 'Режим -WhatIf: само преглед, не са направени промени.'
        PromptConfirm     = 'Да се приложат ли тези {0} промени? [y/N]'
        Cancelled         = 'Отказано — не са направени промени.'
        NonInteractive    = 'Неинтерактивна сесия — по подразбиране отказ (N). Не са направени промени.'
        RiskSummary       = 'Риск — Висок: {0} | Среден: {1} | Нисък: {2}'
        BackupSummaryHdr  = 'Създадени архиви и команди за връщане (Rollback):'
        NoBackupsCreated  = 'Не бяха създадени архиви (няма приложени промени).'
        ApplyingPlan      = 'Прилагане на план ({0} елемента)...'
    }
} else {
    @{
        NeedAdminApply    = 'Run from an elevated (Administrator) PowerShell to apply the plan.'
        PolicySkippedWarn = 'Not running as Administrator - Policy rules (auditpol/secedit) are omitted from this review.'
        NothingToChange   = 'Nothing to change - system already matches the selected rules.'
        ReviewTitle       = 'Planned changes review ({0} item(s)):'
        PlanSaved         = 'Plan saved: {0}'
        PlanNotFound      = 'Plan file not found: {0}'
        WhatIfReviewNote  = '-WhatIf mode: preview only, no changes were made.'
        PromptConfirm     = 'Apply these {0} change(s)? [y/N]'
        Cancelled         = 'Cancelled - no changes were made.'
        NonInteractive    = 'Non-interactive host detected - defaulting to No. No changes were made.'
        RiskSummary       = 'Risk - High: {0} | Medium: {1} | Low: {2}'
        BackupSummaryHdr  = 'Backups created and exact Rollback commands:'
        NoBackupsCreated  = 'No backups were created (no changes were applied).'
        ApplyingPlan      = 'Applying plan ({0} item(s))...'
    }
}

function Test-IsAdmin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-InteractivePrompt {
    if (-not [Environment]::UserInteractive) { return $false }
    try {
        if ([Console]::IsInputRedirected) { return $false }
    } catch {
        return $false
    }
    return $true
}

function Save-PlanAtomic {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$PlanObject
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $PlanObject | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$Path.tmp" -Encoding UTF8 -Confirm:$false
    Move-Item -LiteralPath "$Path.tmp" -Destination $Path -Force -Confirm:$false
}

function Write-ReviewTable {
    param(
        [object[]]$Items,
        [string]$Lang
    )
    $riskLabels = if ($Lang -eq 'bg') {
        @{ High = 'Висок'; Medium = 'Среден'; Low = 'Нисък' }
    } else {
        @{ High = 'High'; Medium = 'Medium'; Low = 'Low' }
    }
    $riskColors = @{ High = 'Red'; Medium = 'Yellow'; Low = 'Green' }
    $headers = if ($Lang -eq 'bg') {
        @('ID', 'Тип', 'Ниво', 'Настройка', 'Текуща', 'Желана', 'Риск')
    } else {
        @('Id', 'Type', 'Sev', 'Setting', 'Current', 'Wanted', 'Risk')
    }

    $rows = @(foreach ($it in $Items) {
        [pscustomobject]@{
            Id      = "$($it.Id)"
            Type    = "$($it.Type)"
            Sev     = "$($it.Severity)"
            Setting = "$($it.Setting)"
            Current = if ($null -eq $it.DisplayCurrent -or "$($it.DisplayCurrent)" -eq '') { if ($it.ExpectedCurrentKind -eq 'Absent') { '<Absent>' } else { '' } } else { "$($it.DisplayCurrent)" }
            Wanted  = "$($it.Wanted)"
            Risk    = if ($riskLabels.ContainsKey("$($it.Risk)")) { $riskLabels["$($it.Risk)"] } else { "$($it.Risk)" }
            RawRisk = "$($it.Risk)"
        }
    })

    $wId   = ($headers[0].Length, (($rows | ForEach-Object { $_.Id.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wType = ($headers[1].Length, (($rows | ForEach-Object { $_.Type.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wSev  = ($headers[2].Length, (($rows | ForEach-Object { $_.Sev.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wSet  = ($headers[3].Length, (($rows | ForEach-Object { $_.Setting.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wCur  = ($headers[4].Length, (($rows | ForEach-Object { $_.Current.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wWant = ($headers[5].Length, (($rows | ForEach-Object { $_.Wanted.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wRisk = ($headers[6].Length, (($rows | ForEach-Object { $_.Risk.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum

    Write-Host ''
    Write-Host ("{0,-$wId} {1,-$wType} {2,-$wSev} {3,-$wSet} {4,-$wCur} {5,-$wWant} {6,-$wRisk}" -f $headers[0], $headers[1], $headers[2], $headers[3], $headers[4], $headers[5], $headers[6])
    Write-Host ("{0} {1} {2} {3} {4} {5} {6}" -f ('-' * $wId), ('-' * $wType), ('-' * $wSev), ('-' * $wSet), ('-' * $wCur), ('-' * $wWant), ('-' * $wRisk))
    foreach ($r in $rows) {
        $rColor = if ($riskColors.ContainsKey($r.RawRisk)) { $riskColors[$r.RawRisk] } else { 'White' }
        Write-Host ("{0,-$wId} {1,-$wType} {2,-$wSev} {3,-$wSet} {4,-$wCur} {5,-$wWant} " -f $r.Id, $r.Type, $r.Sev, $r.Setting, $r.Current, $r.Wanted) -NoNewline
        Write-Host ("{0,-$wRisk}" -f $r.Risk) -ForegroundColor $rColor
    }
    Write-Host ''
}

function Invoke-PlanExecution {
    param(
        [Parameter(Mandatory)]$Plan,
        [Parameter(Mandatory)][string]$TargetOSName,
        [Parameter(Mandatory)][string]$TargetOsDir,
        [Parameter(Mandatory)]$EnvInfo,
        [switch]$SkipRp,
        [switch]$WhatIfMode,
        [string]$Lang
    )
    $null = Test-HardeningPlanDocument -Plan $Plan -TargetOS $TargetOSName -TargetHostName $env:COMPUTERNAME -Language $Lang

    if (-not $WhatIfMode -and -not (Test-IsAdmin)) {
        throw $msg.NeedAdminApply
    }

    $items = @($Plan.Items)
    if ($items.Count -eq 0) {
        Write-Host $msg.NothingToChange -ForegroundColor Green
        return
    }

    Write-Host ($msg.ApplyingPlan -f $items.Count) -ForegroundColor Cyan

    # Single shared System Restore point (or Server VM snapshot note) for the entire combined Apply
    if (-not $SkipRp) {
        $rpDesc = 'Hardening Combined Apply ({0:yyyy-MM-dd HH:mm})' -f (Get-Date)
        $null = Invoke-HardeningRestorePoint -Description $rpDesc -IsServer $EnvInfo.IsServer -SkipRestorePoint:$SkipRp -Language $Lang -WhatIf:$WhatIfMode
    }

    $backups = @()
    $regItems = @($items | Where-Object { $_.Engine -eq 'Registry' })
    $polItems = @($items | Where-Object { $_.Engine -eq 'Policy' })
    $modItems = @($items | Where-Object { $_.Engine -eq 'Modular' })

    if ($regItems.Count -gt 0) {
        $regFiles = @('stig-settings.csv', 'custom-settings.csv' | ForEach-Object { Join-Path $TargetOsDir $_ } | Where-Object { Test-Path -LiteralPath $_ })
        $regSplat = @{
            SettingsFile     = $regFiles
            Mode             = 'Apply'
            IncludeId        = @($regItems | ForEach-Object { "$($_.Id)" })
            PlanItems        = $regItems
            SkipRestorePoint = $true
            PassThru         = $true
            Language         = $Lang
        }
        if ($WhatIfMode) { $regSplat.WhatIf = $true }
        $regRes = & (Join-Path $PSScriptRoot 'Invoke-RegistryHardening.ps1') @regSplat
        if ($regRes -and $regRes.BackupPath) {
            $backups += [pscustomobject]@{
                Engine  = 'Registry'
                Path    = $regRes.BackupPath
                Command = ".\Run-Hardening.ps1 -Mode Rollback -BackupFile `"$($regRes.BackupPath)`""
            }
        }
    }

    if ($polItems.Count -gt 0) {
        $polRole = if ($Plan.Role) { "$($Plan.Role)" } else { 'Member' }
        $polTypes = @($polItems | ForEach-Object { "$($_.Type)" } | Select-Object -Unique)
        $polSplat = @{
            PolicyFile       = (Join-Path $TargetOsDir 'policy-settings.csv')
            Mode             = 'Apply'
            Type             = $polTypes
            Role             = $polRole
            IncludeId        = @($polItems | ForEach-Object { "$($_.Id)" })
            PlanItems        = $polItems
            SkipRestorePoint = $true
            PassThru         = $true
            Language         = $Lang
        }
        if ($WhatIfMode) { $polSplat.WhatIf = $true }
        $polRes = & (Join-Path $PSScriptRoot 'Invoke-PolicyHardening.ps1') @polSplat
        if ($polRes -and $polRes.BackupPath) {
            $backups += [pscustomobject]@{
                Engine  = 'Policy'
                Path    = $polRes.BackupPath
                Command = ".\Run-Hardening.ps1 -Policy -Mode Rollback -BackupDir `"$($polRes.BackupPath)`""
            }
        }
    }

    if ($modItems.Count -gt 0) {
        $modCsv = Join-Path $TargetOsDir 'modular-settings.csv'
        $modTypes = @($modItems | ForEach-Object { "$($_.Type)" } | Select-Object -Unique)
        $modSplat = @{
            RulesFile        = @($modCsv)
            Mode             = 'Apply'
            RuleType         = $modTypes
            IncludeId        = @($modItems | ForEach-Object { "$($_.Id)" })
            PlanItems        = $modItems
            SkipRestorePoint = $true
            PassThru         = $true
            Language         = $Lang
        }
        if ($WhatIfMode) { $modSplat.WhatIf = $true }
        $modRes = & (Join-Path $PSScriptRoot 'Invoke-ModularHardening.ps1') @modSplat
        if ($modRes -and $modRes.BackupPath) {
            $backups += [pscustomobject]@{
                Engine  = 'Modular'
                Path    = $modRes.BackupPath
                Command = ".\Run-Hardening.ps1 -Modular -Mode Rollback -BackupDir `"$($modRes.BackupPath)`""
            }
        }
    }

    Write-Host ''
    if ($backups.Count -gt 0) {
        Write-Host $msg.BackupSummaryHdr -ForegroundColor Yellow
        foreach ($b in $backups) {
            Write-Host ("  [{0}] {1}" -f $b.Engine, $b.Path) -ForegroundColor Yellow
            Write-Host ("       Rollback: {0}" -f $b.Command) -ForegroundColor Cyan
        }
    } else {
        Write-Host $msg.NoBackupsCreated -ForegroundColor DarkGray
    }
}

if (-not $Review -and -not $ApplyPlan) {
    $errMsg = if ($Language -eq 'bg') { 'Задайте -Review или -ApplyPlan.' } else { 'Specify -Review or -ApplyPlan.' }
    throw $errMsg
}

$envInfo = Get-HardeningEnvironment

# ---------- -ApplyPlan ----------
if ($ApplyPlan) {
    if (-not (Test-Path -LiteralPath $ApplyPlan)) {
        throw ($msg.PlanNotFound -f $ApplyPlan)
    }
    $planObj = Get-Content -LiteralPath $ApplyPlan -Raw -Encoding UTF8 | ConvertFrom-Json
    Invoke-PlanExecution -Plan $planObj -TargetOSName $TargetOS -TargetOsDir $OsDir -EnvInfo $envInfo -SkipRp:$SkipRestorePoint -WhatIfMode:$WhatIfPreference -Lang $Language
    return
}

# ---------- -Review ----------
$profPath = if ($ProfileFile) { $ProfileFile } else { Join-Path $PSScriptRoot 'profiles.psd1' }
$profCfg = Import-HardeningProfileConfig -Path $profPath -Language $Language

$planItems = [System.Collections.Generic.List[object]]::new()
$displayItems = [System.Collections.Generic.List[object]]::new()

# 1. Registry Audit
$regFiles = @('stig-settings.csv', 'custom-settings.csv' | ForEach-Object { Join-Path $OsDir $_ } | Where-Object { Test-Path -LiteralPath $_ })
if ($regFiles.Count -gt 0) {
    $regSplat = @{ SettingsFile = $regFiles; Mode = 'Audit'; Quiet = $true; PassThru = $true; Language = $Language }
    if ($Severity) { $regSplat.Severity = $Severity }
    $regAudit = & (Join-Path $PSScriptRoot 'Invoke-RegistryHardening.ps1') @regSplat
    foreach ($row in @($regAudit.Rows | Where-Object { $_.State -eq 'DIFF' })) {
        $risk = Get-RuleRiskLevel -Rule $row.Rule -Engine 'Registry' -Config $profCfg
        $planItems.Add([ordered]@{
            Engine              = 'Registry'
            Type                = 'Registry'
            Id                  = $row.Id
            Severity            = $row.Severity
            Setting             = $row.Setting
            ExpectedCurrent     = $row.CanonicalCurrent
            ExpectedCurrentKind = $row.CanonicalKind
            Wanted              = $row.Wanted
            Risk                = $risk
        })
        $displayItems.Add([pscustomobject]@{
            Id                  = $row.Id
            Type                = 'Registry'
            Severity            = $row.Severity
            Setting             = $row.Setting
            DisplayCurrent      = $row.DisplayCurrent
            ExpectedCurrentKind = $row.CanonicalKind
            Wanted              = $row.Wanted
            Risk                = $risk
        })
    }
}

# 2. Policy Audit (requires elevation)
$polCsv = Join-Path $OsDir 'policy-settings.csv'
if (Test-Path -LiteralPath $polCsv) {
    if (Test-IsAdmin) {
        $polSplat = @{ PolicyFile = $polCsv; Mode = 'Audit'; Type = $PolicyType; Role = $Role; Quiet = $true; PassThru = $true; Language = $Language }
        if ($Severity) { $polSplat.Severity = $Severity }
        $polAudit = & (Join-Path $PSScriptRoot 'Invoke-PolicyHardening.ps1') @polSplat
        foreach ($row in @($polAudit.Rows | Where-Object { $_.State -eq 'DIFF' })) {
            $risk = Get-RuleRiskLevel -Rule $row.Rule -Engine 'Policy' -Config $profCfg
            $planItems.Add([ordered]@{
                Engine          = 'Policy'
                Type            = $row.Type
                Id              = $row.Id
                Severity        = $row.Severity
                Setting         = $row.Setting
                ExpectedCurrent = $row.CanonicalCurrent
                Wanted          = $row.Wanted
                Risk            = $risk
            })
            $displayItems.Add([pscustomobject]@{
                Id                  = $row.Id
                Type                = $row.Type
                Severity            = $row.Severity
                Setting             = $row.Setting
                DisplayCurrent      = $row.DisplayCurrent
                ExpectedCurrentKind = $null
                Wanted              = $row.Wanted
                Risk                = $risk
            })
        }
    } else {
        Write-Warning $msg.PolicySkippedWarn
    }
}

# 3. Modular Audit (exclude audit-only providers like SecurityState/Script from the change plan)
$modCsv = Join-Path $OsDir 'modular-settings.csv'
if (Test-Path -LiteralPath $modCsv) {
    $modSplat = @{ RulesFile = @($modCsv); Mode = 'Audit'; Quiet = $true; PassThru = $true; Language = $Language }
    if ($Severity) { $modSplat.Severity = $Severity }
    if ($RuleType) { $modSplat.RuleType = $RuleType }
    if ($ProfileName -and -not $RuleType) { $modSplat.Profile = $ProfileName; if ($ProfileFile) { $modSplat.ProfileFile = $ProfileFile } }
    $modAudit = & (Join-Path $PSScriptRoot 'Invoke-ModularHardening.ps1') @modSplat
    $needsAdminIds = @($modAudit.Rows | Where-Object { $_.State -eq 'NEEDS_ADMIN' } | ForEach-Object { "$($_.Id)" } | Select-Object -Unique)
    if ($needsAdminIds.Count -gt 0) {
        Write-Warning (Format-ModularNeedsAdminWarning -Ids $needsAdminIds -Language $Language)
    }
    foreach ($row in @($modAudit.Rows | Where-Object { $_.State -eq 'DIFF' -and $_.SupportsApply })) {
        $risk = Get-RuleRiskLevel -Rule $row.Rule -Engine 'Modular' -Config $profCfg
        $planItems.Add([ordered]@{
            Engine          = 'Modular'
            Type            = $row.Type
            Id              = $row.Id
            Severity        = $row.Severity
            Setting         = $row.Setting
            ExpectedCurrent = $row.CanonicalCurrent
            Wanted          = $row.Wanted
            Risk            = $risk
        })
        $displayItems.Add([pscustomobject]@{
            Id                  = $row.Id
            Type                = $row.Type
            Severity            = $row.Severity
            Setting             = $row.Setting
            DisplayCurrent      = $row.DisplayCurrent
            ExpectedCurrentKind = $null
            Wanted              = $row.Wanted
            Risk                = $risk
        })
    }
}

$planDoc = [pscustomobject]@{
    SchemaVersion = 1
    CreatedAt     = (Get-Date).ToString('o')
    TargetOS      = $TargetOS
    Profile       = $ProfileName
    Role          = $Role
    Host          = [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Caption      = $envInfo.Caption
        FullBuild    = $envInfo.FullBuild
        JoinType     = $envInfo.JoinType
    }
    Items         = @($planItems)
}

if ($displayItems.Count -eq 0) {
    Write-Host $msg.NothingToChange -ForegroundColor Green
    if ($SavePlan) {
        Save-PlanAtomic -Path $SavePlan -PlanObject $planDoc
        Write-Host ($msg.PlanSaved -f $SavePlan) -ForegroundColor Cyan
    }
    return
}

Write-Host ($msg.ReviewTitle -f $displayItems.Count) -ForegroundColor Cyan
Write-ReviewTable -Items @($displayItems) -Lang $Language

$highCnt = @($displayItems | Where-Object { $_.Risk -eq 'High' }).Count
$medCnt  = @($displayItems | Where-Object { $_.Risk -eq 'Medium' }).Count
$lowCnt  = @($displayItems | Where-Object { $_.Risk -eq 'Low' }).Count
Write-Host ($msg.RiskSummary -f $highCnt, $medCnt, $lowCnt) -ForegroundColor Cyan

if ($SavePlan) {
    Save-PlanAtomic -Path $SavePlan -PlanObject $planDoc
    Write-Host ($msg.PlanSaved -f $SavePlan) -ForegroundColor Cyan
}

if ($NoPrompt) { return }
if ($WhatIfPreference) {
    Write-Host $msg.WhatIfReviewNote -ForegroundColor Yellow
    return
}
if (-not (Test-InteractivePrompt)) {
    Write-Host $msg.NonInteractive -ForegroundColor Yellow
    return
}

$answer = Read-Host ($msg.PromptConfirm -f $displayItems.Count)
if ([string]::IsNullOrWhiteSpace($answer) -or $answer.Trim() -notin 'y', 'Y', 'yes', 'YES', 'Yes', 'д', 'Д', 'да', 'ДА', 'Да') {
    Write-Host $msg.Cancelled -ForegroundColor Yellow
    return
}

if (-not (Test-IsAdmin)) {
    throw $msg.NeedAdminApply
}

# Execute the exact in-memory plan through the same ApplyPlan path
Invoke-PlanExecution -Plan $planDoc -TargetOSName $TargetOS -TargetOsDir $OsDir -EnvInfo $envInfo -SkipRp:$SkipRestorePoint -WhatIfMode:$WhatIfPreference -Lang $Language
