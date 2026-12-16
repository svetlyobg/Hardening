<#
.SYNOPSIS
  Unified -Review / -SavePlan / -ApplyPlan orchestrator across Registry, Policy, and Modular engines.
  -Review runs read-only Audits, displays one Risk-annotated table of what would change, optionally
  writes plan.json, and on confirmation executes the exact in-memory plan through the same ApplyPlan
  path (including stale-value and rule-changed checks, one shared restore point, and one backup summary).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('Windows10', 'Windows11', 'Server2016', 'Server2019', 'Server2022', 'Server2025')][string]$TargetOS,
    [Parameter(Mandatory)][string]$OsDir,
    [string]$ProfileName,
    [string]$ProfileFile,
    [string]$ExceptionFile,
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [ValidateSet('Audit', 'Account', 'Right')][string[]]$PolicyType = @('Audit', 'Account'),
    [string[]]$RuleType,
    [string[]]$Baseline,
    [ValidateSet('', 'Block', 'Audit', 'Warn')][string]$AsrMode = '',
    [ValidateSet('Member', 'DC')][string]$Role = 'Member',
    [switch]$Review,
    [switch]$NoPrompt,
    [string]$SavePlan,
    [string]$ApplyPlan,
    [string]$ReportDir,
    [ValidateSet('Html', 'Json', 'Cklb')][string[]]$ReportFormat = @('Html', 'Json', 'Cklb'),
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
    $stateLabels = if ($Lang -eq 'bg') {
        @{ DIFF = 'РАЗЛИКА'; SKIPPED = 'ПРОПУСНАТО'; EXCEPTION = 'ИЗКЛЮЧЕНИЕ' }
    } else {
        @{ DIFF = 'DIFF'; SKIPPED = 'SKIPPED'; EXCEPTION = 'EXCEPTION' }
    }
    $riskColors = @{ High = 'Red'; Medium = 'Yellow'; Low = 'Green'; '-' = 'DarkGray' }
    $headers = if ($Lang -eq 'bg') {
        @('Набор', 'ID', 'Тип', 'Ниво', 'Статус', 'Настройка', 'Текуща', 'Желана', 'Риск')
    } else {
        @('Set', 'Id', 'Type', 'Sev', 'State', 'Setting', 'Current', 'Wanted', 'Risk')
    }

    $rows = @(foreach ($it in $Items) {
        $setColVal = if ($it.PSObject.Properties.Name -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($it.Set)")) { "$($it.Set)" } else { 'OS' }
        $rawState = if ($it.PSObject.Properties.Name -contains 'State' -and -not [string]::IsNullOrWhiteSpace("$($it.State)")) { "$($it.State)" } else { 'DIFF' }
        $dispState = if ($stateLabels.ContainsKey($rawState)) { $stateLabels[$rawState] } else { $rawState }
        [pscustomobject]@{
            Set      = $setColVal
            Id       = "$($it.Id)"
            Type     = "$($it.Type)"
            Sev      = "$($it.Severity)"
            State    = $dispState
            RawState = $rawState
            Setting  = "$($it.Setting)"
            Current  = if ($null -eq $it.DisplayCurrent -or "$($it.DisplayCurrent)" -eq '') { if ($it.ExpectedCurrentKind -eq 'Absent') { '<Absent>' } else { '' } } else { "$($it.DisplayCurrent)" }
            Wanted   = "$($it.Wanted)"
            Risk     = if ($riskLabels.ContainsKey("$($it.Risk)")) { $riskLabels["$($it.Risk)"] } else { "$($it.Risk)" }
            RawRisk  = "$($it.Risk)"
        }
    })

    $wSetLbl = ($headers[0].Length, (($rows | ForEach-Object { $_.Set.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wId     = ($headers[1].Length, (($rows | ForEach-Object { $_.Id.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wType   = ($headers[2].Length, (($rows | ForEach-Object { $_.Type.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wSev    = ($headers[3].Length, (($rows | ForEach-Object { $_.Sev.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wState  = ($headers[4].Length, (($rows | ForEach-Object { $_.State.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wSet    = ($headers[5].Length, (($rows | ForEach-Object { $_.Setting.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wCur    = ($headers[6].Length, (($rows | ForEach-Object { $_.Current.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wWant   = ($headers[7].Length, (($rows | ForEach-Object { $_.Wanted.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
    $wRisk   = ($headers[8].Length, (($rows | ForEach-Object { $_.Risk.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum

    Write-Host ''
    Write-Host ("{0,-$wSetLbl} {1,-$wId} {2,-$wType} {3,-$wSev} {4,-$wState} {5,-$wSet} {6,-$wCur} {7,-$wWant} {8,-$wRisk}" -f $headers[0], $headers[1], $headers[2], $headers[3], $headers[4], $headers[5], $headers[6], $headers[7], $headers[8])
    Write-Host ("{0} {1} {2} {3} {4} {5} {6} {7} {8}" -f ('-' * $wSetLbl), ('-' * $wId), ('-' * $wType), ('-' * $wSev), ('-' * $wState), ('-' * $wSet), ('-' * $wCur), ('-' * $wWant), ('-' * $wRisk))
    foreach ($r in $rows) {
        $rColor = if ($riskColors.ContainsKey($r.RawRisk)) { $riskColors[$r.RawRisk] } else { 'White' }
        $stColor = if ($r.RawState -eq 'SKIPPED') { 'Yellow' } elseif ($r.RawState -eq 'EXCEPTION') { 'DarkCyan' } else { 'Cyan' }
        Write-Host ("{0,-$wSetLbl} {1,-$wId} {2,-$wType} {3,-$wSev} " -f $r.Set, $r.Id, $r.Type, $r.Sev) -NoNewline
        Write-Host ("{0,-$wState}" -f $r.State) -NoNewline -ForegroundColor $stColor
        Write-Host (" {0,-$wSet} {1,-$wCur} {2,-$wWant} " -f $r.Setting, $r.Current, $r.Wanted) -NoNewline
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
        [object[]]$Exceptions,
        [switch]$SkipRp,
        [switch]$WhatIfMode,
        [string]$Lang
    )
    $null = Test-HardeningPlanDocument -Plan $Plan -TargetOS $TargetOSName -TargetHostName $env:COMPUTERNAME -Language $Lang

    $availBaselines = @(Get-AvailableBaseline -Language $Lang)
    $skipLbl = if ($Lang -eq 'bg') { 'ПРОПУСНАТО' } else { 'SKIPPED' }

    # 1. Re-check baseline applicability against current environment (Fix #5)
    $appCheck = Test-ApplyPlanBaselineApplicability -PlanItems @($Plan.Items) -AvailableBaselines $availBaselines -Environment $EnvInfo -Language $Lang
    foreach ($sk in @($appCheck.SkippedItems)) {
        Write-Host ("[{0}] {1} ({2}): {3}" -f $skipLbl, $sk.Item.Id, $sk.Set, $sk.Reason) -ForegroundColor Yellow
    }
    $items = @($appCheck.ActiveItems)

    # 1b. Skip plan items that are now covered by an active exception
    $exList = @($Exceptions | Where-Object { $null -ne $_ })
    if ($exList.Count -gt 0 -and $items.Count -gt 0) {
        $nonWaived = [System.Collections.Generic.List[object]]::new()
        foreach ($it in $items) {
            $activeEx = Resolve-RuleException -Rule $it -Exceptions $exList
            if ($null -ne $activeEx) {
                $exDetail = Format-RuleExceptionReason -Exception $activeEx -Language $Lang
                $exReason = if ($Lang -eq 'bg') { "активно изключение ($exDetail)" } else { "exception active ($exDetail)" }
                Write-Host ("[{0}] {1}: {2}" -f $skipLbl, $it.Id, $exReason) -ForegroundColor Yellow
                continue
            }
            $nonWaived.Add($it)
        }
        $items = @($nonWaived)
    }

    # 2. Skip old-plan modular ASR items if the plan also manages them via an applicable Defender baseline (Fix #1)
    $planAsrMode = if ($Plan.PSObject.Properties.Name -contains 'AsrMode' -and -not [string]::IsNullOrWhiteSpace("$($Plan.AsrMode)")) { "$($Plan.AsrMode)" } else { '' }
    $hasDefenderInPlan = (@($items | Where-Object { $_.Engine -eq 'Registry' -and "$($_.Set)" -ieq 'Defender' }).Count -gt 0) -or
                         ($Plan.PSObject.Properties.Name -contains 'Baselines' -and @($Plan.Baselines | Where-Object { "$_" -ieq 'Defender' }).Count -gt 0)
    if ($hasDefenderInPlan) {
        $defBaseline = @($availBaselines | Where-Object { $_.Name -ieq 'Defender' } | Select-Object -First 1)
        if ($defBaseline.Count -gt 0) {
            $defApp = Test-BaselineApplicability -Detect $defBaseline[0].Detect -Environment $EnvInfo -Language $Lang
            if ($defApp.Applicable) {
                $managedGuids = Get-BaselineManagedAsrGuid -Baselines $defBaseline
                $filteredItems = [System.Collections.Generic.List[object]]::new()
                foreach ($it in $items) {
                    if ($it.Engine -eq 'Modular') {
                        $asrDup = Test-ModularAsrManagedByBaseline -Item $it -ManagedAsrGuids $managedGuids -AsrMode $planAsrMode -Language $Lang
                        if ($asrDup.IsManaged) {
                            Write-Host ("[{0}] {1}: {2}" -f $skipLbl, $it.Id, $asrDup.Reason) -ForegroundColor Yellow
                            continue
                        }
                    }
                    $filteredItems.Add($it)
                }
                $items = @($filteredItems)
            }
        }
    }

    # 3. Single upfront elevation check before running ANY engine or WhatIf (Fix #4)
    $null = Test-ApplyPlanElevationRequirement -Items $items -IsAdmin (Test-IsAdmin) -WhatIfMode:$WhatIfMode -Language $Lang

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
        $osRegFiles = @('stig-settings.csv', 'custom-settings.csv' | ForEach-Object { Join-Path $TargetOsDir $_ } | Where-Object { Test-Path -LiteralPath $_ })
        $regSets = @(@{ Set = 'OS'; Files = $osRegFiles })

        $availBaselines = @(Get-AvailableBaseline -Language $Lang)
        $neededSets = @($regItems | ForEach-Object {
            if ($_.PSObject.Properties.Name -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($_.Set)")) { "$($_.Set)" } else { 'OS' }
        } | Where-Object { $_ -ine 'OS' } | Select-Object -Unique | Sort-Object)
        foreach ($setName in $neededSets) {
            $bMatch = $availBaselines | Where-Object { $_.Name -ieq $setName } | Select-Object -First 1
            if ($null -ne $bMatch -and $bMatch.CsvFiles.Count -gt 0) {
                $regSets += @{ Set = $bMatch.Name; Files = $bMatch.CsvFiles }
            }
        }

        $planAsrMode = if ($Plan.PSObject.Properties.Name -contains 'AsrMode' -and -not [string]::IsNullOrWhiteSpace("$($Plan.AsrMode)")) { "$($Plan.AsrMode)" } else { '' }
        $regSplat = @{
            SettingsSets     = $regSets
            Mode             = 'Apply'
            AsrMode          = $planAsrMode
            IncludeId        = @($regItems | ForEach-Object { "$($_.Id)" })
            PlanItems        = $regItems
            SkipRestorePoint = $true
            PassThru         = $true
            Language         = $Lang
        }
        if ($exList.Count -gt 0) { $regSplat.Exceptions = $exList }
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
        if ($exList.Count -gt 0) { $polSplat.Exceptions = $exList }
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
        $modFiles = [System.Collections.Generic.List[string]]::new()
        $osModCsv = Join-Path $TargetOsDir 'modular-settings.csv'
        if (Test-Path -LiteralPath $osModCsv) { $modFiles.Add($osModCsv) }
        foreach ($ab in @($availBaselines)) {
            if ($ab.PSObject.Properties.Name -contains 'ModularFile' -and $ab.ModularFile -and (Test-Path -LiteralPath $ab.ModularFile)) {
                $modFiles.Add($ab.ModularFile)
            }
        }
        $modTypes = @($modItems | ForEach-Object { "$($_.Type)" } | Select-Object -Unique)
        $modSplat = @{
            RulesFile        = @($modFiles)
            Mode             = 'Apply'
            RuleType         = $modTypes
            IncludeId        = @($modItems | ForEach-Object { "$($_.Id)" })
            PlanItems        = $modItems
            SkipRestorePoint = $true
            PassThru         = $true
            Language         = $Lang
        }
        if ($exList.Count -gt 0) { $modSplat.Exceptions = $exList }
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

$resolvedExFile = Resolve-HardeningExceptionFile -ExceptionFile $ExceptionFile -DefaultDir $OsDir -Language $Language
$loadedExceptions = @()
if ($resolvedExFile) {
    $loadedExceptions = @(Import-HardeningException -Path $resolvedExFile -Language $Language)
    Write-ExpiredRuleExceptionWarning -Exceptions $loadedExceptions -Language $Language
}

# ---------- -ApplyPlan ----------
if ($ApplyPlan) {
    if (-not (Test-Path -LiteralPath $ApplyPlan)) {
        throw ($msg.PlanNotFound -f $ApplyPlan)
    }
    $planObj = Get-Content -LiteralPath $ApplyPlan -Raw -Encoding UTF8 | ConvertFrom-Json
    Invoke-PlanExecution -Plan $planObj -TargetOSName $TargetOS -TargetOsDir $OsDir -EnvInfo $envInfo -Exceptions $loadedExceptions -SkipRp:$SkipRestorePoint -WhatIfMode:$WhatIfPreference -Lang $Language
    return
}

# ---------- -Review ----------
$profPath = if ($ProfileFile) { $ProfileFile } else { Join-Path $PSScriptRoot 'profiles.psd1' }
$profCfg = Import-HardeningProfileConfig -Path $profPath -Language $Language

$planItems = [System.Collections.Generic.List[object]]::new()
$displayItems = [System.Collections.Generic.List[object]]::new()
$allAuditRows = [System.Collections.Generic.List[object]]::new()
$needsReviewFiles = [System.Collections.Generic.List[object]]::new()
foreach ($nrName in @('stig-needs-review.csv', 'policy-needs-review.csv')) {
    $nrPath = Join-Path $OsDir $nrName
    if (Test-Path -LiteralPath $nrPath) { $needsReviewFiles.Add([pscustomobject]@{ Set = 'OS'; Path = $nrPath }) }
}

# 1. Registry Audit (OS + requested applicable baselines)
$osRegFiles = @('stig-settings.csv', 'custom-settings.csv' | ForEach-Object { Join-Path $OsDir $_ } | Where-Object { Test-Path -LiteralPath $_ })
$regSets = @()
if ($osRegFiles.Count -gt 0) {
    $regSets += @{ Set = 'OS'; Files = $osRegFiles }
}

$resolvedBaselines = [pscustomobject]@{ Applicable = @(); Inapplicable = @() }
if ($Baseline -and $Baseline.Count -gt 0) {
    $availBaselines = @(Get-AvailableBaseline -Language $Language)
    $resolvedBaselines = Resolve-RequestedBaseline -Requested $Baseline -Available $availBaselines -Environment $envInfo -Language $Language
    foreach ($ib in @($resolvedBaselines.Inapplicable)) {
        $naLbl = if ($Language -eq 'bg') { 'НЕПРИЛОЖИМО' } else { 'NOT_APPLICABLE' }
        Write-Host ("[{0}] {1}: {2}" -f $naLbl, $ib.Name, $ib.Reason) -ForegroundColor DarkGray
    }
    foreach ($ab in @($resolvedBaselines.Applicable)) {
        if ($ab.CsvFiles.Count -gt 0) {
            $regSets += @{ Set = $ab.Name; Files = $ab.CsvFiles }
        }
        $bNr = Join-Path $ab.Folder 'stig-needs-review.csv'
        if (Test-Path -LiteralPath $bNr) { $needsReviewFiles.Add([pscustomobject]@{ Set = $ab.Name; Path = $bNr }) }
    }
}

if ($regSets.Count -gt 0) {
    $regSplat = @{ SettingsSets = $regSets; Mode = 'Audit'; AsrMode = $AsrMode; Quiet = $true; PassThru = $true; Language = $Language }
    if ($Severity) { $regSplat.Severity = $Severity }
    if ($loadedExceptions.Count -gt 0) { $regSplat.Exceptions = $loadedExceptions }
    $regAudit = & (Join-Path $PSScriptRoot 'Invoke-RegistryHardening.ps1') @regSplat
    foreach ($rAll in @($regAudit.Rows)) { $allAuditRows.Add($rAll) }
    foreach ($row in @($regAudit.Rows | Where-Object { $_.State -eq 'DIFF' })) {
        $risk = Get-RuleRiskLevel -Rule $row.Rule -Engine 'Registry' -Config $profCfg
        $rowSet = if ($row.PSObject.Properties.Name -contains 'Set' -and $row.Set) { "$($row.Set)" } else { 'OS' }
        $rowStigId = if ($null -ne $row.Rule -and $row.Rule.PSObject.Properties.Name -contains 'StigId' -and $row.Rule.StigId) { "$($row.Rule.StigId)" } else { '' }
        $displayWanted = if ($row.PSObject.Properties.Name -contains 'AsrNote' -and -not [string]::IsNullOrWhiteSpace("$($row.AsrNote)")) {
            "$($row.Wanted) - $($row.AsrNote)"
        } else {
            "$($row.Wanted)"
        }
        $planItem = [ordered]@{
            Engine              = 'Registry'
            Type                = 'Registry'
            Set                 = $rowSet
            Id                  = $row.Id
            Severity            = $row.Severity
            Setting             = $row.Setting
            ExpectedCurrent     = $row.CanonicalCurrent
            ExpectedCurrentKind = $row.CanonicalKind
            Wanted              = $row.Wanted
            Risk                = $risk
        }
        if ($rowStigId) { $planItem.StigId = $rowStigId }
        $planItems.Add($planItem)
        $displayItems.Add([pscustomobject]@{
            Set                 = $rowSet
            Id                  = $row.Id
            Type                = 'Registry'
            Severity            = $row.Severity
            State               = 'DIFF'
            Setting             = $row.Setting
            DisplayCurrent      = $row.DisplayCurrent
            ExpectedCurrentKind = $row.CanonicalKind
            Wanted              = $displayWanted
            Risk                = $risk
        })
    }
    foreach ($row in @($regAudit.Rows | Where-Object { $_.State -eq 'EXCEPTION' })) {
        $rowSet = if ($row.PSObject.Properties.Name -contains 'Set' -and $row.Set) { "$($row.Set)" } else { 'OS' }
        $displayItems.Add([pscustomobject]@{
            Set                 = $rowSet
            Id                  = $row.Id
            Type                = 'Registry'
            Severity            = $row.Severity
            State               = 'EXCEPTION'
            Setting             = $row.Setting
            DisplayCurrent      = $row.DisplayCurrent
            ExpectedCurrentKind = $row.CanonicalKind
            Wanted              = $row.Reason
            Risk                = '-'
        })
    }
}

# 2. Policy Audit (requires elevation)
$polCsv = Join-Path $OsDir 'policy-settings.csv'
if (Test-Path -LiteralPath $polCsv) {
    if (Test-IsAdmin) {
        $polSplat = @{ PolicyFile = $polCsv; Mode = 'Audit'; Type = $PolicyType; Role = $Role; Quiet = $true; PassThru = $true; Language = $Language }
        if ($Severity) { $polSplat.Severity = $Severity }
        if ($loadedExceptions.Count -gt 0) { $polSplat.Exceptions = $loadedExceptions }
        $polAudit = & (Join-Path $PSScriptRoot 'Invoke-PolicyHardening.ps1') @polSplat
        foreach ($pAll in @($polAudit.Rows)) { $allAuditRows.Add($pAll) }
        foreach ($row in @($polAudit.Rows | Where-Object { $_.State -eq 'DIFF' })) {
            $risk = Get-RuleRiskLevel -Rule $row.Rule -Engine 'Policy' -Config $profCfg
            $rowStigId = if ($null -ne $row.Rule -and $row.Rule.PSObject.Properties.Name -contains 'StigId' -and $row.Rule.StigId) { "$($row.Rule.StigId)" } else { '' }
            $planItem = [ordered]@{
                Engine          = 'Policy'
                Type            = $row.Type
                Set             = 'OS'
                Id              = $row.Id
                Severity        = $row.Severity
                Setting         = $row.Setting
                ExpectedCurrent = $row.CanonicalCurrent
                Wanted          = $row.Wanted
                Risk            = $risk
            }
            if ($rowStigId) { $planItem.StigId = $rowStigId }
            $planItems.Add($planItem)
            $displayItems.Add([pscustomobject]@{
                Set                 = 'OS'
                Id                  = $row.Id
                Type                = $row.Type
                Severity            = $row.Severity
                State               = 'DIFF'
                Setting             = $row.Setting
                DisplayCurrent      = $row.DisplayCurrent
                ExpectedCurrentKind = $null
                Wanted              = $row.Wanted
                Risk                = $risk
            })
        }
        foreach ($row in @($polAudit.Rows | Where-Object { $_.State -eq 'EXCEPTION' })) {
            $displayItems.Add([pscustomobject]@{
                Set                 = 'OS'
                Id                  = $row.Id
                Type                = $row.Type
                Severity            = $row.Severity
                State               = 'EXCEPTION'
                Setting             = $row.Setting
                DisplayCurrent      = $row.DisplayCurrent
                ExpectedCurrentKind = $null
                Wanted              = $row.Reason
                Risk                = '-'
            })
        }
    } else {
        Write-Warning $msg.PolicySkippedWarn
    }
}

# 3. Modular Audit (exclude audit-only providers like SecurityState/Script from the change plan)
$modFiles = [System.Collections.Generic.List[string]]::new()
$modCsv = Join-Path $OsDir 'modular-settings.csv'
if (Test-Path -LiteralPath $modCsv) { $modFiles.Add($modCsv) }
foreach ($ab in @($resolvedBaselines.Applicable)) {
    if ($ab.PSObject.Properties.Name -contains 'ModularFile' -and $ab.ModularFile -and (Test-Path -LiteralPath $ab.ModularFile)) {
        $modFiles.Add($ab.ModularFile)
    }
}
if ($modFiles.Count -gt 0) {
    $modSplat = @{ RulesFile = @($modFiles); Mode = 'Audit'; Quiet = $true; PassThru = $true; Language = $Language }
    if ($Severity) { $modSplat.Severity = $Severity }
    if ($RuleType) { $modSplat.RuleType = $RuleType }
    if ($ProfileName -and -not $RuleType) { $modSplat.Profile = $ProfileName; if ($ProfileFile) { $modSplat.ProfileFile = $ProfileFile } }
    if ($loadedExceptions.Count -gt 0) { $modSplat.Exceptions = $loadedExceptions }
    $modAudit = & (Join-Path $PSScriptRoot 'Invoke-ModularHardening.ps1') @modSplat
    $managedAsrGuids = Get-BaselineManagedAsrGuid -Baselines @($resolvedBaselines.Applicable)
    $needsAdminIds = @($modAudit.Rows | Where-Object {
        $_.State -eq 'NEEDS_ADMIN' -and ($null -eq $_.Rule -or -not (Test-ModularAsrManagedByBaseline -Item $_.Rule -ManagedAsrGuids $managedAsrGuids -AsrMode $AsrMode -Language $Language).IsManaged)
    } | ForEach-Object { "$($_.Id)" } | Select-Object -Unique)
    if ($needsAdminIds.Count -gt 0) {
        Write-Warning (Format-ModularNeedsAdminWarning -Ids $needsAdminIds -Language $Language)
    }
    foreach ($row in @($modAudit.Rows)) {
        $allAuditRows.Add($row)
        if ($null -ne $row.Rule -and $managedAsrGuids.Count -gt 0) {
            $asrDup = Test-ModularAsrManagedByBaseline -Item $row.Rule -ManagedAsrGuids $managedAsrGuids -AsrMode $AsrMode -Language $Language
            if ($asrDup.IsManaged) {
                $displayItems.Add([pscustomobject]@{
                    Set                 = 'OS'
                    Id                  = $row.Id
                    Type                = $row.Type
                    Severity            = $row.Severity
                    State               = 'SKIPPED'
                    Setting             = $row.Setting
                    DisplayCurrent      = $row.DisplayCurrent
                    ExpectedCurrentKind = $null
                    Wanted              = $asrDup.Reason
                    Risk                = '-'
                })
                continue
            }
        }
        if ($row.State -eq 'EXCEPTION') {
            $displayItems.Add([pscustomobject]@{
                Set                 = 'OS'
                Id                  = $row.Id
                Type                = $row.Type
                Severity            = $row.Severity
                State               = 'EXCEPTION'
                Setting             = $row.Setting
                DisplayCurrent      = $row.DisplayCurrent
                ExpectedCurrentKind = $null
                Wanted              = $row.Reason
                Risk                = '-'
            })
            continue
        }
        if ($row.State -eq 'DIFF' -and $row.SupportsApply) {
            $risk = Get-RuleRiskLevel -Rule $row.Rule -Engine 'Modular' -Config $profCfg
            $rowStigId = if ($null -ne $row.Rule -and $row.Rule.PSObject.Properties.Name -contains 'StigId' -and $row.Rule.StigId) { "$($row.Rule.StigId)" } else { '' }
            $planItem = [ordered]@{
                Engine          = 'Modular'
                Type            = $row.Type
                Set             = 'OS'
                Id              = $row.Id
                Severity        = $row.Severity
                Setting         = $row.Setting
                ExpectedCurrent = $row.CanonicalCurrent
                Wanted          = $row.Wanted
                Risk            = $risk
            }
            if ($rowStigId) { $planItem.StigId = $rowStigId }
            $planItems.Add($planItem)
            $displayItems.Add([pscustomobject]@{
                Set                 = 'OS'
                Id                  = $row.Id
                Type                = $row.Type
                Severity            = $row.Severity
                State               = 'DIFF'
                Setting             = $row.Setting
                DisplayCurrent      = $row.DisplayCurrent
                ExpectedCurrentKind = $null
                Wanted              = $row.Wanted
                Risk                = $risk
            })
        }
    }
}

$planDoc = [pscustomobject]@{
    SchemaVersion = 1
    CreatedAt     = (Get-Date).ToString('o')
    TargetOS      = $TargetOS
    Profile       = $ProfileName
    Baselines     = @($resolvedBaselines.Applicable | ForEach-Object { $_.Name })
    AsrMode       = $AsrMode
    Role          = $Role
    Host          = [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Caption      = $envInfo.Caption
        FullBuild    = $envInfo.FullBuild
        JoinType     = $envInfo.JoinType
    }
    Items         = @($planItems)
}

if ($ReportDir) {
    $repSplat = @{
        Rows             = @($allAuditRows)
        NeedsReviewFiles = @($needsReviewFiles)
        OutDir           = $ReportDir
        Format           = $ReportFormat
        TargetOS         = $TargetOS
        ProfileName      = $ProfileName
        Mode             = 'Audit'
        HostName         = $env:COMPUTERNAME
        Environment      = $envInfo
        Language         = $Language
    }
    & (Join-Path $PSScriptRoot 'Export-HardeningReport.ps1') @repSplat
}

if ($planItems.Count -eq 0 -and $displayItems.Count -eq 0) {
    Write-Host $msg.NothingToChange -ForegroundColor Green
    if ($SavePlan) {
        Save-PlanAtomic -Path $SavePlan -PlanObject $planDoc
        Write-Host ($msg.PlanSaved -f $SavePlan) -ForegroundColor Cyan
    }
    return
}

Write-Host ($msg.ReviewTitle -f $planItems.Count) -ForegroundColor Cyan
Write-ReviewTable -Items @($displayItems) -Lang $Language

$highCnt = @($planItems | Where-Object { $_.Risk -eq 'High' }).Count
$medCnt  = @($planItems | Where-Object { $_.Risk -eq 'Medium' }).Count
$lowCnt  = @($planItems | Where-Object { $_.Risk -eq 'Low' }).Count
Write-Host ($msg.RiskSummary -f $highCnt, $medCnt, $lowCnt) -ForegroundColor Cyan

if ($SavePlan) {
    Save-PlanAtomic -Path $SavePlan -PlanObject $planDoc
    Write-Host ($msg.PlanSaved -f $SavePlan) -ForegroundColor Cyan
}

if ($planItems.Count -eq 0) { return }
if ($NoPrompt) { return }
if ($WhatIfPreference) {
    Write-Host $msg.WhatIfReviewNote -ForegroundColor Yellow
    return
}
if (-not (Test-InteractivePrompt)) {
    Write-Host $msg.NonInteractive -ForegroundColor Yellow
    return
}

$answer = Read-Host ($msg.PromptConfirm -f $planItems.Count)
if ([string]::IsNullOrWhiteSpace($answer) -or $answer.Trim() -notin 'y', 'Y', 'yes', 'YES', 'Yes', 'д', 'Д', 'да', 'ДА', 'Да') {
    Write-Host $msg.Cancelled -ForegroundColor Yellow
    return
}

if (-not (Test-IsAdmin)) {
    throw $msg.NeedAdminApply
}

# Execute the exact in-memory plan through the same ApplyPlan path
Invoke-PlanExecution -Plan $planDoc -TargetOSName $TargetOS -TargetOsDir $OsDir -EnvInfo $envInfo -Exceptions $loadedExceptions -SkipRp:$SkipRestorePoint -WhatIfMode:$WhatIfPreference -Lang $Language
