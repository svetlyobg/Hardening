<#
.SYNOPSIS
  Modular, data-driven Windows hardening engine. Discovers rule providers under
  Microsoft/Common/Providers/*.ps1 (Get/Test/Set/Restore) so new rule types can be
  added without changing the core orchestrator.
.PARAMETER RulesFile
  One or more CSV files with columns:
  Type,Id,Severity,AppliesTo,Target,Property,Op,Value,Description[,StigId]
.PARAMETER Mode
  Audit (default, read-only) | Apply | Rollback (requires -BackupDir)
.PARAMETER RuleType
  Filter by provider name (e.g. Service, Feature, Firewall, Defender, SecurityState, LocalAccount, Script).
  Providers with OptInOnly = $true (such as LocalAccount) are excluded by default unless
  explicitly requested via -RuleType or -Profile Maximum.
.PARAMETER HardeningProfile
  Alias: -Profile. Preset filter: Basic (CAT1), Recommended (CAT1,CAT2), Maximum (all + opt-in providers).
.PARAMETER Severity
  Filter by CAT1, CAT2, CAT3 (overrides -Profile).
.PARAMETER BackupDir
  Backup folder containing manifest.json for -Mode Rollback.
.PARAMETER SkipRestorePoint
  Skip attempting to create a Windows System Restore point before Apply.
.PARAMETER Language
  Output language: en (default) or bg.
.EXAMPLE
  .\Invoke-ModularHardening.ps1 -RulesFile .\sample-rules.csv
  .\Invoke-ModularHardening.ps1 -RulesFile .\sample-rules.csv -Language bg
  .\Invoke-ModularHardening.ps1 -RulesFile .\sample-rules.csv -RuleType LocalAccount
  .\Invoke-ModularHardening.ps1 -RulesFile .\sample-rules.csv -Mode Apply -WhatIf
  .\Invoke-ModularHardening.ps1 -Mode Rollback -BackupDir .\modular-backup-20261210-190000
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$RulesFile,
    [ValidateSet('Audit', 'Apply', 'Rollback')][string]$Mode = 'Audit',
    [string[]]$RuleType,
    [Alias('Profile')][ValidateSet('Basic', 'Recommended', 'Maximum')][string]$HardeningProfile,
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [string]$BackupDir,
    [switch]$SkipRestorePoint,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

# Load environment detection + all modular providers
. (Join-Path $PSScriptRoot 'Get-SystemEnvironment.ps1')

$script:Providers = [ordered]@{}
$providersDir = Join-Path $PSScriptRoot 'Providers'
if (Test-Path -LiteralPath $providersDir) {
    foreach ($file in (Get-ChildItem -LiteralPath $providersDir -Filter '*.ps1' | Sort-Object Name)) {
        . $file.FullName
        $baseName = [IO.Path]::GetFileNameWithoutExtension($file.Name)
        $infoCmd = "Get-${baseName}ProviderInfo"
        if (Get-Command $infoCmd -ErrorAction SilentlyContinue) {
            $info = & $infoCmd
            $script:Providers[$info.Name] = $info
        }
    }
}

# ---------- pure helpers (unit-testable) ----------
function Resolve-ActiveRuleType {
    param(
        [hashtable]$Providers,
        [string[]]$RequestedTypes,
        [string]$PresetProfile
    )
    if ($RequestedTypes -and $RequestedTypes.Count -gt 0) {
        $unknown = @($RequestedTypes | Where-Object { -not $Providers.Contains($_) })
        if ($unknown.Count -gt 0) {
            throw ("Unknown RuleType(s): {0}. Available: {1}" -f ($unknown -join ', '), (($Providers.Keys) -join ', '))
        }
        return @($RequestedTypes | Select-Object -Unique)
    }
    if ($PresetProfile -eq 'Maximum') {
        return @($Providers.Keys)
    }
    return @($Providers.Keys | Where-Object { -not $Providers[$_].OptInOnly })
}

function Format-ModularCurrentValue {
    param(
        [string]$ProviderName,
        $Current
    )
    if ($null -eq $Current) { return '' }
    switch ($ProviderName) {
        'Service' {
            if (-not $Current.Exists) { return 'NotInstalled' }
            return "$($Current.StartType):$($Current.Status)"
        }
        'Feature' {
            if (-not $Current.Exists) { return 'NotInstalled' }
            return "$($Current.State)"
        }
        'Defender' {
            if ($Current.PSObject.Properties.Name -contains 'Action') { return "$($Current.Action)" }
            if (-not $Current.Exists) { return 'NotSet' }
            return "$($Current.Value)"
        }
        'SecurityState' {
            if (-not $Current.Available) { return 'Unavailable' }
            return "$($Current.Value)"
        }
        'LocalAccount' {
            if ($Current.PSObject.Properties.Name -contains 'InactiveCount') { return "Inactive=$($Current.InactiveCount)" }
            if (-not $Current.Exists) { return 'NotFound' }
            return "$($Current.Name) (Enabled=$($Current.Enabled))"
        }
        'Script' {
            if ($Current.Error) { return "Error: $($Current.Error)" }
            return "$($Current.Output)"
        }
        default {
            if ($Current.PSObject.Properties.Name -contains 'Value') { return "$($Current.Value)" }
            return "$Current"
        }
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests: stop after loading providers & helpers

$msg = if ($Language -eq 'bg') {
    @{
        NeedAdmin       = 'Стартирайте PowerShell като администратор за Apply/Rollback.'
        NeedRulesFile   = '-RulesFile е задължителен за Audit и Apply.'
        NeedBackupDir   = '-BackupDir с manifest.json е задължителен за Rollback.'
        Header          = 'ОС: {0} (сборка {1}) | Среда: {2} / {3} | Режим: {4} | Типове: {5}'
        RpAction        = 'Създаване на точка за възстановяване (System Restore)'
        RpCreated       = 'Създадена е точка за възстановяване (System Restore): {0}'
        RpFailed        = 'Неуспешно създаване на System Restore точка ({0}). Продължаваме с JSON архива.'
        BackupCreated   = 'Архивен файл: {0}  (връщане с -Mode Rollback -BackupDir ...)'
        BackupSaved     = 'Архивът е запазен: {0}  (връщане с -Mode Rollback -BackupDir ...)'
        RollbackDone    = 'Възстановяването (Rollback) завърши успешно ({0} елемента).'
        RollbackPartial = "Възстановяването (Rollback) е НЕПЪЛНО:`n - {0}"
        NotAppliedWarn  = '{0} настройки не бяха приложени — вижте редовете с НЕУСПЕШНО.'
        AuditOnlyNote   = 'Само за одит'
    }
} else {
    @{
        NeedAdmin       = 'Run from an elevated (Administrator) PowerShell for Apply/Rollback.'
        NeedRulesFile   = '-RulesFile is required for Audit and Apply.'
        NeedBackupDir   = '-BackupDir containing manifest.json is required for Rollback.'
        Header          = 'OS: {0} (build {1}) | Env: {2} / {3} | Mode: {4} | Types: {5}'
        RpAction        = 'Create System Restore point'
        RpCreated       = 'System Restore point created: {0}'
        RpFailed        = 'Could not create System Restore point ({0}). Continuing with JSON backup.'
        BackupCreated   = 'Backup manifest: {0}  (undo with -Mode Rollback -BackupDir ...)'
        BackupSaved     = 'Backup saved: {0}  (undo with -Mode Rollback -BackupDir ...)'
        RollbackDone    = 'Rollback completed successfully ({0} item(s)).'
        RollbackPartial = "Rollback INCOMPLETE:`n - {0}"
        NotAppliedWarn  = '{0} setting(s) were not applied - see the FAILED rows.'
        AuditOnlyNote   = 'Audit-only'
    }
}

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Save-ManifestAtomic {
    param(
        [string]$ManifestPath,
        $ManifestObject
    )
    $ManifestObject | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath "$ManifestPath.tmp" -Encoding UTF8
    Move-Item -LiteralPath "$ManifestPath.tmp" -Destination $ManifestPath -Force
}

if ($Mode -ne 'Audit' -and -not (Test-Admin)) { throw $msg.NeedAdmin }

# ---------- Rollback ----------
if ($Mode -eq 'Rollback') {
    if (-not $BackupDir -or -not (Test-Path -LiteralPath (Join-Path $BackupDir 'manifest.json'))) {
        throw $msg.NeedBackupDir
    }
    $manifestPath = Join-Path $BackupDir 'manifest.json'
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $entries = @($manifest.Entries)
    [array]::Reverse($entries)

    $restored = 0
    $failed = @()
    foreach ($entry in $entries) {
        $provName = $entry.Provider
        $restoreCmd = "Restore-${provName}State"
        if (-not (Get-Command $restoreCmd -ErrorAction SilentlyContinue)) {
            $failed += "$($entry.Id) ($provName): missing $restoreCmd"
            continue
        }
        try {
            & $restoreCmd -Entry $entry -WhatIf:$WhatIfPreference
            if (-not $WhatIfPreference) {
                $restored++
            }
        } catch {
            $failed += "$($entry.Id) ($provName/$($entry.Target)): $($_.Exception.Message)"
        }
    }

    if ($failed.Count -gt 0) {
        throw ($msg.RollbackPartial -f ($failed -join "`n - "))
    }
    Write-Host ($msg.RollbackDone -f $restored) -ForegroundColor Green
    return
}

# ---------- Audit / Apply ----------
if (-not $RulesFile -or $RulesFile.Count -eq 0) { throw $msg.NeedRulesFile }

if ($HardeningProfile -and -not $PSBoundParameters.ContainsKey('Severity')) {
    $Severity = switch ($HardeningProfile) {
        'Basic'       { @('CAT1') }
        'Recommended' { @('CAT1', 'CAT2') }
        'Maximum'     { @('CAT1', 'CAT2', 'CAT3') }
    }
}
$activeTypes = Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes $RuleType -PresetProfile $HardeningProfile

$envInfo = Get-HardeningEnvironment
Write-Host ($msg.Header -f $envInfo.Caption, $envInfo.FullBuild, $envInfo.JoinType, $envInfo.Platform, $Mode, ($activeTypes -join ',')) -ForegroundColor Cyan

$rows = @($RulesFile | ForEach-Object { Import-Csv -LiteralPath $_ })
$rows = @($rows | Where-Object { $activeTypes -contains $_.Type })
if ($Severity) {
    $rows = @($rows | Where-Object { $Severity -contains $_.Severity })
}

$backupEntries = [System.Collections.Generic.List[object]]::new()
$manifestPath = $null
$manifestDir = $null
$rpAttempted = $false
$ctx = [pscustomobject]@{
    Language    = $Language
    Environment = $envInfo
}

if ($Mode -eq 'Apply') {
    $manifestDir = Join-Path $PSScriptRoot ('modular-backup-{0:yyyyMMdd-HHmmss}' -f (Get-Date))
    $manifestPath = Join-Path $manifestDir 'manifest.json'
}

$report = @()
foreach ($r in $rows) {
    $provName = $r.Type
    $provInfo = $script:Providers[$provName]
    $settingLabel = if ($r.Property) { "$($r.Target).$($r.Property)" } else { "$($r.Target)" }

    if (-not (Test-RuleApplicability -Rule $r -Environment $envInfo)) {
        $report += [pscustomobject]@{
            Type    = $provName
            Id      = $r.Id
            Sev     = $r.Severity
            State   = 'NOT_APPLICABLE'
            Setting = $settingLabel
            Current = ''
            Wanted  = $r.Value
        }
        continue
    }

    $getCmd = "Get-${provName}State"
    $testCmd = "Test-${provName}Compliant"
    $cur = & $getCmd -Rule $r
    $ok = & $testCmd -Rule $r -Current $cur
    $state = if ($ok) { 'OK' } else { 'DIFF' }

    if (-not $ok -and $Mode -eq 'Apply' -and $provInfo.SupportsApply) {
        if (-not $rpAttempted -and -not $SkipRestorePoint) {
            $rpAttempted = $true
            if ($PSCmdlet.ShouldProcess('Windows System Restore', $msg.RpAction)) {
                try {
                    $rpDesc = 'Hardening Modular Apply {0:yyyy-MM-dd HH:mm}' -f (Get-Date)
                    $rpRes = Invoke-CimMethod -Namespace 'root\default' -ClassName 'SystemRestore' -MethodName 'CreateRestorePoint' -Arguments @{
                        Description      = $rpDesc
                        RestorePointType = [uint32]0
                        EventType        = [uint32]100
                    } -ErrorAction Stop
                    if ($rpRes.ReturnValue -eq 0) {
                        Write-Host ($msg.RpCreated -f $rpDesc) -ForegroundColor Green
                    } else {
                        Write-Warning ($msg.RpFailed -f ("code {0}" -f $rpRes.ReturnValue))
                    }
                } catch {
                    Write-Warning ($msg.RpFailed -f $_.Exception.Message)
                }
            }
        }

        $backupCmd = "ConvertTo-${provName}BackupEntry"
        $setCmd = "Set-${provName}State"
        $entry = & $backupCmd -Rule $r -Current $cur

        if (-not $WhatIfPreference) {
            if (-not (Test-Path -LiteralPath $manifestDir)) {
                New-Item -ItemType Directory -Force -Path $manifestDir | Out-Null
            }
            $backupEntries.Add($entry)
            Save-ManifestAtomic -ManifestPath $manifestPath -ManifestObject ([ordered]@{
                CreatedAt   = (Get-Date).ToString('o')
                Environment = $envInfo
                Entries     = @($backupEntries)
            })
            if ($backupEntries.Count -eq 1) {
                Write-Host ($msg.BackupCreated -f $manifestPath) -ForegroundColor Yellow
            }
        }

        $setResult = & $setCmd -Rule $r -Current $cur -Context $ctx -WhatIf:$WhatIfPreference
        if ($setResult -and $setResult.Skipped) {
            if (-not $WhatIfPreference -and $backupEntries.Count -gt 0) {
                $backupEntries.RemoveAt($backupEntries.Count - 1)
                Save-ManifestAtomic -ManifestPath $manifestPath -ManifestObject ([ordered]@{
                    CreatedAt   = (Get-Date).ToString('o')
                    Environment = $envInfo
                    Entries     = @($backupEntries)
                })
            }
            $state = 'SKIPPED'
        } elseif (-not $WhatIfPreference) {
            $curAfter = & $getCmd -Rule $r
            $okAfter = & $testCmd -Rule $r -Current $curAfter
            $cur = $curAfter
            $state = if ($okAfter) { 'APPLIED' } else { 'FAILED' }
        }
    }

    $report += [pscustomobject]@{
        Type    = $provName
        Id      = $r.Id
        Sev     = $r.Severity
        State   = $state
        Setting = $settingLabel
        Current = (Format-ModularCurrentValue -ProviderName $provName -Current $cur)
        Wanted  = if (-not $provInfo.SupportsApply -and $Mode -eq 'Apply') { "$($r.Value) ($($msg.AuditOnlyNote))" } else { "$($r.Value)" }
    }
}

# ---------- bilingual traffic-light table ----------
$stateLabels = if ($Language -eq 'bg') {
    @{ OK = 'ОК'; DIFF = 'РАЗЛИКА'; APPLIED = 'ПРИЛОЖЕНО'; FAILED = 'НЕУСПЕШНО'; NOT_APPLICABLE = 'НЕПРИЛОЖИМО'; SKIPPED = 'ПРОПУСНАТО' }
} else {
    @{ OK = 'OK'; DIFF = 'DIFF'; APPLIED = 'APPLIED'; FAILED = 'FAILED'; NOT_APPLICABLE = 'NOT_APPLICABLE'; SKIPPED = 'SKIPPED' }
}
$typeLabels = if ($Language -eq 'bg') {
    @{ Service = 'Услуга'; Feature = 'Компонент'; Firewall = 'Стена'; Defender = 'Defender'; SecurityState = 'Сигурност'; LocalAccount = 'Акаунт'; Script = 'Скрипт' }
} else {
    @{ Service = 'Service'; Feature = 'Feature'; Firewall = 'Firewall'; Defender = 'Defender'; SecurityState = 'SecurityState'; LocalAccount = 'LocalAccount'; Script = 'Script' }
}
$headers = if ($Language -eq 'bg') {
    @('Тип', 'ID', 'Ниво', 'Статус', 'Настройка', 'Текуща', 'Желана')
} else {
    @('Type', 'Id', 'Sev', 'State', 'Setting', 'Current', 'Wanted')
}
$stateColorMap = @{
    OK             = 'Green'
    APPLIED        = 'Green'
    DIFF           = 'Yellow'
    SKIPPED        = 'Yellow'
    FAILED         = 'Red'
    NOT_APPLICABLE = 'DarkGray'
}

$displayRows = @(foreach ($row in $report) {
    [pscustomobject]@{
        Type    = if ($typeLabels.ContainsKey($row.Type)) { $typeLabels[$row.Type] } else { $row.Type }
        Id      = "$($row.Id)"
        Sev     = "$($row.Sev)"
        State   = if ($stateLabels.ContainsKey($row.State)) { $stateLabels[$row.State] } else { $row.State }
        RawState = $row.State
        Setting = "$($row.Setting)"
        Current = "$($row.Current)"
        Wanted  = "$($row.Wanted)"
    }
})

$wType = ($headers[0].Length, (($displayRows | ForEach-Object { $_.Type.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wId   = ($headers[1].Length, (($displayRows | ForEach-Object { $_.Id.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wSev  = ($headers[2].Length, (($displayRows | ForEach-Object { $_.Sev.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wSt   = ($headers[3].Length, (($displayRows | ForEach-Object { $_.State.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wSet  = ($headers[4].Length, (($displayRows | ForEach-Object { $_.Setting.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wCur  = ($headers[5].Length, (($displayRows | ForEach-Object { $_.Current.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wWant = ($headers[6].Length, (($displayRows | ForEach-Object { $_.Wanted.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum

Write-Host ''
Write-Host ("{0,-$wType} {1,-$wId} {2,-$wSev} {3,-$wSt} {4,-$wSet} {5,-$wCur} {6,-$wWant}" -f $headers[0], $headers[1], $headers[2], $headers[3], $headers[4], $headers[5], $headers[6])
Write-Host ("{0} {1} {2} {3} {4} {5} {6}" -f ('-' * $wType), ('-' * $wId), ('-' * $wSev), ('-' * $wSt), ('-' * $wSet), ('-' * $wCur), ('-' * $wWant))
foreach ($d in $displayRows) {
    $stColor = if ($stateColorMap.ContainsKey($d.RawState)) { $stateColorMap[$d.RawState] } else { 'White' }
    Write-Host ("{0,-$wType} {1,-$wId} {2,-$wSev} " -f $d.Type, $d.Id, $d.Sev) -NoNewline
    Write-Host ("{0,-$wSt}" -f $d.State) -ForegroundColor $stColor -NoNewline
    Write-Host (" {0,-$wSet} {1,-$wCur} {2,-$wWant}" -f $d.Setting, $d.Current, $d.Wanted)
}
Write-Host ''

$summaryOrder = @('OK', 'APPLIED', 'DIFF', 'SKIPPED', 'FAILED', 'NOT_APPLICABLE')
$firstPart = $true
foreach ($st in $summaryOrder) {
    $cnt = @($report | Where-Object { $_.State -eq $st }).Count
    if ($cnt -gt 0 -or $st -in 'OK', 'DIFF') {
        if (-not $firstPart) { Write-Host ' | ' -NoNewline }
        $firstPart = $false
        Write-Host ("{0}: {1}" -f $stateLabels[$st], $cnt) -ForegroundColor $stateColorMap[$st] -NoNewline
    }
}
Write-Host ''

if ($Mode -eq 'Apply' -and $backupEntries.Count -gt 0) {
    Write-Host ($msg.BackupSaved -f $manifestDir) -ForegroundColor Yellow
}
$failedCount = @($report | Where-Object { $_.State -eq 'FAILED' }).Count
if ($failedCount -gt 0) {
    Write-Warning ($msg.NotAppliedWarn -f $failedCount)
}
