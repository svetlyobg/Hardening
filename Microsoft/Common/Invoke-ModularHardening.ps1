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
  Providers with OptInOnly = $true (LocalAccount and Script) are excluded by default unless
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
    [Alias('Profile')][string]$HardeningProfile,
    [string]$ProfileFile,
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [string[]]$IncludeId,
    [object[]]$PlanItems,
    [string]$ExceptionFile,
    [object[]]$Exceptions,
    [string]$BackupDir,
    [switch]$SkipRestorePoint,
    [switch]$Quiet,
    [switch]$PassThru,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

# Load environment detection, profile/plan helpers, and all modular providers
. (Join-Path $PSScriptRoot 'Get-SystemEnvironment.ps1')
. (Join-Path $PSScriptRoot 'Get-HardeningProfile.ps1')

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

function Test-ElevationException {
    param($Exception)
    if ($null -eq $Exception) { return $false }
    if ($Exception -is [System.UnauthorizedAccessException]) { return $true }
    if ($Exception -is [System.Runtime.InteropServices.COMException] -and $Exception.Message -match '(?i)elevation|0x800702E4|740') {
        return $true
    }
    if ($Exception.Message -match '(?i)requires elevation|Access is denied|Access denied|Unauthorized|Privilege') {
        return $true
    }
    return $false
}

function Test-RollbackEntryRestored {
    param(
        [Parameter(Mandatory)]$Entry,
        $Current
    )
    $prev = $Entry.PreviousState
    if ($null -eq $prev) { return $true }
    if ($null -eq $Current) { return $false }

    switch ("$($Entry.Provider)") {
        'Service' {
            if (-not $prev.Exists) { return (-not [bool]$Current.Exists) }
            if (-not $Current.Exists) { return $false }
            if ($prev.StartType) {
                $wantStart = ConvertTo-NormalizedServiceStartType "$($prev.StartType)"
                $curStart = ConvertTo-NormalizedServiceStartType "$($Current.StartType)"
                if ($curStart -ine $wantStart) { return $false }
            }
            if ($prev.Status -in 'Running', 'Stopped' -and "$($Current.Status)" -ine "$($prev.Status)") {
                return $false
            }
            return $true
        }
        'Feature' {
            if (-not $prev.Exists) { return (-not [bool]$Current.Exists) }
            if (-not $Current.Exists) { return $false }
            $wasEnabled = ("$($prev.State)" -in 'Enabled', 'Installed')
            $curState = "$($Current.State)".Trim()
            if ($wasEnabled) {
                return ($curState -in 'Enabled', 'Installed', 'EnablePending')
            }
            return ($curState -in 'Disabled', 'DisabledWithPayloadRemoved', 'Available', 'Removed', 'DisablePending')
        }
        'Firewall' {
            if (-not $prev.Exists) { return $true }
            if (-not $Current.Exists) { return $false }
            $hasPrevLocal = ($prev.PSObject.Properties.Name -contains 'LocalValue' -and $null -ne $prev.LocalValue -and "$($prev.LocalValue)" -ne '')
            $hasCurLocal = ($Current.PSObject.Properties.Name -contains 'LocalValue' -and $null -ne $Current.LocalValue -and "$($Current.LocalValue)" -ne '')
            if ($hasPrevLocal -and $hasCurLocal) {
                return ("$($Current.LocalValue)" -ieq "$($prev.LocalValue)")
            }
            return ("$($Current.Value)" -ieq "$($prev.Value)")
        }
        'Defender' {
            if ("$($Entry.Target)" -ieq 'ASR') {
                if (-not $prev.Exists) {
                    return ((-not $Current.Exists) -or (ConvertTo-AsrActionName $Current.Action) -ieq 'Disabled')
                }
                return ((ConvertTo-AsrActionName $Current.Action) -ieq (ConvertTo-AsrActionName $prev.Action))
            }
            if (-not $prev.Exists -or $null -eq $prev.Value) { return $true }
            return ($Current.Exists -and "$($Current.Value)" -ieq "$($prev.Value)")
        }
        'LocalAccount' {
            if (-not $prev.Exists) { return $true }
            if (-not $Current.Exists) { return $false }
            switch ("$($Entry.Property)".Trim()) {
                'Enabled' { return ([bool]$Current.Enabled -eq [bool]$prev.Enabled) }
                'Name'    { return ("$($Current.Name)" -ieq "$($prev.Name)") }
                default   { return $true }
            }
        }
        'IIS' {
            $prevFmt = if ($prev -is [System.Collections.IDictionary] -and $prev.Contains('FormattedValue')) {
                "$($prev['FormattedValue'])"
            } elseif ($prev.PSObject.Properties.Name -contains 'FormattedValue') {
                "$($prev.FormattedValue)"
            } else { $null }
            if ($null -ne $prevFmt) {
                return ((Format-IISCurrentValue -Current $Current) -ieq $prevFmt)
            }
            return $true
        }
        'Exchange' {
            $prevFmt = if ($prev -is [System.Collections.IDictionary] -and $prev.Contains('FormattedValue')) {
                "$($prev['FormattedValue'])"
            } elseif ($prev.PSObject.Properties.Name -contains 'FormattedValue') {
                "$($prev.FormattedValue)"
            } else { $null }
            if ($null -ne $prevFmt) {
                return ((Format-ExchangeCurrentValue -Current $Current) -ieq $prevFmt)
            }
            return $true
        }
        'MySQL' {
            $prevFmt = if ($prev -is [System.Collections.IDictionary] -and $prev.Contains('FormattedValue')) {
                "$($prev['FormattedValue'])"
            } elseif ($prev.PSObject.Properties.Name -contains 'FormattedValue') {
                "$($prev.FormattedValue)"
            } else { $null }
            if ($null -ne $prevFmt) {
                return ((Format-MySQLCurrentValue -Current $Current) -ieq $prevFmt)
            }
            return $true
        }
        'SqlServer' {
            $prevFmt = if ($prev -is [System.Collections.IDictionary] -and $prev.Contains('FormattedValue')) {
                "$($prev['FormattedValue'])"
            } elseif ($prev.PSObject.Properties.Name -contains 'FormattedValue') {
                "$($prev.FormattedValue)"
            } else { $null }
            if ($null -ne $prevFmt) {
                # Compare the configured values: a restored static sp_configure option keeps the
                # Apply value in value_in_use until the SQL Server service restarts.
                return ((Format-SqlServerCurrentValue -Current (Get-SqlServerConfiguredState -Current $Current)) -ieq $prevFmt)
            }
            return $true
        }
        default {
            if ($prev.PSObject.Properties.Name -contains 'Value' -and $Current.PSObject.Properties.Name -contains 'Value') {
                return ("$($Current.Value)" -ieq "$($prev.Value)")
            }
            return $true
        }
    }
}

function Format-ModularCurrentValue {
    param(
        [string]$ProviderName,
        $Current
    )
    if ($null -eq $Current) { return '' }
    if ($Current.PSObject.Properties.Name -contains 'NeedsAdmin' -and [bool]$Current.NeedsAdmin) {
        return ''
    }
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
        'IIS' {
            return (Format-IISCurrentValue -Current $Current)
        }
        'Exchange' {
            return (Format-ExchangeCurrentValue -Current $Current)
        }
        'MySQL' {
            return (Format-MySQLCurrentValue -Current $Current)
        }
        'SqlServer' {
            return (Format-SqlServerCurrentValue -Current $Current)
        }
        default {
            if ($Current.PSObject.Properties.Name -contains 'Value') { return "$($Current.Value)" }
            return "$Current"
        }
    }
}

function Get-ModularPendingRestartReason {
    # Optional provider hook Get-<Type>PendingRestart -Rule -Current -Language: returns a reason when
    # the rule's configured value is compliant but not in use until a service restart; otherwise $null.
    param(
        [Parameter(Mandatory)][string]$ProviderName,
        $Rule,
        $Current,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($ProviderName -eq 'Feature') { return $null }
    $hook = "Get-${ProviderName}PendingRestart"
    if (-not (Get-Command $hook -CommandType Function -ErrorAction SilentlyContinue)) { return $null }
    $r = & $hook -Rule $Rule -Current $Current -Language $Language
    if ([string]::IsNullOrWhiteSpace("$r")) { return $null }
    return "$r"
}

function Resolve-ModularApplyOutcome {
    # State after Apply for providers other than Feature/Firewall-GPO: a value that is written but
    # only takes effect after a service restart is PENDING_REBOOT with the provider's reason, not
    # APPLIED (not yet in effect) or FAILED (the write did succeed).
    param(
        [bool]$OkAfter,
        [bool]$RestartNeeded,
        [string]$RestartReason,
        [string]$PendingReason
    )
    if (-not [string]::IsNullOrWhiteSpace($PendingReason)) {
        return [pscustomobject]@{ State = 'PENDING_REBOOT'; Reason = $PendingReason }
    }
    if ($OkAfter -and $RestartNeeded) {
        return [pscustomobject]@{ State = 'PENDING_REBOOT'; Reason = "$RestartReason" }
    }
    if ($OkAfter) {
        return [pscustomobject]@{ State = 'APPLIED'; Reason = '' }
    }
    return [pscustomobject]@{ State = 'FAILED'; Reason = '' }
}

function Resolve-ModularPlanPrecondition {
    param(
        [bool]$IsPlanRow,
        [bool]$IsApplicable,
        [bool]$NeedsAdmin,
        [bool]$PendingReboot,
        [string]$PendingReason,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if (-not $IsApplicable) {
        if ($IsPlanRow) {
            $r = if ($Language -eq 'bg') { 'Правилото не е приложимо за тази система.' } else { 'Rule is not applicable to this system.' }
            return [pscustomobject]@{ Stop = $true; State = 'SKIPPED'; Reason = $r }
        }
        return [pscustomobject]@{ Stop = $true; State = 'NOT_APPLICABLE'; Reason = '' }
    }
    if ($NeedsAdmin) {
        if ($IsPlanRow) {
            $r = if ($Language -eq 'bg') { 'Правилото изисква администраторски права.' } else { 'Rule requires Administrator privileges.' }
            return [pscustomobject]@{ Stop = $true; State = 'SKIPPED'; Reason = $r }
        }
        return [pscustomobject]@{ Stop = $true; State = 'NEEDS_ADMIN'; Reason = '' }
    }
    if ($PendingReboot) {
        if ($IsPlanRow) {
            $r = if (-not [string]::IsNullOrWhiteSpace($PendingReason)) { $PendingReason }
                 elseif ($Language -eq 'bg') { 'Компонентът изисква рестарт преди промяна.' } else { 'Feature has a pending reboot.' }
            return [pscustomobject]@{ Stop = $true; State = 'SKIPPED'; Reason = $r }
        }
        return [pscustomobject]@{ Stop = $true; State = 'PENDING_REBOOT'; Reason = "$PendingReason" }
    }
    return [pscustomobject]@{ Stop = $false; State = $null; Reason = '' }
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
        RollbackPartial = "Rollback е НЕПЪЛЕН:`n - {0}"
        NotAppliedWarn  = '{0} настройки не бяха приложени — вижте редовете с НЕУСПЕШНО.'
        AuditOnlyNote   = 'Само за одит'
        GpoOverride     = 'Локалната стойност е променена, но е презаписана от GPO (ефективна: {0})'
        RuleChanged     = 'Правилото е променено или премахнато след създаване на плана.'
        CurrentDrift    = 'Текущата стойност се е променила след създаване на плана (план: {0}, сега: {1}).'
    }
} else {
    @{
        NeedAdmin       = 'Run from an elevated (Administrator) PowerShell for Apply/Rollback.'
        NeedRulesFile   = '-RulesFile is required for Audit and Apply.'
        NeedBackupDir   = '-BackupDir containing manifest.json is required for Rollback.'
        Header          = 'OS: {0} (build {1}) | Env: {2} / {3} | Mode: {4} | Types: {5}'
        BackupCreated   = 'Backup manifest: {0}  (undo with -Mode Rollback -BackupDir ...)'
        BackupSaved     = 'Backup saved: {0}  (undo with -Mode Rollback -BackupDir ...)'
        RollbackDone    = 'Rollback completed successfully ({0} item(s)).'
        RollbackPartial = "Rollback INCOMPLETE:`n - {0}"
        NotAppliedWarn  = '{0} setting(s) were not applied - see the FAILED rows.'
        AuditOnlyNote   = 'Audit-only'
        GpoOverride     = 'Local value updated, but overridden by GPO (effective: {0})'
        RuleChanged     = 'Rule changed or removed since plan was created.'
        CurrentDrift    = 'Current value changed since plan was created (plan: {0}, now: {1}).'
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
    $restartNotes = [System.Collections.Generic.List[string]]::new()
    # Shared across entries: lets a provider restore its own backup files once (IIS config snapshot).
    $rbCtx = [pscustomobject]@{
        Language        = $Language
        BackupDir       = (Resolve-Path -LiteralPath $BackupDir).Path
        IisRestoreState = @{}
    }
    foreach ($entry in $entries) {
        $provName = $entry.Provider
        $restoreCmd = "Restore-${provName}State"
        $restoreInfo = Get-Command $restoreCmd -ErrorAction SilentlyContinue
        if (-not $restoreInfo) {
            $failed += "$($entry.Id) ($provName): missing $restoreCmd"
            continue
        }
        try {
            $restoreOut = @(if ($restoreInfo.Parameters.ContainsKey('Context')) {
                & $restoreCmd -Entry $entry -Context $rbCtx -WhatIf:$WhatIfPreference
            } else {
                & $restoreCmd -Entry $entry -WhatIf:$WhatIfPreference
            })
            foreach ($o in $restoreOut) {
                if ($o -is [hashtable] -and $o.ContainsKey('RestartNeeded')) {
                    if ([bool]$o.RestartNeeded -and -not $WhatIfPreference) {
                        $restartNotes.Add(("{0} ({1}/{2}): {3}" -f $entry.Id, $provName, $entry.Target, $o.RestartReason))
                    }
                } else {
                    $o
                }
            }
            if (-not $WhatIfPreference) {
                $getCmd = "Get-${provName}State"
                if (Get-Command $getCmd -ErrorAction SilentlyContinue) {
                    $verifyRule = [pscustomobject]@{
                        Id       = $entry.Id
                        Target   = $entry.Target
                        Property = $entry.Property
                        Value    = $entry.AppliedValue
                    }
                    $curAfter = & $getCmd -Rule $verifyRule
                    if (-not (Test-RollbackEntryRestored -Entry $entry -Current $curAfter)) {
                        $curText = Format-ModularCurrentValue -ProviderName $provName -Current $curAfter
                        $failed += "$($entry.Id) ($provName/$($entry.Target)): verification mismatch (current=$curText)"
                        continue
                    }
                }
                $restored++
            }
        } catch {
            $failed += "$($entry.Id) ($provName/$($entry.Target)): $($_.Exception.Message)"
        }
    }

    foreach ($n in $restartNotes) { Write-Warning $n }
    if ($failed.Count -gt 0) {
        throw ($msg.RollbackPartial -f ($failed -join "`n - "))
    }
    Write-Host ($msg.RollbackDone -f $restored) -ForegroundColor Green
    return
}

# ---------- Audit / Apply ----------
if (-not $RulesFile -or $RulesFile.Count -eq 0) { throw $msg.NeedRulesFile }

if ($HardeningProfile) {
    $profPath = if ($ProfileFile) { $ProfileFile } else { Join-Path $PSScriptRoot 'profiles.psd1' }
    $profCfg = Import-HardeningProfileConfig -Path $profPath -KnownRuleTypes @($script:Providers.Keys) -Language $Language
    $resolvedProf = Resolve-HardeningProfile -Config $profCfg -ProfileName $HardeningProfile `
        -ExplicitSeverity $(if ($PSBoundParameters.ContainsKey('Severity')) { $Severity } else { @() }) `
        -ExplicitRuleType $(if ($PSBoundParameters.ContainsKey('RuleType')) { $RuleType } else { @() }) `
        -Language $Language
    $Severity = $resolvedProf.Severity
    $RuleType = $resolvedProf.RuleType
}
$activeTypes = Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes $RuleType -PresetProfile $HardeningProfile

$envInfo = Get-HardeningEnvironment
if (-not $Quiet) {
    Write-Host ($msg.Header -f $envInfo.Caption, $envInfo.FullBuild, $envInfo.JoinType, $envInfo.Platform, $Mode, ($activeTypes -join ',')) -ForegroundColor Cyan
}

$planById = @{}
if ($PlanItems -and $PlanItems.Count -gt 0) {
    foreach ($pi in $PlanItems) { $planById["$($pi.Id)"] = $pi }
    if (-not $IncludeId -or $IncludeId.Count -eq 0) {
        $IncludeId = @($PlanItems | ForEach-Object { "$($_.Id)" })
    }
}

$rows = @($RulesFile | ForEach-Object { Import-Csv -LiteralPath $_ })
$rows = @($rows | Where-Object { $activeTypes -contains $_.Type })
if ($Severity) {
    $rows = @($rows | Where-Object { $Severity -contains $_.Severity })
}
$rows = Select-FilteredHardeningRow -Rows $rows -IncludeId $IncludeId

$loadedExceptions = @()
if ($Exceptions -and $Exceptions.Count -gt 0) {
    $loadedExceptions = @($Exceptions)
} elseif (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) {
    $loadedExceptions = @(Import-HardeningException -Path $ExceptionFile -Language $Language)
    Write-ExpiredRuleExceptionWarning -Exceptions $loadedExceptions -Language $Language
}

$backupEntries = [System.Collections.Generic.List[object]]::new()
$manifestPath = $null
$manifestDir = $null
$rpAttempted = $false
if ($Mode -eq 'Apply') {
    $manifestDir = Join-Path $PSScriptRoot ('modular-backup-{0:yyyyMMdd-HHmmss}' -f (Get-Date))
    $manifestPath = Join-Path $manifestDir 'manifest.json'
}
$ctx = [pscustomobject]@{
    Language       = $Language
    Environment    = $envInfo
    BackupDir      = $manifestDir
    IisBackupState = @{}
}

$isElevated = Test-Admin
$report = @()
$structured = @()
$seenPlanIds = @{}
foreach ($r in $rows) {
    $provName = $r.Type
    $provInfo = $script:Providers[$provName]
    $settingLabel = if ($r.Property) { "$($r.Target).$($r.Property)" } else { "$($r.Target)" }
    $cur = $null
    $canonCur = $null
    $state = 'DIFF'
    $reason = ''
    $isPlanRow = ($Mode -eq 'Apply' -and $planById.ContainsKey("$($r.Id)"))
    if ($isPlanRow) { $seenPlanIds["$($r.Id)"] = $true }

    try {
        $isApplicable = Test-RuleApplicability -Rule $r -Environment $envInfo
        $preApp = Resolve-ModularPlanPrecondition -IsPlanRow $isPlanRow -IsApplicable $isApplicable -NeedsAdmin $false -PendingReboot $false -Language $Language
        if ($preApp.Stop) {
            $state = $preApp.State
            $reason = $preApp.Reason
            if ($isPlanRow -and $reason) {
                Write-Warning ("{0} ({1}): {2}" -f $r.Id, $settingLabel, $reason)
            }
        } else {
            $getCmd = "Get-${provName}State"
            $testCmd = "Test-${provName}Compliant"
            $cur = & $getCmd -Rule $r
            $canonCur = ConvertTo-CanonicalModularCurrent -ProviderName $provName -Rule $r -Current $cur

            $needsAdmin = ($null -ne $cur -and $cur.PSObject.Properties.Name -contains 'NeedsAdmin' -and [bool]$cur.NeedsAdmin)
            $pendingReason = if ($needsAdmin) { $null } else { Get-ModularPendingRestartReason -ProviderName $provName -Rule $r -Current $cur -Language $Language }
            $pendingReboot = (($provName -eq 'Feature' -and (Test-FeaturePendingReboot -Rule $r -Current $cur)) -or $null -ne $pendingReason)
            $pre = Resolve-ModularPlanPrecondition -IsPlanRow $isPlanRow -IsApplicable $true -NeedsAdmin $needsAdmin -PendingReboot $pendingReboot -PendingReason $pendingReason -Language $Language

            if ($pre.Stop) {
                $state = $pre.State
                $reason = $pre.Reason
                if ($isPlanRow -and $reason) {
                    Write-Warning ("{0} ({1}): {2}" -f $r.Id, $settingLabel, $reason)
                }
            } else {
                $ok = & $testCmd -Rule $r -Current $cur
                $state = if ($ok) { 'OK' } else { 'DIFF' }

                $activeEx = Resolve-RuleException -Rule $r -Exceptions $loadedExceptions
                $exOutcome = Resolve-RuleExceptionState -State $state -Exception $activeEx -Language $Language
                $waivedSkip = [bool]$exOutcome.SkipApply
                if ($waivedSkip) {
                    $state = $exOutcome.State
                    if ($exOutcome.Reason) { $reason = $exOutcome.Reason }
                }

                $planBlocked = $false
                if ($isPlanRow) {
                    $pi = $planById["$($r.Id)"]
                    if ("$($r.Value)" -ine "$($pi.Wanted)") {
                        $state = 'SKIPPED'
                        $reason = $msg.RuleChanged
                        Write-Warning ("{0} ({1}): {2}" -f $r.Id, $settingLabel, $reason)
                        $planBlocked = $true
                    } elseif (-not (Test-PlanItemCurrentMatch -PlanItem $pi -LiveCurrent $canonCur)) {
                        $state = 'SKIPPED'
                        $reason = $msg.CurrentDrift -f "$($pi.ExpectedCurrent)", "$canonCur"
                        Write-Warning ("{0} ({1}): {2}" -f $r.Id, $settingLabel, $reason)
                        $planBlocked = $true
                    }
                }

                if (-not $ok -and -not $planBlocked -and -not $waivedSkip -and $Mode -eq 'Apply' -and $provInfo.SupportsApply) {
                    if (-not $rpAttempted -and -not $SkipRestorePoint) {
                        $rpAttempted = $true
                        $rpDesc = 'Hardening Modular Apply ({0:yyyy-MM-dd HH:mm})' -f (Get-Date)
                        $null = Invoke-HardeningRestorePoint -Description $rpDesc -IsServer $envInfo.IsServer -SkipRestorePoint:$SkipRestorePoint -Language $Language -WhatIf:$WhatIfPreference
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
                        if ($backupEntries.Count -eq 1 -and -not $Quiet) {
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
                        if ($setResult.Reason) { $reason = "$($setResult.Reason)" }
                    } elseif (-not $WhatIfPreference) {
                        $curAfter = & $getCmd -Rule $r
                        $okAfter = & $testCmd -Rule $r -Current $curAfter
                        $cur = $curAfter
                        $canonCur = ConvertTo-CanonicalModularCurrent -ProviderName $provName -Rule $r -Current $cur
                        $restartNeeded = ($setResult -and $setResult.ContainsKey('RestartNeeded') -and [bool]$setResult.RestartNeeded)
                        if ($provName -eq 'Feature' -and ($restartNeeded -or (Test-FeaturePendingReboot -Rule $r -Current $curAfter))) {
                            $state = 'PENDING_REBOOT'
                        } elseif (-not $okAfter -and $provName -eq 'Firewall' -and (Test-FirewallGpoOverride -Rule $r -Current $curAfter)) {
                            $state = 'FAILED'
                            $reason = $msg.GpoOverride -f "$($curAfter.Value)"
                            Write-Warning ("{0} ({1}): {2}" -f $r.Id, $settingLabel, $reason)
                        } else {
                            $restartReason = if ($setResult -and $setResult.ContainsKey('RestartReason')) { "$($setResult.RestartReason)" } else { '' }
                            $pendingAfter = Get-ModularPendingRestartReason -ProviderName $provName -Rule $r -Current $curAfter -Language $Language
                            $outcome = Resolve-ModularApplyOutcome -OkAfter ([bool]$okAfter) -RestartNeeded $restartNeeded -RestartReason $restartReason -PendingReason $pendingAfter
                            $state = $outcome.State
                            if ($outcome.Reason) { $reason = $outcome.Reason }
                        }
                    }
                }
            }
        }
    } catch {
        if ($Mode -eq 'Audit' -and -not $isElevated -and (Test-ElevationException -Exception $_.Exception)) {
            $state = 'NEEDS_ADMIN'
            $reason = ''
        } else {
            $state = 'FAILED'
            $reason = $_.Exception.Message
            Write-Warning ("{0} ({1}): {2}" -f $r.Id, $settingLabel, $reason)
        }
    }

    $dispCur = Format-ModularCurrentValue -ProviderName $provName -Current $cur
    $report += [pscustomobject]@{
        Type    = $provName
        Id      = $r.Id
        Sev     = $r.Severity
        State   = $state
        Setting = $settingLabel
        Current = $dispCur
        Wanted  = if (-not $provInfo.SupportsApply -and $Mode -eq 'Apply') { "$($r.Value) ($($msg.AuditOnlyNote))" } else { "$($r.Value)" }
        Reason  = $reason
    }
    $structured += [pscustomobject]@{
        Engine           = 'Modular'
        Type             = $provName
        Id               = $r.Id
        Severity         = $r.Severity
        State            = $state
        Setting          = $settingLabel
        DisplayCurrent   = $dispCur
        CanonicalCurrent = $canonCur
        CanonicalKind    = $null
        Wanted           = "$($r.Value)"
        SupportsApply    = [bool]$provInfo.SupportsApply
        Reason           = $reason
        Rule             = $r
    }
}

# Report any plan items whose rules were removed from modular-settings.csv
if ($Mode -eq 'Apply' -and $planById.Count -gt 0) {
    foreach ($pi in $PlanItems) {
        if (-not $seenPlanIds.ContainsKey("$($pi.Id)")) {
            Write-Warning ("{0} ({1}): {2}" -f $pi.Id, $pi.Setting, $msg.RuleChanged)
            $report += [pscustomobject]@{ Type = $pi.Type; Id = $pi.Id; Sev = $pi.Severity; State = 'SKIPPED'; Setting = $pi.Setting; Current = ''; Wanted = $pi.Wanted; Reason = $msg.RuleChanged }
            $structured += [pscustomobject]@{
                Engine           = 'Modular'
                Type             = $pi.Type
                Id               = $pi.Id
                Severity         = $pi.Severity
                State            = 'SKIPPED'
                Setting          = $pi.Setting
                DisplayCurrent   = ''
                CanonicalCurrent = $null
                CanonicalKind    = $null
                Wanted           = "$($pi.Wanted)"
                SupportsApply    = $true
                Reason           = $msg.RuleChanged
                Rule             = $null
            }
        }
    }
}

# ---------- bilingual traffic-light table ----------
$stateLabels = if ($Language -eq 'bg') {
    @{
        OK             = 'ОК'
        DIFF           = 'РАЗЛИКА'
        EXCEPTION      = 'ИЗКЛЮЧЕНИЕ'
        APPLIED        = 'ПРИЛОЖЕНО'
        FAILED         = 'НЕУСПЕШНО'
        NOT_APPLICABLE = 'НЕПРИЛОЖИМО'
        SKIPPED        = 'ПРОПУСНАТО'
        NEEDS_ADMIN    = 'НУЖНИ_ПРАВА'
        PENDING_REBOOT = 'ИЗИСКВА_РЕСТАРТ'
    }
} else {
    @{
        OK             = 'OK'
        DIFF           = 'DIFF'
        EXCEPTION      = 'EXCEPTION'
        APPLIED        = 'APPLIED'
        FAILED         = 'FAILED'
        NOT_APPLICABLE = 'NOT_APPLICABLE'
        SKIPPED        = 'SKIPPED'
        NEEDS_ADMIN    = 'NEEDS_ADMIN'
        PENDING_REBOOT = 'PENDING_REBOOT'
    }
}
$typeLabels = if ($Language -eq 'bg') {
    @{ Service = 'Услуга'; Feature = 'Компонент'; Firewall = 'Стена'; Defender = 'Defender'; SecurityState = 'Сигурност'; LocalAccount = 'Акаунт'; Script = 'Скрипт' }
} else {
    @{ Service = 'Service'; Feature = 'Feature'; Firewall = 'Firewall'; Defender = 'Defender'; SecurityState = 'SecurityState'; LocalAccount = 'LocalAccount'; Script = 'Script' }
}
$hasReason = @($report | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Reason) }).Count -gt 0
$headers = if ($Language -eq 'bg') {
    @('Тип', 'ID', 'Ниво', 'Статус', 'Настройка', 'Текуща', 'Желана', 'Причина')
} else {
    @('Type', 'Id', 'Sev', 'State', 'Setting', 'Current', 'Wanted', 'Reason')
}
$stateColorMap = @{
    OK             = 'Green'
    APPLIED        = 'Green'
    DIFF           = 'Yellow'
    EXCEPTION      = 'DarkCyan'
    SKIPPED        = 'Yellow'
    PENDING_REBOOT = 'Yellow'
    FAILED         = 'Red'
    NOT_APPLICABLE = 'DarkGray'
    NEEDS_ADMIN    = 'DarkGray'
}

$displayRows = @(foreach ($row in $report) {
    [pscustomobject]@{
        Type     = if ($typeLabels.ContainsKey($row.Type)) { $typeLabels[$row.Type] } else { $row.Type }
        Id       = "$($row.Id)"
        Sev      = "$($row.Sev)"
        State    = if ($stateLabels.ContainsKey($row.State)) { $stateLabels[$row.State] } else { $row.State }
        RawState = $row.State
        Setting  = "$($row.Setting)"
        Current  = "$($row.Current)"
        Wanted   = "$($row.Wanted)"
        Reason   = "$($row.Reason)"
    }
})

$wType = ($headers[0].Length, (($displayRows | ForEach-Object { $_.Type.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wId   = ($headers[1].Length, (($displayRows | ForEach-Object { $_.Id.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wSev  = ($headers[2].Length, (($displayRows | ForEach-Object { $_.Sev.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wSt   = ($headers[3].Length, (($displayRows | ForEach-Object { $_.State.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wSet  = ($headers[4].Length, (($displayRows | ForEach-Object { $_.Setting.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wCur  = ($headers[5].Length, (($displayRows | ForEach-Object { $_.Current.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wWant = ($headers[6].Length, (($displayRows | ForEach-Object { $_.Wanted.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum
$wReas = ($headers[7].Length, (($displayRows | ForEach-Object { $_.Reason.Length } | Measure-Object -Maximum).Maximum) | Measure-Object -Maximum).Maximum

if (-not $Quiet) {
    Write-Host ''
    if ($hasReason) {
        Write-Host ("{0,-$wType} {1,-$wId} {2,-$wSev} {3,-$wSt} {4,-$wSet} {5,-$wCur} {6,-$wWant} {7,-$wReas}" -f $headers[0], $headers[1], $headers[2], $headers[3], $headers[4], $headers[5], $headers[6], $headers[7])
        Write-Host ("{0} {1} {2} {3} {4} {5} {6} {7}" -f ('-' * $wType), ('-' * $wId), ('-' * $wSev), ('-' * $wSt), ('-' * $wSet), ('-' * $wCur), ('-' * $wWant), ('-' * $wReas))
    } else {
        Write-Host ("{0,-$wType} {1,-$wId} {2,-$wSev} {3,-$wSt} {4,-$wSet} {5,-$wCur} {6,-$wWant}" -f $headers[0], $headers[1], $headers[2], $headers[3], $headers[4], $headers[5], $headers[6])
        Write-Host ("{0} {1} {2} {3} {4} {5} {6}" -f ('-' * $wType), ('-' * $wId), ('-' * $wSev), ('-' * $wSt), ('-' * $wSet), ('-' * $wCur), ('-' * $wWant))
    }
    foreach ($d in $displayRows) {
        $stColor = if ($stateColorMap.ContainsKey($d.RawState)) { $stateColorMap[$d.RawState] } else { 'White' }
        Write-Host ("{0,-$wType} {1,-$wId} {2,-$wSev} " -f $d.Type, $d.Id, $d.Sev) -NoNewline
        Write-Host ("{0,-$wSt}" -f $d.State) -ForegroundColor $stColor -NoNewline
        if ($hasReason) {
            Write-Host (" {0,-$wSet} {1,-$wCur} {2,-$wWant} {3,-$wReas}" -f $d.Setting, $d.Current, $d.Wanted, $d.Reason)
        } else {
            Write-Host (" {0,-$wSet} {1,-$wCur} {2,-$wWant}" -f $d.Setting, $d.Current, $d.Wanted)
        }
    }
    Write-Host ''

    $summaryOrder = @('OK', 'APPLIED', 'DIFF', 'EXCEPTION', 'SKIPPED', 'PENDING_REBOOT', 'FAILED', 'NEEDS_ADMIN', 'NOT_APPLICABLE')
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
}

if ($PassThru) {
    [pscustomobject]@{
        Engine     = 'Modular'
        Rows       = $structured
        BackupPath = if ($backupEntries.Count -gt 0) { $manifestDir } else { $null }
    }
}
