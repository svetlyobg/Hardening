<#
.SYNOPSIS
  Registry-based hardening engine. Works on Windows Home too (no gpedit/LGPO needed).
.PARAMETER SettingsFile
  CSV with columns: Id,Severity,Path,Name,Type,Value,Description
.PARAMETER Mode
  Audit    (default) only report what differs, changes nothing
  Apply    set the values (saves previous values to a backup file first)
  Rollback restore values from -BackupFile
.PARAMETER Severity
  Limit to CAT1, CAT2 or CAT3 (default: all)
.PARAMETER Language
  Output language: en (default) or bg.
.EXAMPLE
  .\Invoke-RegistryHardening.ps1 -SettingsFile '..\Windows 11\stig-settings.csv'
  .\Invoke-RegistryHardening.ps1 -SettingsFile '..\Windows 11\stig-settings.csv' -Language bg
  .\Invoke-RegistryHardening.ps1 -SettingsFile '..\Windows 11\stig-settings.csv' -Mode Apply -Severity CAT1,CAT2
  .\Invoke-RegistryHardening.ps1 -SettingsFile x.csv -Mode Rollback -BackupFile .\backup-20260101-120000.json
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$SettingsFile,
    [object[]]$SettingsSets,
    [object[]]$InapplicableBaselines,
    [ValidateSet('Audit', 'Apply', 'Rollback')][string]$Mode = 'Audit',
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [ValidateSet('', 'Block', 'Audit', 'Warn')][string]$AsrMode = '',
    [string[]]$IncludeId,
    [object[]]$PlanItems,
    [string]$ExceptionFile,
    [object[]]$Exceptions,
    [string]$BackupFile,
    [switch]$SkipRestorePoint,
    [switch]$Quiet,
    [switch]$PassThru,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Get-HardeningProfile.ps1')
$fwProviderPath = Join-Path $PSScriptRoot 'Providers\Firewall.ps1'
if (Test-Path -LiteralPath $fwProviderPath) {
    . $fwProviderPath
}

# ---------- pure helpers (unit-testable; dot-source guard below) ----------
function Get-RegistrySetLabelFromPath {
    param([string]$FilePath)
    if ($FilePath -match '(?i)[\\/]Baselines[\\/]([^\\/]+)[\\/]') {
        return $Matches[1]
    }
    return 'OS'
}

function Merge-RegistryRuleSet {
    [CmdletBinding()]
    param(
        [object[]]$InputRows,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $byKey = [ordered]@{}
    foreach ($r in @($InputRows)) {
        if ($null -eq $r) { continue }
        $key = "$($r.Path)|$($r.Name)".ToLowerInvariant()
        if (-not $byKey.Contains($key)) {
            $byKey[$key] = $r
        } else {
            $first = $byKey[$key]
            $firstSet = if ($first.PSObject.Properties.Name -contains 'Set' -and $first.Set) { "$($first.Set)" } else { 'OS' }
            $curSet   = if ($r.PSObject.Properties.Name -contains 'Set' -and $r.Set)         { "$($r.Set)" }     else { 'OS' }
            if ("$($first.Value)" -ine "$($r.Value)" -or "$($first.Type)" -ine "$($r.Type)") {
                $warnMsg = if ($Language -eq 'bg') {
                    "Конфликт за '$($r.Path)\$($r.Name)': запазва се $($first.Id) [$firstSet] (стойност '$($first.Value)'), пропуска се $($r.Id) [$curSet] (стойност '$($r.Value)')."
                } else {
                    "Conflict on '$($r.Path)\$($r.Name)': keeping $($first.Id) [$firstSet] (value '$($first.Value)'), skipping $($r.Id) [$curSet] (value '$($r.Value)')."
                }
                Write-Warning $warnMsg
            }
        }
    }
    return @($byKey.Values)
}

function Test-FirewallHighRiskRegistryRule {
    param([Parameter(Mandatory)]$Rule)
    $setLabel = if ($Rule.PSObject.Properties.Name -contains 'Set') { "$($Rule.Set)" } else { '' }
    $path = if ($Rule.PSObject.Properties.Name -contains 'Path') { "$($Rule.Path)" } else { '' }
    $name = if ($Rule.PSObject.Properties.Name -contains 'Name') { "$($Rule.Name)".Trim() } else { '' }
    $val  = if ($Rule.PSObject.Properties.Name -contains 'Value') { "$($Rule.Value)".Trim() } else { '' }

    if ($setLabel -ine 'Firewall' -and $path -notmatch '(?i)WindowsFirewall') { return $false }
    if ($name -ieq 'EnableFirewall' -and $val -eq '1') { return $true }
    if ($name -ieq 'DefaultInboundAction' -and $val -eq '1') { return $true }
    if ($name -imatch '^AllowLocal(IPsec)?PolicyMerge$' -and $val -eq '0') { return $true }
    return $false
}

function Test-RegistryRemoteLockoutSkip {
    param(
        [Parameter(Mandatory)]$Rule,
        [string]$Mode = 'Audit',
        [bool]$IsAlreadyCompliant = $false,
        [scriptblock]$RemoteSessionCheck,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($Mode -ne 'Apply' -or $IsAlreadyCompliant) {
        return [pscustomobject]@{ Skip = $false; Reason = '' }
    }
    if (-not (Test-FirewallHighRiskRegistryRule -Rule $Rule)) {
        return [pscustomobject]@{ Skip = $false; Reason = '' }
    }
    $remoteActive = $true
    try {
        if ($null -ne $RemoteSessionCheck) {
            $remoteActive = [bool](& $RemoteSessionCheck)
        } elseif (Get-Command 'Test-RemoteSessionActive' -ErrorAction SilentlyContinue) {
            $remoteActive = [bool](Test-RemoteSessionActive)
        } else {
            # Fail-safe when detection helper is unavailable
            $remoteActive = $true
        }
    } catch {
        # Fail-safe when unable to determine remote session state
        $remoteActive = $true
    }
    if ($remoteActive) {
        $reason = if ($Language -eq 'bg') {
            'Пропуснато (защита срещу заключване): активна отдалечена сесия (RDP/WinRM) или не може да се провери безопасно.'
        } else {
            'Skipped (lockout protection): active remote session (RDP/WinRM) detected or cannot be determined safely.'
        }
        return [pscustomobject]@{ Skip = $true; Reason = $reason }
    }
    return [pscustomobject]@{ Skip = $false; Reason = '' }
}

function Test-RegistryPlanItemSetAndWanted {
    param(
        [Parameter(Mandatory)]$PlanItem,
        [Parameter(Mandatory)][string]$ActualSet,
        [Parameter(Mandatory)][string]$ActualWanted
    )
    $piSet = if ($PlanItem.PSObject.Properties.Name -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($PlanItem.Set)")) {
        "$($PlanItem.Set)".Trim()
    } else { '' }
    if ($piSet -and $piSet -ine $ActualSet) { return $false }
    if ($ActualWanted -ine "$($PlanItem.Wanted)") { return $false }
    return $true
}

function Test-IsHkcuRegistryPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return ($Path -imatch '^(HKCU|HKEY_CURRENT_USER)\\.+$')
}

function Get-HkcuSubPath {
    param([string]$Path)
    if ($Path -imatch '^(?:HKCU|HKEY_CURRENT_USER)\\(.+)$') {
        return $Matches[1].TrimStart('\')
    }
    return $null
}

function Test-InteractiveUserSid {
    param([string]$Sid)
    if ([string]::IsNullOrWhiteSpace($Sid)) { return $false }
    if ($Sid -ilike '*_Classes') { return $false }
    # Local/Domain user SIDs (S-1-5-21-...) and Entra ID / Azure AD user SIDs (S-1-12-1-...)
    return ($Sid -imatch '^S-1-(?:5-21|12-1)-\d+-\d+-\d+-\d+$')
}

function Resolve-HkcuTargetHive {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$LoadedUserSids,
        [string]$DefaultUserMountKey,
        [switch]$IncludeDefaultUserPlaceholder
    )
    $subPath = Get-HkcuSubPath -Path $Path
    if (-not $subPath) { return @() }

    $targets = [System.Collections.Generic.List[object]]::new()
    $validSids = @($LoadedUserSids | Where-Object { Test-InteractiveUserSid -Sid $_ } | Sort-Object -Unique)
    if ($validSids.Count -gt 0) {
        foreach ($sid in $validSids) {
            $targets.Add([pscustomobject]@{
                Scope         = 'UserProfile'
                Label         = $sid
                UserSid       = $sid
                RegistryPath  = "HKEY_USERS\$sid\$subPath"
                OriginalPath  = $Path
                RelativePath  = $subPath
                IsPlaceholder = $false
            })
        }
    } else {
        $targets.Add([pscustomobject]@{
            Scope         = 'CurrentUser'
            Label         = 'HKCU'
            UserSid       = $null
            RegistryPath  = "HKEY_CURRENT_USER\$subPath"
            OriginalPath  = $Path
            RelativePath  = $subPath
            IsPlaceholder = $false
        })
    }

    if (-not [string]::IsNullOrWhiteSpace($DefaultUserMountKey)) {
        $targets.Add([pscustomobject]@{
            Scope         = 'DefaultUser'
            Label         = 'DefaultUser'
            UserSid       = $null
            RegistryPath  = "$($DefaultUserMountKey.TrimEnd('\'))\$subPath"
            OriginalPath  = $Path
            RelativePath  = $subPath
            IsPlaceholder = $false
        })
    } elseif ($IncludeDefaultUserPlaceholder) {
        $targets.Add([pscustomobject]@{
            Scope         = 'DefaultUser'
            Label         = 'DefaultUser'
            UserSid       = $null
            RegistryPath  = "DefaultUser\$subPath"
            OriginalPath  = $Path
            RelativePath  = $subPath
            IsPlaceholder = $true
        })
    }

    return @($targets)
}

function Test-HkcuAggregateCompliance {
    param(
        [Parameter(Mandatory)][object[]]$TargetStates,
        [Parameter(Mandatory)][string]$ExpectedType,
        [Parameter(Mandatory)][string]$WantedValue,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $live = @($TargetStates | Where-Object { -not $_.IsPlaceholder })
    if ($live.Count -eq 0) {
        return [pscustomobject]@{
            Compliant           = $false
            DisplayCurrent      = $null
            CanonicalValue      = $null
            CanonicalKind       = 'Absent'
            NonCompliantTargets = @()
        }
    }

    $wrongTypeFmt = if ($Language -eq 'bg') { '{0} ({1}, а не {2})' } else { '{0} ({1}, not {2})' }
    $nonCompliant = [System.Collections.Generic.List[object]]::new()
    $okCount = 0
    foreach ($t in $live) {
        $isOk = ($null -ne $t.Value) -and ($t.Kind -eq $ExpectedType) -and ("$($t.Value)" -eq "$WantedValue")
        if ($isOk) {
            $okCount++
        } else {
            $nonCompliant.Add($t)
        }
    }

    $allOk = ($okCount -eq $live.Count)
    if ($live.Count -eq 1) {
        $one = $live[0]
        $canon = ConvertTo-CanonicalRegistryValue -Value $one.Value -Kind $one.Kind
        $disp = if ($null -ne $one.Value -and $one.Kind -ne $ExpectedType) {
            $wrongTypeFmt -f $one.Value, $one.Kind, $ExpectedType
        } else {
            $one.Value
        }
        return [pscustomobject]@{
            Compliant           = $allOk
            DisplayCurrent      = $disp
            CanonicalValue      = $canon.Value
            CanonicalKind       = $canon.Kind
            NonCompliantTargets = @($nonCompliant)
        }
    }

    # Multiple loaded user profiles: build deterministic canonical representation
    $sortedLive = @($live | Sort-Object Label)
    $parts = @(foreach ($t in $sortedLive) {
        $c = ConvertTo-CanonicalRegistryValue -Value $t.Value -Kind $t.Kind
        $vStr = if ($null -eq $c.Value) { '' } else { "$($c.Value)" }
        "$($t.Label)=$($c.Kind):$vStr"
    })
    $canonJoined = $parts -join ';'

    # If all profiles have identical (Kind, Value), display that value cleanly; otherwise show profile ratio
    $distinctSig = @($sortedLive | ForEach-Object {
        $c = ConvertTo-CanonicalRegistryValue -Value $_.Value -Kind $_.Kind
        "$($c.Kind)|$($c.Value)"
    } | Select-Object -Unique)
    if ($distinctSig.Count -eq 1) {
        $first = $sortedLive[0]
        $disp = if ($null -ne $first.Value -and $first.Kind -ne $ExpectedType) {
            $wrongTypeFmt -f $first.Value, $first.Kind, $ExpectedType
        } else {
            $first.Value
        }
    } else {
        $okLbl = if ($Language -eq 'bg') { 'ОК' } else { 'OK' }
        $disp = "$okCount/$($live.Count) $okLbl"
    }

    return [pscustomobject]@{
        Compliant           = $allOk
        DisplayCurrent      = $disp
        CanonicalValue      = $canonJoined
        CanonicalKind       = 'MultiUser'
        NonCompliantTargets = @($nonCompliant)
    }
}

function ConvertTo-RegistryBackupEntry {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Type,
        $Old,
        [string]$Scope = 'Machine',
        [string]$UserSid,
        [string]$RelativePath
    )
    if ($Scope -eq 'Machine' -or [string]::IsNullOrWhiteSpace($Scope)) {
        return [pscustomobject]@{
            Path = $Path
            Name = $Name
            Type = $Type
            Old  = $Old
        }
    }
    $entry = [ordered]@{
        Path  = $Path
        Name  = $Name
        Type  = $Type
        Old   = $Old
        Scope = $Scope
    }
    if (-not [string]::IsNullOrWhiteSpace($UserSid)) { $entry.UserSid = $UserSid }
    if (-not [string]::IsNullOrWhiteSpace($RelativePath)) { $entry.RelativePath = $RelativePath }
    return [pscustomobject]$entry
}

function Resolve-RollbackTargetPath {
    param(
        [Parameter(Mandatory)]$BackupEntry,
        [string]$DefaultUserMountKey,
        [string[]]$LoadedUserSids
    )
    $scope = if ($BackupEntry.PSObject.Properties.Name -contains 'Scope' -and -not [string]::IsNullOrWhiteSpace("$($BackupEntry.Scope)")) {
        "$($BackupEntry.Scope)"
    } else { 'Machine' }

    $relPath = if ($BackupEntry.PSObject.Properties.Name -contains 'RelativePath' -and -not [string]::IsNullOrWhiteSpace("$($BackupEntry.RelativePath)")) {
        "$($BackupEntry.RelativePath)".TrimStart('\')
    } else {
        Get-HkcuSubPath -Path "$($BackupEntry.Path)"
    }

    if ($scope -eq 'DefaultUser') {
        $target = if (-not [string]::IsNullOrWhiteSpace($DefaultUserMountKey) -and $relPath) {
            "$($DefaultUserMountKey.TrimEnd('\'))\$relPath"
        } else { $null }
        return [pscustomobject]@{
            Scope            = 'DefaultUser'
            RegistryPath     = $target
            UserSid          = $null
            RelativePath     = $relPath
            NeedsProfileLoad = $false
        }
    }

    if ($scope -eq 'UserProfile') {
        $sid = if ($BackupEntry.PSObject.Properties.Name -contains 'UserSid') { "$($BackupEntry.UserSid)" } else { '' }
        $isLoaded = $sid -and ($LoadedUserSids -contains $sid)
        if ($isLoaded -and $relPath) {
            return [pscustomobject]@{
                Scope            = 'UserProfile'
                RegistryPath     = "HKEY_USERS\$sid\$relPath"
                UserSid          = $sid
                RelativePath     = $relPath
                NeedsProfileLoad = $false
            }
        }
        return [pscustomobject]@{
            Scope            = 'UserProfile'
            RegistryPath     = $null
            UserSid          = $sid
            RelativePath     = $relPath
            NeedsProfileLoad = ($true -and [bool]$sid -and [bool]$relPath)
        }
    }

    return [pscustomobject]@{
        Scope            = $scope
        RegistryPath     = "$($BackupEntry.Path)"
        UserSid          = $null
        RelativePath     = $relPath
        NeedsProfileLoad = $false
    }
}

function ConvertTo-RegistryRollbackNumber {
    # DWord/QWord as an unsigned number: .NET reads 0xFFFFFFFF as -1, JSON may hold either form
    param($Value, [ValidateSet('DWord', 'QWord')][string]$Type)
    $n = [decimal]"$Value"
    if ($n -lt 0) { $n += if ($Type -eq 'DWord') { [decimal]4294967296 } else { [decimal]18446744073709551616 } }
    $n
}

function Test-RegistryRollbackValueMatch {
    <#
      Read-back check after Rollback: does the live value equal the backup entry?
      Old $null in the backup means the value did not exist and must be absent now.
      Returns $null when it matches, otherwise a short reason (English, for the INCOMPLETE list).
    #>
    param(
        $Old,
        [string]$Type,
        $Actual,
        [Parameter(Mandatory)][string]$ActualKind   # RegistryValueKind name, or 'Absent'
    )
    if ($null -eq $Old) {
        if ($ActualKind -eq 'Absent') { return $null }
        return "expected absent, found $ActualKind"
    }
    if ($ActualKind -eq 'Absent') { return "expected $Type, value is missing" }
    if ($ActualKind -ne $Type) { return "expected type $Type, found $ActualKind" }

    $same = switch ($Type) {
        { $_ -in 'DWord', 'QWord' } {
            try { (ConvertTo-RegistryRollbackNumber -Value $Old -Type $Type) -eq (ConvertTo-RegistryRollbackNumber -Value $Actual -Type $Type) }
            catch { $false }
        }
        { $_ -in 'String', 'ExpandString' } { "$Old" -ceq "$Actual" }
        'MultiString' {
            $a = @($Old | ForEach-Object { "$_" }); $b = @($Actual | ForEach-Object { "$_" })
            ($a.Count -eq $b.Count) -and -not @(for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -cne $b[$i]) { $i } })
        }
        default {
            # Binary / None / anything else: compare byte by byte
            $a = @($Old | ForEach-Object { [int]$_ }); $b = @($Actual | ForEach-Object { [int]$_ })
            ($a.Count -eq $b.Count) -and -not @(for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -ne $b[$i]) { $i } })
        }
    }
    if ($same) { return $null }
    $shown = if ($Actual -is [array]) { ($Actual | ForEach-Object { "$_" }) -join ',' } else { "$Actual" }
    return "value is '$shown'"
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests

if ((-not $SettingsFile -or $SettingsFile.Count -eq 0) -and (-not $SettingsSets -or $SettingsSets.Count -eq 0) -and $Mode -ne 'Rollback') {
    $errMsg = if ($Language -eq 'bg') { 'Необходим е -SettingsFile или -SettingsSets.' } else { 'Either -SettingsFile or -SettingsSets is required.' }
    throw $errMsg
}

$msg = if ($Language -eq 'bg') {
    @{
        Header        = 'ОС: {0} (сборка {1}) | Режим: {2}'
        NeedAdmin     = 'Стартирайте като администратор за Apply/Rollback.'
        NeedBackup    = '-BackupFile е задължителен за Rollback.'
        Remove        = 'Изтриване'
        Restore       = 'Възстановяване на {0}'
        RollbackDone  = 'Възстановяването (Rollback) завърши.'
        RollbackVerified = 'Проверени {0} стойности: всички съвпадат с архива.'
        RollbackFailed   = "Rollback е НЕПЪЛЕН ({0} от {1} стойности не съвпадат с архива):`n - {2}"
        WrongType     = '{0} ({1}, а не {2})'
        SetValue      = 'Задаване на {0}'
        BackupCreated = 'Архивен файл: {0}  (връщане с -Mode Rollback -BackupFile ...)'
        BackupSaved   = 'Архивът е запазен: {0}  (връщане с -Mode Rollback -BackupFile ...)'
        RuleChanged      = 'Правилото е променено или премахнато след създаване на плана.'
        CurrentDrift     = 'Текущата стойност се е променила след създаване на плана (план: {0}, сега: {1}).'
        AppRestartNote   = 'Бележка: промените за браузърите / Office ({0}) влизат в сила след рестарт на съответното приложение.'
        HiveLoadFailed   = 'Неуспешно зареждане на регистров hive {0}: {1}'
        HiveUnloadFailed = 'Неуспешно освобождаване на регистров hive HKU\{0} — изпълнете ръчно: reg unload HKU\{0}'
        ProfileNotFound  = 'Профилът за SID {0} не е намерен — записът в Rollback е пропуснат.'
    }
} else {
    @{
        Header           = 'OS: {0} (build {1}) | Mode: {2}'
        NeedAdmin        = 'Run as Administrator for Apply/Rollback.'
        NeedBackup       = '-BackupFile is required for Rollback.'
        Remove           = 'Remove'
        Restore          = 'Restore {0}'
        RollbackDone     = 'Rollback done.'
        RollbackVerified = 'Verified {0} values: all match the backup.'
        RollbackFailed   = "Rollback INCOMPLETE ({0} of {1} values do not match the backup):`n - {2}"
        WrongType        = '{0} ({1}, not {2})'
        SetValue         = 'Set {0}'
        BackupCreated    = 'Backup file: {0}  (undo with -Mode Rollback -BackupFile ...)'
        BackupSaved      = 'Backup saved: {0}  (undo with -Mode Rollback -BackupFile ...)'
        RuleChanged      = 'Rule changed or removed since plan was created.'
        CurrentDrift     = 'Current value changed since plan was created (plan: {0}, now: {1}).'
        AppRestartNote   = 'Note: browser / Office baseline changes ({0}) take effect after restarting the browser/Office.'
        HiveLoadFailed   = 'Failed to load registry hive {0}: {1}'
        HiveUnloadFailed = 'Failed to unload registry hive HKU\{0} - run manually: reg unload HKU\{0}'
        ProfileNotFound  = 'User profile for SID {0} not found - Rollback entry skipped.'
    }
}

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Get-Current($path, $name) {
    $key = "Registry::$path"
    if (-not (Test-Path -LiteralPath $key)) { return $null }
    $p = Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $p) { return $null }
    $p.$name
}
function Get-RegistryValueAndKind([string]$regPath, [string]$valName) {
    $key = "Registry::$regPath"
    if (-not (Test-Path -LiteralPath $key)) {
        return [pscustomobject]@{ Value = $null; Kind = 'Absent' }
    }
    $item = $null
    try {
        $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if ($null -eq $item -or ($item.GetValueNames() -notcontains $valName)) {
            return [pscustomobject]@{ Value = $null; Kind = 'Absent' }
        }
        $k = "$($item.GetValueKind($valName))"
        $v = $item.GetValue($valName)
        return [pscustomobject]@{ Value = $v; Kind = $k }
    } finally {
        if ($null -ne $item) { $item.Close() }
    }
}
function Get-RegistryRawValueAndKind([string]$regPath, [string]$valName) {
    # like Get-RegistryValueAndKind, but ExpandString stays unexpanded, as the backup stores it
    $key = "Registry::$regPath"
    if (-not (Test-Path -LiteralPath $key)) { return [pscustomobject]@{ Value = $null; Kind = 'Absent' } }
    $item = $null
    try {
        $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
        if ($null -eq $item -or ($item.GetValueNames() -notcontains $valName)) {
            return [pscustomobject]@{ Value = $null; Kind = 'Absent' }
        }
        return [pscustomobject]@{
            Value = $item.GetValue($valName, $null, 'DoNotExpandEnvironmentNames')
            Kind  = "$($item.GetValueKind($valName))"
        }
    } finally {
        if ($null -ne $item) { $item.Close() }
    }
}
function Get-LoadedInteractiveUserSid {
    $sids = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($child in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
            $sid = $child.PSChildName
            if (Test-InteractiveUserSid -Sid $sid) {
                if (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid\Software" -ErrorAction SilentlyContinue) {
                    $sids.Add($sid)
                }
            }
        }
    } catch {
        return @()
    }
    return @($sids | Sort-Object -Unique)
}
function Mount-RegistryHiveFile([string]$hivePath, [string]$mountName) {
    $out = & reg.exe load "HKU\$mountName" $hivePath 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw ($msg.HiveLoadFailed -f $hivePath, ($out -join ' '))
    }
    return "HKEY_USERS\$mountName"
}
function Dismount-RegistryHive([string]$mountName) {
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        $null = & reg.exe unload "HKU\$mountName" 2>&1
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Milliseconds 150
    }
    Write-Warning ($msg.HiveUnloadFailed -f $mountName)
}
function Get-ProfileNtuserDatPath([string]$sid) {
    $profKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
    if (-not (Test-Path -LiteralPath $profKey)) { return $null }
    $p = Get-ItemProperty -LiteralPath $profKey -Name 'ProfileImagePath' -ErrorAction SilentlyContinue
    if ($null -eq $p -or [string]::IsNullOrWhiteSpace($p.ProfileImagePath)) { return $null }
    $ntuser = Join-Path $p.ProfileImagePath 'NTUSER.DAT'
    if (Test-Path -LiteralPath $ntuser) { return $ntuser }
    return $null
}
function Get-DefaultUserNtuserDatPath {
    $p = Join-Path $env:SystemDrive 'Users\Default\NTUSER.DAT'
    if (Test-Path -LiteralPath $p) { return $p }
    return $null
}

$os = Get-CimInstance Win32_OperatingSystem
if (-not $Quiet) {
    Write-Host ($msg.Header -f $os.Caption, $os.BuildNumber, $Mode) -ForegroundColor Cyan
}
if ($Mode -ne 'Audit' -and -not $WhatIfPreference -and -not (Test-Admin)) { throw $msg.NeedAdmin }

if ($Mode -eq 'Rollback') {
    if (-not $BackupFile) { throw $msg.NeedBackup }
    $loadedSids = @(Get-LoadedInteractiveUserSid)
    $defaultMountName = "Hardening_DefaultUser_$PID"
    $defaultMountKey = $null
    $mountedProfiles = @{}
    $verify = [ordered]@{}
    $mismatches = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($b in (Get-Content $BackupFile -Raw | ConvertFrom-Json)) {
            $res = Resolve-RollbackTargetPath -BackupEntry $b -DefaultUserMountKey $defaultMountKey -LoadedUserSids $loadedSids
            $displayTarget = if ($res.Scope -eq 'DefaultUser') { "DefaultUser\$($res.RelativePath)\$($b.Name)" } else { "$($b.Path)\$($b.Name)" }
            $actionDesc = if ($null -eq $b.Old) { $msg.Remove } else { $msg.Restore -f $b.Old }
            if (-not $PSCmdlet.ShouldProcess($displayTarget, $actionDesc)) { continue }

            $targetRegPath = $res.RegistryPath
            if ($res.Scope -eq 'DefaultUser') {
                if (-not $defaultMountKey) {
                    $defDat = Get-DefaultUserNtuserDatPath
                    if (-not $defDat) {
                        Write-Warning ($msg.ProfileNotFound -f 'DefaultUser')
                        continue
                    }
                    $defaultMountKey = Mount-RegistryHiveFile -hivePath $defDat -mountName $defaultMountName
                }
                $targetRegPath = "$defaultMountKey\$($res.RelativePath)"
            } elseif ($res.NeedsProfileLoad) {
                $sid = $res.UserSid
                if (-not $mountedProfiles.ContainsKey($sid)) {
                    $ntuser = Get-ProfileNtuserDatPath -sid $sid
                    if (-not $ntuser) {
                        Write-Warning ($msg.ProfileNotFound -f $sid)
                        continue
                    }
                    $pMountName = "Hardening_User_$($mountedProfiles.Count)_$PID"
                    $pMountKey = Mount-RegistryHiveFile -hivePath $ntuser -mountName $pMountName
                    $mountedProfiles[$sid] = [pscustomobject]@{ MountName = $pMountName; MountKey = $pMountKey }
                }
                $targetRegPath = "$($mountedProfiles[$sid].MountKey)\$($res.RelativePath)"
            }

            if ([string]::IsNullOrWhiteSpace($targetRegPath)) { continue }
            $key = "Registry::$targetRegPath"
            if ($null -eq $b.Old) {
                Remove-ItemProperty -LiteralPath $key -Name $b.Name -ErrorAction SilentlyContinue
            } else {
                if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
                # JSON turns arrays into generic ones - give them back their registry type
                $old = $b.Old
                if ($b.Type -in 'Binary', 'None') { $old = [byte[]]@($b.Old) }
                elseif ($b.Type -eq 'MultiString') { $old = [string[]]@($b.Old) }
                New-ItemProperty -LiteralPath $key -Name $b.Name -Value $old -PropertyType $b.Type -Force | Out-Null
            }
            # remember what this value must be now; a later entry for the same value wins, as it did on disk
            $verify["$targetRegPath|$($b.Name)"] = [pscustomobject]@{ RegPath = $targetRegPath; Display = $displayTarget; Entry = $b }
        }

        # read every restored value back while the user hives are still loaded
        foreach ($v in $verify.Values) {
            $live = Get-RegistryRawValueAndKind -regPath $v.RegPath -valName $v.Entry.Name
            $why = Test-RegistryRollbackValueMatch -Old $v.Entry.Old -Type "$($v.Entry.Type)" -Actual $live.Value -ActualKind $live.Kind
            if ($why) { $mismatches.Add("$($v.Display): $why") }
        }
    } finally {
        foreach ($entry in $mountedProfiles.Values) {
            Dismount-RegistryHive -mountName $entry.MountName
        }
        if ($defaultMountKey) {
            Dismount-RegistryHive -mountName $defaultMountName
        }
    }
    if ($mismatches.Count -gt 0) {
        throw ($msg.RollbackFailed -f $mismatches.Count, $verify.Count, ($mismatches -join "`n - "))
    }
    Write-Host $msg.RollbackDone -ForegroundColor Green
    if ($verify.Count -gt 0 -and -not $Quiet) { Write-Host ($msg.RollbackVerified -f $verify.Count) -ForegroundColor Green }
    return
}

$rows = [System.Collections.Generic.List[object]]::new()
if ($SettingsSets -and $SettingsSets.Count -gt 0) {
    foreach ($setEntry in $SettingsSets) {
        $setName = if ($setEntry.Set) { "$($setEntry.Set)" } else { 'OS' }
        foreach ($f in @($setEntry.Files)) {
            if (-not $f -or -not (Test-Path -LiteralPath $f)) { continue }
            foreach ($csvRow in (Import-Csv -LiteralPath $f)) {
                $csvRow | Add-Member -NotePropertyName 'Set' -NotePropertyValue $setName -Force
                $rows.Add($csvRow)
            }
        }
    }
} else {
    foreach ($f in @($SettingsFile)) {
        if (-not $f -or -not (Test-Path -LiteralPath $f)) { continue }
        $setName = Get-RegistrySetLabelFromPath -FilePath $f
        foreach ($csvRow in (Import-Csv -LiteralPath $f)) {
            $csvRow | Add-Member -NotePropertyName 'Set' -NotePropertyValue $setName -Force
            $rows.Add($csvRow)
        }
    }
}

$mergedRows = @(Merge-RegistryRuleSet -InputRows @($rows) -Language $Language)
if ($Severity) { $mergedRows = @($mergedRows | Where-Object { $Severity -contains $_.Severity }) }

$planById = @{}
if ($PlanItems -and $PlanItems.Count -gt 0) {
    foreach ($pi in $PlanItems) { $planById["$($pi.Id)"] = $pi }
    if (-not $IncludeId -or $IncludeId.Count -eq 0) {
        $IncludeId = @($PlanItems | ForEach-Object { "$($_.Id)" })
    }
}
$rows = Select-FilteredHardeningRow -Rows $mergedRows -IncludeId $IncludeId

$loadedExceptions = @()
if ($Exceptions -and $Exceptions.Count -gt 0) {
    $loadedExceptions = @($Exceptions)
} elseif (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) {
    $loadedExceptions = @(Import-HardeningException -Path $ExceptionFile -Language $Language)
    Write-ExpiredRuleExceptionWarning -Exceptions $loadedExceptions -Language $Language
}

$backup = @()
$report = @()
$structured = @()
$seenPlanIds = @{}
$rpAttempted = $false
$loadedUserSids = $null
$defaultUserDat = $null
$defaultMountName = "Hardening_DefaultUser_$PID"
$defaultMountKey = $null
$hasHkcuRows = @($rows | Where-Object { Test-IsHkcuRegistryPath -Path $_.Path }).Count -gt 0
if ($hasHkcuRows) {
    $loadedUserSids = @(Get-LoadedInteractiveUserSid)
    $defaultUserDat = Get-DefaultUserNtuserDatPath
}
if ($Mode -eq 'Apply') { $BackupFile = Join-Path $PSScriptRoot ('backup-{0:yyyyMMdd-HHmmss}.json' -f (Get-Date)) }
try {
foreach ($r in $rows) {
    $asrInfo = Resolve-AsrRuleWantedValue -Rule $r -AsrMode $AsrMode -Language $Language
    $effectiveValStr = $asrInfo.WantedValue
    $want = if ($r.Type -eq 'DWord') { [int]$effectiveValStr } else { $effectiveValStr }
    $isHkcu = Test-IsHkcuRegistryPath -Path $r.Path
    $hkcuNonCompliantTargets = @()

    if ($isHkcu) {
        $hkcuTargets = Resolve-HkcuTargetHive -Path $r.Path -LoadedUserSids $loadedUserSids
        $targetStates = @(foreach ($t in $hkcuTargets) {
            $vk = Get-RegistryValueAndKind -regPath $t.RegistryPath -valName $r.Name
            [pscustomobject]@{
                Scope         = $t.Scope
                Label         = $t.Label
                UserSid       = $t.UserSid
                RegistryPath  = $t.RegistryPath
                OriginalPath  = $t.OriginalPath
                RelativePath  = $t.RelativePath
                IsPlaceholder = $false
                Value         = $vk.Value
                Kind          = $vk.Kind
            }
        })
        $agg = Test-HkcuAggregateCompliance -TargetStates $targetStates -ExpectedType $r.Type -WantedValue "$want" -Language $Language
        $ok = $agg.Compliant
        $shown = $agg.DisplayCurrent
        $canon = [pscustomobject]@{ Value = $agg.CanonicalValue; Kind = $agg.CanonicalKind }
        $hkcuNonCompliantTargets = @($agg.NonCompliantTargets)
    } else {
        $vk = Get-RegistryValueAndKind -regPath $r.Path -valName $r.Name
        $cur = $vk.Value
        # the type must match too: the text "1" is not the DWord 1
        $kind = $vk.Kind
        $canon = ConvertTo-CanonicalRegistryValue -Value $cur -Kind $kind
        $isAsr = Test-IsAsrRegistryRule -Rule $r
        $stricterAsr = $isAsr -and (Test-AsrStricterCompliant -CurrentValue $cur -WantedValue "$want" -CurrentKind $kind -ExpectedType $r.Type)
        $ok = ($null -ne $cur) -and ($kind -eq $r.Type) -and (("$cur" -eq "$want") -or $stricterAsr)
        $shown = if ($null -ne $cur -and $kind -ne $r.Type) { $msg.WrongType -f $cur, $kind, $r.Type } else { $cur }
    }
    $state = if ($ok) { 'OK' } else { 'DIFF' }
    $reason = ''
    $setLabel = if ($r.PSObject.Properties.Name -contains 'Set' -and $r.Set) { "$($r.Set)" } else { 'OS' }

    $activeEx = Resolve-RuleException -Rule $r -Exceptions $loadedExceptions
    $exOutcome = Resolve-RuleExceptionState -State $state -Exception $activeEx -Language $Language
    $waivedSkip = [bool]$exOutcome.SkipApply
    if ($waivedSkip) {
        $state = $exOutcome.State
        if ($exOutcome.Reason) { $reason = $exOutcome.Reason }
    }

    # Clone effective rule with resolved Value for RiskRules evaluation
    $effectiveRule = $r.PSObject.Copy()
    $effectiveRule.Value = "$want"

    $planBlocked = $false
    if ($Mode -eq 'Apply' -and $planById.ContainsKey("$($r.Id)")) {
        $seenPlanIds["$($r.Id)"] = $true
        $pi = $planById["$($r.Id)"]
        if (-not (Test-RegistryPlanItemSetAndWanted -PlanItem $pi -ActualSet $setLabel -ActualWanted "$want")) {
            $state = 'SKIPPED'
            $reason = $msg.RuleChanged
            Write-Warning ("{0}: {1}" -f $r.Id, $reason)
            $planBlocked = $true
        } elseif (-not (Test-PlanItemCurrentMatch -PlanItem $pi -LiveCurrent $canon.Value -LiveKind $canon.Kind)) {
            $state = 'SKIPPED'
            $planCurTxt = if ($null -eq $pi.ExpectedCurrent) { '<Absent>' } else { "$($pi.ExpectedCurrent)" }
            $liveCurTxt = if ($null -eq $canon.Value) { '<Absent>' } else { "$($canon.Value)" }
            $reason = $msg.CurrentDrift -f $planCurTxt, $liveCurTxt
            Write-Warning ("{0}: {1}" -f $r.Id, $reason)
            $planBlocked = $true
        }
    }

    if (-not $ok -and -not $planBlocked -and -not $waivedSkip -and $Mode -eq 'Apply') {
        $lockout = Test-RegistryRemoteLockoutSkip -Rule $effectiveRule -Mode $Mode -Language $Language
        if ($lockout.Skip) {
            $state = 'SKIPPED'
            $reason = $lockout.Reason
            Write-Warning ("{0}: {1}" -f $r.Id, $reason)
            $planBlocked = $true
        }
    }

    if (-not $ok -and -not $planBlocked -and -not $waivedSkip -and $Mode -eq 'Apply') {
        if (-not $rpAttempted -and -not $SkipRestorePoint) {
            $rpAttempted = $true
            $rpDesc = 'Hardening Registry Apply ({0:yyyy-MM-dd HH:mm})' -f (Get-Date)
            $null = Invoke-HardeningRestorePoint -Description $rpDesc -IsServer ($os.ProductType -ne 1) -SkipRestorePoint:$SkipRestorePoint -Language $Language -WhatIf:$WhatIfPreference
        }
    }
    if (-not $ok -and -not $planBlocked -and -not $waivedSkip -and $Mode -eq 'Apply') {
        $shouldTarget = if ($isHkcu) {
            $scopeHint = if ($defaultUserDat) { ' [Users + DefaultUser]' } else { ' [Users]' }
            "$($r.Path)\$($r.Name)$scopeHint"
        } else {
            "$($r.Path)\$($r.Name)"
        }
        if ($PSCmdlet.ShouldProcess($shouldTarget, ($msg.SetValue -f $want))) {
            # save the old value to disk BEFORE changing it, so an interrupted Apply can still be rolled back.
            # Write to a temp file and swap it in, so the existing backup is never left half-written.
            # Keep the ORIGINAL type and the raw (unexpanded) value. For a value that does not exist yet, Old stays null.
            $writeTargets = [System.Collections.Generic.List[object]]::new()
            if ($isHkcu) {
                foreach ($t in $hkcuNonCompliantTargets) { $writeTargets.Add($t) }
                if ($defaultUserDat) {
                    if (-not $defaultMountKey) {
                        $defaultMountKey = Mount-RegistryHiveFile -hivePath $defaultUserDat -mountName $defaultMountName
                    }
                    $subPath = Get-HkcuSubPath -Path $r.Path
                    $defRegPath = "$defaultMountKey\$subPath"
                    $defVk = Get-RegistryValueAndKind -regPath $defRegPath -valName $r.Name
                    $defOk = ($null -ne $defVk.Value) -and ($defVk.Kind -eq $r.Type) -and ("$($defVk.Value)" -eq "$want")
                    if (-not $defOk) {
                        $writeTargets.Add([pscustomobject]@{
                            Scope        = 'DefaultUser'
                            UserSid      = $null
                            RegistryPath = $defRegPath
                            OriginalPath = $r.Path
                            RelativePath = $subPath
                        })
                    }
                }
            } else {
                $writeTargets.Add([pscustomobject]@{
                    Scope        = 'Machine'
                    UserSid      = $null
                    RegistryPath = $r.Path
                    OriginalPath = $r.Path
                    RelativePath = $null
                })
            }

            foreach ($wt in $writeTargets) {
                $key = "Registry::$($wt.RegistryPath)"
                $old = $null; $oldType = $r.Type
                $item = $null
                try {
                    if (Test-Path -LiteralPath $key) {
                        $item = Get-Item -LiteralPath $key
                        if ($item -and $item.GetValueNames() -contains $r.Name) {
                            $oldType = "$($item.GetValueKind($r.Name))"
                            $old = $item.GetValue($r.Name, $null, 'DoNotExpandEnvironmentNames')
                        }
                    }
                } finally {
                    if ($null -ne $item) { $item.Close() }
                }
                $bkPath = if ($wt.Scope -eq 'DefaultUser') { $wt.OriginalPath } else { $wt.RegistryPath }
                $backup += ConvertTo-RegistryBackupEntry -Path $bkPath -Name $r.Name -Type $oldType -Old $old -Scope $wt.Scope -UserSid $wt.UserSid -RelativePath $wt.RelativePath
                ConvertTo-Json -InputObject $backup | Set-Content -LiteralPath "$BackupFile.tmp" -Encoding UTF8 -Confirm:$false
                Move-Item -LiteralPath "$BackupFile.tmp" -Destination $BackupFile -Force -Confirm:$false
                if ($backup.Count -eq 1 -and -not $Quiet) { Write-Host ($msg.BackupCreated -f $BackupFile) -ForegroundColor Yellow }
                if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
                New-ItemProperty -LiteralPath $key -Name $r.Name -Value $want -PropertyType $r.Type -Force | Out-Null
            }
            $state = 'APPLIED'
        }
    }
    $wantedDisplay = if ($asrInfo.Note) { "$want - $($asrInfo.Note)" } else { "$want" }
    $descDisplay = if ($state -eq 'EXCEPTION' -and $reason) { $reason } else { $r.Description }
    $report += [pscustomobject]@{ Set = $setLabel; Id = $r.Id; Sev = $r.Severity; State = $state; Current = $shown; Wanted = $wantedDisplay; Setting = $r.Name; Description = $descDisplay }
    $structured += [pscustomobject]@{
        Engine              = 'Registry'
        Type                = 'Registry'
        Set                 = $setLabel
        Id                  = $r.Id
        Severity            = $r.Severity
        State               = $state
        Setting             = "$($r.Path)\$($r.Name)"
        DisplayCurrent      = if ($null -eq $shown) { '' } else { "$shown" }
        CanonicalCurrent    = $canon.Value
        CanonicalKind       = $canon.Kind
        Wanted              = "$want"
        AsrNote             = $asrInfo.Note
        Reason              = $reason
        Rule                = $effectiveRule
    }
}
} finally {
    if ($defaultMountKey) {
        Dismount-RegistryHive -mountName $defaultMountName
    }
}

# Report each inapplicable baseline as ONE summary row instead of hundreds of rows
foreach ($ib in @($InapplicableBaselines)) {
    if ($null -eq $ib) { continue }
    $report += [pscustomobject]@{ Set = $ib.Name; Id = "BASELINE-$($ib.Name)"; Sev = '-'; State = 'NOT_APPLICABLE'; Current = ''; Wanted = ''; Setting = $ib.Name; Description = $ib.Reason }
    $structured += [pscustomobject]@{
        Engine              = 'Registry'
        Type                = 'Registry'
        Set                 = $ib.Name
        Id                  = "BASELINE-$($ib.Name)"
        Severity            = ''
        State               = 'NOT_APPLICABLE'
        Setting             = $ib.Name
        DisplayCurrent      = ''
        CanonicalCurrent    = $null
        CanonicalKind       = 'Absent'
        Wanted              = ''
        AsrNote             = ''
        Reason              = $ib.Reason
        Rule                = $null
    }
}

# Report any plan items whose rules were removed from the current CSVs
if ($Mode -eq 'Apply' -and $planById.Count -gt 0) {
    foreach ($pi in $PlanItems) {
        if (-not $seenPlanIds.ContainsKey("$($pi.Id)")) {
            $piSet = if ($pi.PSObject.Properties.Name -contains 'Set' -and $pi.Set) { "$($pi.Set)" } else { 'OS' }
            Write-Warning ("{0}: {1}" -f $pi.Id, $msg.RuleChanged)
            $report += [pscustomobject]@{ Set = $piSet; Id = $pi.Id; Sev = $pi.Severity; State = 'SKIPPED'; Current = ''; Wanted = $pi.Wanted; Setting = $pi.Setting; Description = $msg.RuleChanged }
            $structured += [pscustomobject]@{
                Engine           = 'Registry'
                Type             = 'Registry'
                Set              = $piSet
                Id               = $pi.Id
                Severity         = $pi.Severity
                State            = 'SKIPPED'
                Setting          = $pi.Setting
                DisplayCurrent   = ''
                CanonicalCurrent = $null
                CanonicalKind    = 'Absent'
                Wanted           = "$($pi.Wanted)"
                AsrNote          = ''
                Reason           = $msg.RuleChanged
                Rule             = $null
            }
        }
    }
}

function Get-StateColor([string]$State) {
    switch ($State) {
        { $_ -in 'OK', 'ОК', 'APPLIED', 'ПРИЛОЖЕНО' }           { 'Green' }
        { $_ -in 'DIFF', 'РАЗЛИКА', 'SKIPPED', 'ПРОПУСНАТО' }   { 'Yellow' }
        { $_ -in 'EXCEPTION', 'ИЗКЛЮЧЕНИЕ' }                    { 'DarkCyan' }
        { $_ -in 'FAILED', 'НЕУСПЕШНО' }                        { 'Red' }
        { $_ -in 'NOT_APPLICABLE', 'НЕПРИЛОЖИМО' }              { 'DarkGray' }
        default                                                 { 'White' }
    }
}

if (-not $Quiet) {
    $tableLines = ($report | ForEach-Object {
        if ($Language -eq 'bg') {
            $st = switch ($_.State) {
                'OK'             { 'ОК' }
                'DIFF'           { 'РАЗЛИКА' }
                'EXCEPTION'      { 'ИЗКЛЮЧЕНИЕ' }
                'APPLIED'        { 'ПРИЛОЖЕНО' }
                'FAILED'         { 'НЕУСПЕШНО' }
                'SKIPPED'        { 'ПРОПУСНАТО' }
                'NOT_APPLICABLE' { 'НЕПРИЛОЖИМО' }
                default          { $_.State }
            }
            [pscustomobject]@{
                'Набор'     = $_.Set
                'ID'        = $_.Id
                'Крит.'     = $_.Sev
                'Статус'    = $st
                'Текущо'    = $_.Current
                'Изисквано' = $_.Wanted
                'Настройка' = $_.Setting
                'Описание'  = $_.Description
            }
        } else {
            $_
        }
    } | Format-Table -AutoSize | Out-String) -split "`r?`n"

    $stateCol = -1; $stateLen = 0
    foreach ($line in $tableLines) {
        if ($stateCol -lt 0 -and $line -match '(State|Статус)\s+') {
            $stateCol = $line.IndexOf($Matches[1])
            $stateLen = $Matches[0].Length
            Write-Host $line
            continue
        }
        if ($stateCol -ge 0 -and $line.Length -ge ($stateCol + $stateLen)) {
            $cell = $line.Substring($stateCol, $stateLen)
            $trimmed = $cell.Trim()
            if ($trimmed -in 'OK', 'ОК', 'DIFF', 'РАЗЛИКА', 'EXCEPTION', 'ИЗКЛЮЧЕНИЕ', 'APPLIED', 'ПРИЛОЖЕНО', 'FAILED', 'НЕУСПЕШНО', 'SKIPPED', 'ПРОПУСНАТО', 'NOT_APPLICABLE', 'НЕПРИЛОЖИМО') {
                Write-Host $line.Substring(0, $stateCol) -NoNewline
                Write-Host $cell -NoNewline -ForegroundColor (Get-StateColor $trimmed)
                Write-Host $line.Substring($stateCol + $stateLen)
                continue
            }
        }
        Write-Host $line
    }

    $groups = @($report | Group-Object State)
    for ($i = 0; $i -lt $groups.Count; $i++) {
        $g = $groups[$i]
        $lbl = if ($Language -eq 'bg') {
            switch ($g.Name) {
                'OK'             { 'ОК' }
                'DIFF'           { 'РАЗЛИКА' }
                'EXCEPTION'      { 'ИЗКЛЮЧЕНИЕ' }
                'APPLIED'        { 'ПРИЛОЖЕНО' }
                'FAILED'         { 'НЕУСПЕШНО' }
                'SKIPPED'        { 'ПРОПУСНАТО' }
                'NOT_APPLICABLE' { 'НЕПРИЛОЖИМО' }
                default          { $g.Name }
            }
        } else { $g.Name }
        Write-Host "${lbl}: $($g.Count)" -NoNewline -ForegroundColor (Get-StateColor $g.Name)
        if ($i -lt $groups.Count - 1) { Write-Host ' | ' -NoNewline -ForegroundColor Gray }
    }
    Write-Host ''

    if ($backup.Count) {
        Write-Host ($msg.BackupSaved -f $BackupFile) -ForegroundColor Yellow
    }

    if ($Mode -eq 'Apply') {
        $appSets = @($report | Where-Object {
            $_.Set -in @('Edge', 'Chrome', 'Firefox', 'M365Apps') -and $_.State -in @('APPLIED', 'DIFF')
        } | ForEach-Object { $_.Set } | Select-Object -Unique)
        if ($appSets.Count -gt 0) {
            Write-Host ($msg.AppRestartNote -f ($appSets -join ', ')) -ForegroundColor Cyan
        }
    }
}

if ($PassThru) {
    [pscustomobject]@{
        Engine     = 'Registry'
        Rows       = $structured
        BackupPath = if ($backup.Count) { $BackupFile } else { $null }
    }
}
