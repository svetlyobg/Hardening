<#
.SYNOPSIS
  Modular hardening provider for Microsoft SQL Server (2016/2017/2019/2022/2025) on Windows
  (DISA SQL Server 2022 Instance STIG V1R4 & Database STIG V1R3).

  Dynamically discovers all installed local SQL Server instances (default and named) via
  HKLM\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL and supports three targets:
    - InstanceReg   : Per-instance registry settings (ForceEncryption, HideInstance, AuditLevel, LoginMode)
                      with full Audit, Apply, and verified Rollback.
    - SpConfigure   : Per-instance sys.configurations / sp_configure options (xp_cmdshell, clr enabled,
                      Ole Automation Procedures, Ad Hoc Distributed Queries, etc.) via .NET SqlClient
                      (Windows Integrated Auth) with Audit, Apply, and verified Rollback.
    - SecurityCheck : Audit-only T-SQL compliance checks (SaDisabled, SaRenamed, ServerAuditEnabled,
                      TrustworthyUserDbCount, SqlLoginsWithoutPolicy, SqlLoginsWithoutExpiration,
                      StartupProcsCount, ContainedUserDbCount).
#>

$script:SqlServerInstancesOverride = $null
$script:SqlServerQueryRunner = $null
$script:SqlServerRegReader = $null
$script:SqlServerRegWriter = $null

function Get-SqlServerProviderInfo {
    @{
        Name          = 'SqlServer'
        SupportsApply = $true
        OptInOnly     = $false
    }
}

# ---------- pure helpers (unit-testable) ----------
function Test-SqlServerOptionNameValid {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    return ($Name.Trim() -match '^[A-Za-z0-9 _()-]{1,64}$')
}

function Resolve-SqlServerInstanceRegKey {
    param(
        [Parameter(Mandatory)]$Instance,
        [Parameter(Mandatory)][string]$Property
    )
    $superSocketProps = @('ForceEncryption', 'HideInstance')
    if ($superSocketProps -contains $Property) {
        return $Instance.SuperSocketPath
    }
    return $Instance.RegBasePath
}

function Get-SqlServerServiceName {
    param([Parameter(Mandatory)][string]$InstanceName)
    if ($InstanceName -ieq 'MSSQLSERVER') { return 'MSSQLSERVER' }
    return ('MSSQL$' + $InstanceName)
}

function Get-SqlServerRestartReason {
    # Bilingual reason for a setting that is stored but only takes effect after the
    # instance's database engine service restarts (registry settings, static sp_configure options).
    param(
        [string[]]$InstanceName,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $svc = (@($InstanceName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { Get-SqlServerServiceName -InstanceName $_ }) -join ', ')
    if ($Language -eq 'bg') {
        return "Зададено; влиза в сила след рестарт на услугата на SQL Server ($svc)."
    }
    return "Set; takes effect after restarting the SQL Server service ($svc)."
}

function Get-SqlServerConfiguredState {
    # Projects a Get-SqlServerState result onto the configured (stored) values:
    # sys.configurations.value instead of value_in_use. Static sp_configure options keep the
    # old value_in_use until the service restarts, so this is what Apply/Rollback actually wrote.
    param($Current)
    if ($null -eq $Current -or -not ($Current.PSObject.Properties.Name -contains 'Instances') -or $null -eq $Current.Instances) {
        return $Current
    }
    $projected = @(foreach ($it in @($Current.Instances)) {
        $copy = $it.PSObject.Copy()
        if ($it.PSObject.Properties.Name -contains 'ConfiguredValue' -and $null -ne $it.ConfiguredValue) {
            $copy.Value = $it.ConfiguredValue
        }
        $copy
    })
    $result = $Current.PSObject.Copy()
    $result.Instances = $projected
    if ($result.PSObject.Properties.Name -contains 'Value') {
        $result.Value = if ($projected.Count -eq 1) { $projected[0].Value } else { $null }
    }
    return $result
}

function Get-SqlServerPendingRestart {
    # Engine hook: returns a reason when the rule is not compliant in use but its configured
    # value is (a static sp_configure option waiting for a service restart); otherwise $null.
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ("$($Rule.Target)".Trim() -ine 'SpConfigure') { return $null }
    if ($null -eq $Current) { return $null }
    if (Test-SqlServerCompliant -Rule $Rule -Current $Current) { return $null }
    if (-not (Test-SqlServerCompliant -Rule $Rule -Current (Get-SqlServerConfiguredState -Current $Current))) { return $null }
    $pendingNames = @(foreach ($it in @($Current.Instances)) {
        if ($it.PSObject.Properties.Name -contains 'ConfiguredValue' -and $null -ne $it.ConfiguredValue -and
            "$($it.ConfiguredValue)" -ne "$($it.Value)") {
            $it.InstanceName
        }
    })
    return (Get-SqlServerRestartReason -InstanceName $pendingNames -Language $Language)
}

function Get-SqlServerSecurityCheckQuery {
    param([Parameter(Mandatory)][string]$CheckName)
    switch ($CheckName.Trim()) {
        'SaDisabled' {
            return 'SELECT CASE WHEN is_disabled = 1 THEN 1 ELSE 0 END FROM sys.sql_logins WHERE principal_id = 1'
        }
        'SaRenamed' {
            return "SELECT CASE WHEN LOWER(name) = 'sa' THEN 0 ELSE 1 END FROM sys.sql_logins WHERE principal_id = 1"
        }
        'ServerAuditEnabled' {
            return 'SELECT COUNT(*) FROM sys.server_audits WHERE is_state_enabled = 1'
        }
        'TrustworthyUserDbCount' {
            return "SELECT COUNT(*) FROM sys.databases WHERE is_trustworthy_on = 1 AND name <> 'msdb'"
        }
        'SqlLoginsWithoutPolicy' {
            return 'SELECT COUNT(*) FROM sys.sql_logins WHERE is_disabled = 0 AND is_policy_checked = 0'
        }
        'SqlLoginsWithoutExpiration' {
            return 'SELECT COUNT(*) FROM sys.sql_logins WHERE is_disabled = 0 AND is_expiration_checked = 0'
        }
        'StartupProcsCount' {
            return "SELECT COUNT(*) FROM master.sys.procedures WHERE OBJECTPROPERTY(object_id, 'ExecIsStartup') = 1"
        }
        'ContainedUserDbCount' {
            return 'SELECT COUNT(*) FROM sys.databases WHERE containment = 1'
        }
        default {
            return $null
        }
    }
}

function Test-SqlServerValueMatch {
    param(
        $ActualValue,
        [string]$Op = 'eq',
        [string]$WantedValue
    )
    if ($null -eq $ActualValue) { return $false }
    $opNorm = if ([string]::IsNullOrWhiteSpace($Op)) { 'eq' } else { $Op.Trim().ToLowerInvariant() }
    $actStr = "$ActualValue".Trim()
    $wantStr = if ($null -eq $WantedValue) { '' } else { $WantedValue.Trim() }

    # Normalize boolean-like values (True/False vs 1/0)
    $actBool = $null
    $wantBool = $null
    if ($actStr -match '^(?i:true|1)$') { $actBool = $true } elseif ($actStr -match '^(?i:false|0)$') { $actBool = $false }
    if ($wantStr -match '^(?i:true|1)$') { $wantBool = $true } elseif ($wantStr -match '^(?i:false|0)$') { $wantBool = $false }

    $actNum = 0.0
    $wantNum = 0.0
    $bothNum = [double]::TryParse($actStr, [ref]$actNum) -and [double]::TryParse($wantStr, [ref]$wantNum)

    switch ($opNorm) {
        'eq' {
            if ($null -ne $actBool -and $null -ne $wantBool) { return ($actBool -eq $wantBool) }
            if ($bothNum) { return ($actNum -eq $wantNum) }
            return ($actStr -ieq $wantStr)
        }
        'ne' {
            if ($null -ne $actBool -and $null -ne $wantBool) { return ($actBool -ne $wantBool) }
            if ($bothNum) { return ($actNum -ne $wantNum) }
            return ($actStr -ine $wantStr)
        }
        'ge' {
            if (-not $bothNum) { return $false }
            return ($actNum -ge $wantNum)
        }
        'le' {
            if (-not $bothNum) { return $false }
            return ($actNum -le $wantNum)
        }
        default {
            return ($actStr -ieq $wantStr)
        }
    }
}

function Format-SqlServerInstanceValue {
    # "<in use>" or, while a static sp_configure option waits for a restart, "<in use> -> <configured>".
    param($Item)
    $v = "$($Item.Value)"
    if ($Item.PSObject.Properties.Name -contains 'ConfiguredValue' -and $null -ne $Item.ConfiguredValue -and
        "$($Item.ConfiguredValue)" -ne $v) {
        return "$v -> $($Item.ConfiguredValue)"
    }
    return $v
}

function Format-SqlServerCurrentValue {
    param($Current)
    if ($null -eq $Current) { return '' }
    if ($Current.PSObject.Properties.Name -contains 'InstancesFound' -and -not [bool]$Current.InstancesFound) {
        return 'NotInstalled'
    }
    if ($Current.PSObject.Properties.Name -contains 'Error' -and -not [string]::IsNullOrWhiteSpace("$($Current.Error)")) {
        return "Error: $($Current.Error)"
    }
    $items = @(if ($Current.PSObject.Properties.Name -contains 'Instances' -and $null -ne $Current.Instances) {
        @($Current.Instances)
    } else { @() })
    if ($items.Count -eq 0) {
        if ($Current.PSObject.Properties.Name -contains 'Value' -and $null -ne $Current.Value) {
            return "$($Current.Value)"
        }
        return 'NotSet'
    }
    if ($items.Count -eq 1) {
        $it = $items[0]
        if (-not [string]::IsNullOrWhiteSpace("$($it.Error)")) { return "$($it.InstanceName):Error" }
        if (-not [bool]$it.Exists) { return 'NotSet' }
        return (Format-SqlServerInstanceValue -Item $it)
    }
    $parts = foreach ($it in $items) {
        $v = if (-not [string]::IsNullOrWhiteSpace("$($it.Error)")) { 'Error' }
             elseif (-not [bool]$it.Exists) { 'NotSet' }
             else { Format-SqlServerInstanceValue -Item $it }
        "$($it.InstanceName)=$v"
    }
    return ($parts -join '; ')
}

# ---------- discovery & I/O helpers ----------
function Get-SqlServerInstalledInstance {
    if ($null -ne $script:SqlServerInstancesOverride) {
        return @($script:SqlServerInstancesOverride)
    }

    $results = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $roots = @(
        @{ InstNames = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL'; BasePrefix = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server' },
        @{ InstNames = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server\Instance Names\SQL'; BasePrefix = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SQL Server' }
    )

    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r.InstNames -ErrorAction SilentlyContinue)) { continue }
        $item = Get-Item -LiteralPath $r.InstNames -ErrorAction SilentlyContinue
        if ($null -eq $item) { continue }
        foreach ($instName in @($item.GetValueNames())) {
            if ([string]::IsNullOrWhiteSpace($instName)) { continue }
            $instId = "$($item.GetValue($instName))".Trim()
            if ([string]::IsNullOrWhiteSpace($instId)) { continue }
            if (-not $seen.Add($instName)) { continue }
            $serverTarget = if ($instName -ieq 'MSSQLSERVER') { 'localhost' } else { "localhost\$instName" }
            $regBase = Join-Path $r.BasePrefix "$instId\MSSQLServer"
            $results.Add([pscustomobject]@{
                InstanceName    = $instName
                InstanceId      = $instId
                ServerTarget    = $serverTarget
                RegBasePath     = $regBase
                SuperSocketPath = Join-Path $regBase 'SuperSocketNetLib'
            })
        }
    }

    return @($results | Sort-Object InstanceName)
}

function Invoke-SqlServerScalarQuery {
    param(
        [Parameter(Mandatory)][string]$ServerTarget,
        [Parameter(Mandatory)][string]$Query,
        [hashtable]$Parameters = @{}
    )
    if ($null -ne $script:SqlServerQueryRunner) {
        return (& $script:SqlServerQueryRunner $ServerTarget $Query $Parameters)
    }

    $connStr = "Server=$ServerTarget;Database=master;Integrated Security=True;TrustServerCertificate=True;Connect Timeout=5;"
    $conn = New-Object System.Data.SqlClient.SqlConnection($connStr)
    try {
        $conn.Open()
        $cmd = $conn.CreateCommand()
        $cmd.CommandTimeout = 10
        $cmd.CommandText = $Query
        foreach ($k in $Parameters.Keys) {
            $null = $cmd.Parameters.AddWithValue("@$k", $Parameters[$k])
        }
        $val = $cmd.ExecuteScalar()
        if ($val -is [System.DBNull]) { return $null }
        return $val
    } finally {
        if ($conn.State -ne [System.Data.ConnectionState]::Closed) {
            $conn.Close()
        }
        $conn.Dispose()
    }
}

function Get-SqlServerRegistryValue {
    param(
        [Parameter(Mandatory)][string]$RegPath,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -ne $script:SqlServerRegReader) {
        return (& $script:SqlServerRegReader $RegPath $Name)
    }
    if (-not (Test-Path -LiteralPath $RegPath -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ Exists = $false; Value = $null }
    }
    $props = Get-ItemProperty -LiteralPath $RegPath -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $props -or -not ($props.PSObject.Properties.Name -contains $Name)) {
        return [pscustomobject]@{ Exists = $false; Value = $null }
    }
    return [pscustomobject]@{ Exists = $true; Value = $props.$Name }
}

function Set-SqlServerRegistryValue {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$RegPath,
        [Parameter(Mandatory)][string]$Name,
        $Value,
        [switch]$Remove
    )
    if ($null -ne $script:SqlServerRegWriter) {
        & $script:SqlServerRegWriter $RegPath $Name $Value ([bool]$Remove)
        return
    }
    if ($Remove) {
        if (Test-Path -LiteralPath $RegPath -ErrorAction SilentlyContinue) {
            if ($PSCmdlet.ShouldProcess($RegPath, "Remove registry value $Name")) {
                Remove-ItemProperty -LiteralPath $RegPath -Name $Name -ErrorAction SilentlyContinue
            }
        }
        return
    }
    if (-not (Test-Path -LiteralPath $RegPath -ErrorAction SilentlyContinue)) {
        if ($PSCmdlet.ShouldProcess($RegPath, 'Create registry key')) {
            $null = New-Item -Path $RegPath -Force -ErrorAction Stop
        }
    }
    if ($PSCmdlet.ShouldProcess($RegPath, "Set $Name = $Value (DWord)")) {
        $null = New-ItemProperty -LiteralPath $RegPath -Name $Name -PropertyType DWord -Value ([int]$Value) -Force -ErrorAction Stop
    }
}

# ---------- provider contract ----------
function Get-SqlServerState {
    param([Parameter(Mandatory)]$Rule)

    $instances = @(Get-SqlServerInstalledInstance)
    if ($instances.Count -eq 0) {
        return [pscustomobject]@{
            Exists         = $false
            InstancesFound = $false
            Instances      = @()
            Value          = $null
            Error          = $null
            NeedsAdmin     = $false
        }
    }

    $target = "$($Rule.Target)".Trim()
    $prop = "$($Rule.Property)".Trim()
    $perInst = [System.Collections.Generic.List[object]]::new()
    $anyExists = $false
    $needsAdmin = $false

    foreach ($inst in $instances) {
        try {
            switch ($target) {
                'InstanceReg' {
                    $regPath = Resolve-SqlServerInstanceRegKey -Instance $inst -Property $prop
                    $rv = Get-SqlServerRegistryValue -RegPath $regPath -Name $prop
                    if ($rv.Exists) { $anyExists = $true }
                    $perInst.Add([pscustomobject]@{
                        InstanceName = $inst.InstanceName
                        ServerTarget = $inst.ServerTarget
                        RegPath      = $regPath
                        Exists       = [bool]$rv.Exists
                        Value        = $rv.Value
                        Error        = $null
                    })
                }
                'SpConfigure' {
                    if (-not (Test-SqlServerOptionNameValid -Name $prop)) {
                        throw "Invalid sp_configure option name: '$prop'"
                    }
                    $q = 'SELECT CAST(value_in_use AS INT) FROM sys.configurations WHERE LOWER(name) = LOWER(@optName)'
                    $val = Invoke-SqlServerScalarQuery -ServerTarget $inst.ServerTarget -Query $q -Parameters @{ optName = $prop }
                    if ($null -ne $val) {
                        $anyExists = $true
                        # Configured value: differs from value_in_use while a static option waits for a restart.
                        $qCfg = 'SELECT CAST(value AS INT) FROM sys.configurations WHERE LOWER(name) = LOWER(@cfgOptName)'
                        $cfgVal = Invoke-SqlServerScalarQuery -ServerTarget $inst.ServerTarget -Query $qCfg -Parameters @{ cfgOptName = $prop }
                        $perInst.Add([pscustomobject]@{
                            InstanceName    = $inst.InstanceName
                            ServerTarget    = $inst.ServerTarget
                            Exists          = $true
                            Value           = [int]$val
                            ConfiguredValue = if ($null -ne $cfgVal) { [int]$cfgVal } else { [int]$val }
                            Error           = $null
                        })
                    } else {
                        # Option does not exist in this SQL Server version/edition (e.g. Polybase/Hadoop)
                        $perInst.Add([pscustomobject]@{
                            InstanceName = $inst.InstanceName
                            ServerTarget = $inst.ServerTarget
                            Exists       = $false
                            Value        = 'NotPresent'
                            Error        = $null
                        })
                    }
                }
                'SecurityCheck' {
                    $q = Get-SqlServerSecurityCheckQuery -CheckName $prop
                    if ([string]::IsNullOrWhiteSpace($q)) {
                        throw "Unknown SqlServer SecurityCheck property: '$prop'"
                    }
                    $val = Invoke-SqlServerScalarQuery -ServerTarget $inst.ServerTarget -Query $q
                    $anyExists = $true
                    $normVal = if ($prop -in @('SaDisabled', 'SaRenamed')) {
                        if ($null -eq $val) { $null } else { ([int]$val -eq 1) }
                    } else {
                        if ($null -eq $val) { 0 } else { [int]$val }
                    }
                    $perInst.Add([pscustomobject]@{
                        InstanceName = $inst.InstanceName
                        ServerTarget = $inst.ServerTarget
                        Exists       = ($null -ne $normVal)
                        Value        = $normVal
                        Error        = $null
                    })
                }
                default {
                    throw "Unsupported SqlServer target: '$target'"
                }
            }
        } catch {
            $errMsg = $_.Exception.Message
            if ($errMsg -match '(?i)Access.*denied|Unauthorized|Login failed|permission was denied') {
                $needsAdmin = $true
            }
            $perInst.Add([pscustomobject]@{
                InstanceName = $inst.InstanceName
                ServerTarget = $inst.ServerTarget
                Exists       = $false
                Value        = $null
                Error        = $errMsg
            })
        }
    }

    $firstErr = ($perInst | Where-Object { -not [string]::IsNullOrWhiteSpace("$($_.Error)") } | Select-Object -First 1)
    return [pscustomobject]@{
        Exists         = $anyExists
        InstancesFound = $true
        Instances      = @($perInst)
        Value          = if ($perInst.Count -eq 1) { $perInst[0].Value } else { $null }
        Error          = if ($firstErr) { "$($firstErr.InstanceName): $($firstErr.Error)" } else { $null }
        NeedsAdmin     = $needsAdmin
    }
}

function Test-SqlServerCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current) { return $false }
    if ($Current.PSObject.Properties.Name -contains 'InstancesFound' -and -not [bool]$Current.InstancesFound) {
        return $false
    }
    $items = @(if ($Current.PSObject.Properties.Name -contains 'Instances' -and $null -ne $Current.Instances) {
        @($Current.Instances)
    } else { @() })
    if ($items.Count -eq 0) { return $false }

    $target = "$($Rule.Target)".Trim()
    $op = if ($Rule.PSObject.Properties.Name -contains 'Op' -and -not [string]::IsNullOrWhiteSpace("$($Rule.Op)")) {
        "$($Rule.Op)".Trim()
    } else { 'eq' }
    $wanted = "$($Rule.Value)".Trim()

    foreach ($it in $items) {
        if (-not [string]::IsNullOrWhiteSpace("$($it.Error)")) { return $false }
        if ($target -ieq 'SpConfigure' -and -not [bool]$it.Exists -and "$($it.Value)" -ieq 'NotPresent') {
            # Feature/option not present in this SQL Server edition/version: compliant when disabling (wanted = 0)
            if ($op -ieq 'eq' -and $wanted -eq '0') { continue }
            return $false
        }
        if (-not [bool]$it.Exists) { return $false }
        if (-not (Test-SqlServerValueMatch -ActualValue $it.Value -Op $op -WantedValue $wanted)) {
            return $false
        }
        # A static option can be compliant in use while its configured value already differs:
        # it becomes non-compliant at the next service restart, so it is not compliant now.
        if ($it.PSObject.Properties.Name -contains 'ConfiguredValue' -and $null -ne $it.ConfiguredValue -and
            -not (Test-SqlServerValueMatch -ActualValue $it.ConfiguredValue -Op $op -WantedValue $wanted)) {
            return $false
        }
    }
    return $true
}

function ConvertTo-SqlServerBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    $instSnaps = @()
    if ($Current -and $Current.PSObject.Properties.Name -contains 'Instances' -and $null -ne $Current.Instances) {
        $instSnaps = @(foreach ($it in @($Current.Instances)) {
            [ordered]@{
                InstanceName = $it.InstanceName
                ServerTarget = $it.ServerTarget
                RegPath      = if ($it.PSObject.Properties.Name -contains 'RegPath') { $it.RegPath } else { $null }
                Exists          = [bool]$it.Exists
                Value           = $it.Value
                ConfiguredValue = if ($it.PSObject.Properties.Name -contains 'ConfiguredValue') { $it.ConfiguredValue } else { $null }
            }
        })
    }

    $prev = [ordered]@{
        InstancesFound = if ($Current) { [bool]$Current.InstancesFound } else { $false }
        Instances      = $instSnaps
        # Configured values: what Rollback restores and verifies (value_in_use follows at restart).
        FormattedValue = Format-SqlServerCurrentValue -Current (Get-SqlServerConfiguredState -Current $Current)
    }

    [ordered]@{
        Provider      = 'SqlServer'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = $Rule.Property
        PreviousState = $prev
        AppliedValue  = $Rule.Value
    }
}

function Invoke-SqlServerSpConfigureSet {
    param(
        [Parameter(Mandatory)][string]$ServerTarget,
        [Parameter(Mandatory)][string]$OptionName,
        [Parameter(Mandatory)][int]$Value
    )
    if (-not (Test-SqlServerOptionNameValid -Name $OptionName)) {
        throw "Invalid sp_configure option name: '$OptionName'"
    }
    $advBefore = Invoke-SqlServerScalarQuery -ServerTarget $ServerTarget -Query "SELECT CAST(value_in_use AS INT) FROM sys.configurations WHERE LOWER(name) = 'show advanced options'"
    $needAdv = ($null -ne $advBefore -and [int]$advBefore -eq 0)
    try {
        if ($needAdv) {
            $null = Invoke-SqlServerScalarQuery -ServerTarget $ServerTarget -Query "EXEC sp_configure 'show advanced options', 1; RECONFIGURE WITH OVERRIDE;"
        }
        $escapedOpt = $OptionName.Replace("'", "''")
        $null = Invoke-SqlServerScalarQuery -ServerTarget $ServerTarget -Query "EXEC sp_configure '$escapedOpt', $Value; RECONFIGURE WITH OVERRIDE;"
    } finally {
        if ($needAdv) {
            $null = Invoke-SqlServerScalarQuery -ServerTarget $ServerTarget -Query "EXEC sp_configure 'show advanced options', 0; RECONFIGURE WITH OVERRIDE;"
        }
    }
}

function Set-SqlServerState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        $Context
    )
    $lang = if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('Language')) { "$($Context['Language'])" }
        elseif ($Context.PSObject.Properties.Name -contains 'Language') { "$($Context.Language)" }
        else { 'en' }
    } else { 'en' }
    if ($lang -notin 'en', 'bg') { $lang = 'en' }

    $target = "$($Rule.Target)".Trim()
    $prop = "$($Rule.Property)".Trim()

    if ($target -ieq 'SecurityCheck') {
        $reason = if ($lang -eq 'bg') {
            'Проверката SecurityCheck за SQL Server е само за одит (изисква ръчна административна преценка).'
        } else {
            'SQL Server SecurityCheck rule is audit-only (requires manual DBA remediation).'
        }
        return @{ Skipped = $true; Reason = $reason }
    }

    $instances = @(Get-SqlServerInstalledInstance)
    if ($instances.Count -eq 0) {
        $reason = if ($lang -eq 'bg') {
            'Няма открити локални SQL Server инстанции на тази машина.'
        } else {
            'No local SQL Server instances were discovered on this machine.'
        }
        return @{ Skipped = $true; Reason = $reason }
    }

    $wantedInt = [int]"$($Rule.Value)".Trim()
    $changed = [System.Collections.Generic.List[string]]::new()

    foreach ($inst in $instances) {
        if ($target -ieq 'InstanceReg') {
            $regPath = Resolve-SqlServerInstanceRegKey -Instance $inst -Property $prop
            if ($PSCmdlet.ShouldProcess("$($inst.InstanceName) ($regPath)", "Set $prop = $wantedInt")) {
                Set-SqlServerRegistryValue -RegPath $regPath -Name $prop -Value $wantedInt
                $changed.Add("$($inst.InstanceName)")
            }
        } elseif ($target -ieq 'SpConfigure') {
            # Skip instances where option is not present (e.g. Polybase on Express)
            $instCurr = $null
            if ($Current -and $Current.PSObject.Properties.Name -contains 'Instances') {
                $instCurr = @($Current.Instances) | Where-Object { $_.InstanceName -ieq $inst.InstanceName } | Select-Object -First 1
            }
            if ($instCurr -and -not [bool]$instCurr.Exists -and "$($instCurr.Value)" -ieq 'NotPresent' -and $wantedInt -eq 0) {
                continue
            }
            if ($PSCmdlet.ShouldProcess($inst.ServerTarget, "EXEC sp_configure '$prop', $wantedInt; RECONFIGURE WITH OVERRIDE")) {
                Invoke-SqlServerSpConfigureSet -ServerTarget $inst.ServerTarget -OptionName $prop -Value $wantedInt
                $changed.Add("$($inst.InstanceName)")
            }
        } else {
            throw "Unsupported SqlServer target: '$target'"
        }
    }

    # The service reads InstanceReg values only at startup. Static sp_configure options are
    # detected by the engine through Get-SqlServerPendingRestart (value <> value_in_use).
    return @{
        Skipped       = $false
        RestartNeeded = ($target -ieq 'InstanceReg' -and $changed.Count -gt 0)
        RestartReason = if ($changed.Count -gt 0) { Get-SqlServerRestartReason -InstanceName @($changed) -Language $lang } else { '' }
    }
}

function Restore-SqlServerState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Entry,
        $Context
    )
    $lang = if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('Language')) { "$($Context['Language'])" }
        elseif ($Context.PSObject.Properties.Name -contains 'Language') { "$($Context.Language)" }
        else { 'en' }
    } else { 'en' }
    if ($lang -notin 'en', 'bg') { $lang = 'en' }
    $prev = $Entry.PreviousState
    if ($null -eq $prev) { return }
    $target = "$($Entry.Target)".Trim()
    $prop = "$($Entry.Property)".Trim()
    if ($target -ieq 'SecurityCheck') { return }
    $restartFor = [System.Collections.Generic.List[string]]::new()

    $instList = @(if ($prev -is [System.Collections.IDictionary] -and $prev.Contains('Instances')) {
        @($prev['Instances'])
    } elseif ($prev.PSObject.Properties.Name -contains 'Instances') {
        @($prev.Instances)
    } else { @() })

    foreach ($snap in $instList) {
        $instName = "$($snap.InstanceName)"
        $srvTarget = "$($snap.ServerTarget)"
        $existed = [bool]$snap.Exists
        $oldVal = $snap.Value

        if ($target -ieq 'InstanceReg') {
            $regPath = "$($snap.RegPath)"
            if ([string]::IsNullOrWhiteSpace($regPath)) { continue }
            if (-not $existed -or $null -eq $oldVal) {
                if ($PSCmdlet.ShouldProcess("$instName ($regPath)", "Remove $prop (did not exist before Apply)")) {
                    Set-SqlServerRegistryValue -RegPath $regPath -Name $prop -Remove
                    $restartFor.Add($instName)
                }
            } else {
                if ($PSCmdlet.ShouldProcess("$instName ($regPath)", "Restore $prop = $oldVal")) {
                    Set-SqlServerRegistryValue -RegPath $regPath -Name $prop -Value ([int]$oldVal)
                    $restartFor.Add($instName)
                }
            }
        } elseif ($target -ieq 'SpConfigure') {
            # Restore the configured value (older backups have only the in-use Value).
            $hasCfg = if ($snap -is [System.Collections.IDictionary]) { $snap.Contains('ConfiguredValue') } else { $snap.PSObject.Properties.Name -contains 'ConfiguredValue' }
            if ($hasCfg -and $null -ne $snap.ConfiguredValue) { $oldVal = $snap.ConfiguredValue }
            if (-not $existed -or $null -eq $oldVal -or "$oldVal" -ieq 'NotPresent') { continue }
            if ($PSCmdlet.ShouldProcess($srvTarget, "Restore sp_configure '$prop' = $oldVal")) {
                Invoke-SqlServerSpConfigureSet -ServerTarget $srvTarget -OptionName $prop -Value ([int]$oldVal)
                # A static option keeps the old value_in_use until the service restarts.
                $q = 'SELECT CASE WHEN value <> value_in_use THEN 1 ELSE 0 END FROM sys.configurations WHERE LOWER(name) = LOWER(@pendOptName)'
                $pend = Invoke-SqlServerScalarQuery -ServerTarget $srvTarget -Query $q -Parameters @{ pendOptName = $prop }
                if ($null -ne $pend -and [int]$pend -eq 1) { $restartFor.Add($instName) }
            }
        }
    }

    if ($restartFor.Count -gt 0) {
        return @{ RestartNeeded = $true; RestartReason = (Get-SqlServerRestartReason -InstanceName @($restartFor) -Language $lang) }
    }
}
