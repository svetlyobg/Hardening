#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    $script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:ProviderPath = Join-Path $script:RepoRoot 'Microsoft\Common\Providers\SqlServer.ps1'
    $script:BaselineDir = Join-Path $script:RepoRoot 'Microsoft\Baselines\SqlServer'
    . $script:ProviderPath
}

Describe 'SqlServer Modular Provider' {
    BeforeEach {
        $script:SqlServerInstancesOverride = $null
        $script:SqlServerQueryRunner = $null
        $script:SqlServerRegReader = $null
        $script:SqlServerRegWriter = $null
    }

    AfterEach {
        $script:SqlServerInstancesOverride = $null
        $script:SqlServerQueryRunner = $null
        $script:SqlServerRegReader = $null
        $script:SqlServerRegWriter = $null
    }

    It 'exports provider metadata with SupportsApply = true and OptInOnly = false' {
        $info = Get-SqlServerProviderInfo
        $info.Name | Should -Be 'SqlServer'
        $info.SupportsApply | Should -BeTrue
        $info.OptInOnly | Should -BeFalse
    }

    It 'validates sp_configure option names and rejects SQL injection payloads' {
        Test-SqlServerOptionNameValid -Name 'xp_cmdshell' | Should -BeTrue
        Test-SqlServerOptionNameValid -Name 'Ole Automation Procedures' | Should -BeTrue
        Test-SqlServerOptionNameValid -Name "xp_cmdshell'; DROP TABLE x;--" | Should -BeFalse
        Test-SqlServerOptionNameValid -Name '' | Should -BeFalse
    }

    It 'routes InstanceReg properties to the correct instance registry subkey' {
        $inst = [pscustomobject]@{
            InstanceName    = 'MSSQLSERVER'
            RegBasePath     = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQLServer'
            SuperSocketPath = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQLServer\SuperSocketNetLib'
        }
        Resolve-SqlServerInstanceRegKey -Instance $inst -Property 'ForceEncryption' | Should -Be $inst.SuperSocketPath
        Resolve-SqlServerInstanceRegKey -Instance $inst -Property 'HideInstance' | Should -Be $inst.SuperSocketPath
        Resolve-SqlServerInstanceRegKey -Instance $inst -Property 'AuditLevel' | Should -Be $inst.RegBasePath
        Resolve-SqlServerInstanceRegKey -Instance $inst -Property 'LoginMode' | Should -Be $inst.RegBasePath
    }

    It 'evaluates eq, ne, ge, le and boolean/numeric normalization accurately' {
        Test-SqlServerValueMatch -ActualValue 1 -Op 'eq' -WantedValue '1' | Should -BeTrue
        Test-SqlServerValueMatch -ActualValue $true -Op 'eq' -WantedValue 'True' | Should -BeTrue
        Test-SqlServerValueMatch -ActualValue 1 -Op 'eq' -WantedValue 'True' | Should -BeTrue
        Test-SqlServerValueMatch -ActualValue 0 -Op 'eq' -WantedValue 'True' | Should -BeFalse
        Test-SqlServerValueMatch -ActualValue 2 -Op 'ge' -WantedValue '1' | Should -BeTrue
        Test-SqlServerValueMatch -ActualValue 0 -Op 'ge' -WantedValue '1' | Should -BeFalse
        Test-SqlServerValueMatch -ActualValue 0 -Op 'le' -WantedValue '0' | Should -BeTrue
        Test-SqlServerValueMatch -ActualValue 1 -Op 'ne' -WantedValue '0' | Should -BeTrue
    }

    It 'returns NotInstalled cleanly when no SQL Server instances are discovered' {
        $script:SqlServerInstancesOverride = @()
        $rule = [pscustomobject]@{ Id = 'SQL-REG-001'; Target = 'InstanceReg'; Property = 'ForceEncryption'; Op = 'eq'; Value = '1' }
        $st = Get-SqlServerState -Rule $rule
        $st.InstancesFound | Should -BeFalse
        Format-SqlServerCurrentValue -Current $st | Should -Be 'NotInstalled'
        Test-SqlServerCompliant -Rule $rule -Current $st | Should -BeFalse
    }

    It 'supports multi-instance InstanceReg Audit, Apply, Backup, and verified Rollback' {
        $inst1 = [pscustomobject]@{
            InstanceName    = 'MSSQLSERVER'
            InstanceId      = 'MSSQL16.MSSQLSERVER'
            ServerTarget    = 'localhost'
            RegBasePath     = 'MOCK:\MSSQL16.MSSQLSERVER\MSSQLServer'
            SuperSocketPath = 'MOCK:\MSSQL16.MSSQLSERVER\MSSQLServer\SuperSocketNetLib'
        }
        $inst2 = [pscustomobject]@{
            InstanceName    = 'PROD'
            InstanceId      = 'MSSQL15.PROD'
            ServerTarget    = 'localhost\PROD'
            RegBasePath     = 'MOCK:\MSSQL15.PROD\MSSQLServer'
            SuperSocketPath = 'MOCK:\MSSQL15.PROD\MSSQLServer\SuperSocketNetLib'
        }
        $script:SqlServerInstancesOverride = @($inst1, $inst2)

        # In-memory mock registry: inst1 has ForceEncryption=0, inst2 does not have the value set
        $mockReg = @{
            "$($inst1.SuperSocketPath)|ForceEncryption" = 0
        }
        $script:SqlServerRegReader = {
            param($path, $name)
            $k = "$path|$name"
            if ($mockReg.ContainsKey($k)) {
                return [pscustomobject]@{ Exists = $true; Value = $mockReg[$k] }
            }
            return [pscustomobject]@{ Exists = $false; Value = $null }
        }
        $script:SqlServerRegWriter = {
            param($path, $name, $val, $remove)
            $k = "$path|$name"
            if ($remove) { $null = $mockReg.Remove($k) }
            else { $mockReg[$k] = [int]$val }
        }

        $rule = [pscustomobject]@{ Id = 'SQL-REG-001'; Target = 'InstanceReg'; Property = 'ForceEncryption'; Op = 'eq'; Value = '1' }

        # 1. Audit before Apply
        $before = Get-SqlServerState -Rule $rule
        Test-SqlServerCompliant -Rule $rule -Current $before | Should -BeFalse
        Format-SqlServerCurrentValue -Current $before | Should -Be 'MSSQLSERVER=0; PROD=NotSet'

        # 2. Backup + Apply
        $bak = ConvertTo-SqlServerBackupEntry -Rule $rule -Current $before
        $applyRes = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'en' }
        $applyRes.Skipped | Should -BeFalse

        # 3. Verify compliant across both instances
        $after = Get-SqlServerState -Rule $rule
        Test-SqlServerCompliant -Rule $rule -Current $after | Should -BeTrue
        Format-SqlServerCurrentValue -Current $after | Should -Be 'MSSQLSERVER=1; PROD=1'

        # 4. Rollback and verify exact original state (0 on MSSQLSERVER, removed on PROD)
        Restore-SqlServerState -Entry $bak -Context @{ Language = 'en' }
        $restored = Get-SqlServerState -Rule $rule
        Format-SqlServerCurrentValue -Current $restored | Should -Be 'MSSQLSERVER=0; PROD=NotSet'
    }

    It 'supports SpConfigure Audit, Apply (toggling show advanced options), and Rollback' {
        $inst = [pscustomobject]@{
            InstanceName    = 'MSSQLSERVER'
            InstanceId      = 'MSSQL16.MSSQLSERVER'
            ServerTarget    = 'localhost'
            RegBasePath     = 'MOCK:\MSSQL16.MSSQLSERVER\MSSQLServer'
            SuperSocketPath = 'MOCK:\MSSQL16.MSSQLSERVER\MSSQLServer\SuperSocketNetLib'
        }
        $script:SqlServerInstancesOverride = @($inst)

        $cfgStore = @{
            'show advanced options' = 0
            'xp_cmdshell'           = 1
        }
        $executedSql = [System.Collections.Generic.List[string]]::new()
        $script:SqlServerQueryRunner = {
            param($srv, $query, $params)
            $null = $srv
            $executedSql.Add($query)
            if ($query -match "LOWER\(name\) = 'show advanced options'") {
                return $cfgStore['show advanced options']
            }
            if ($query -match 'LOWER\(name\) = LOWER\(@optName\)') {
                $n = "$($params['optName'])".ToLowerInvariant()
                if ($cfgStore.ContainsKey($n)) { return $cfgStore[$n] }
                return $null
            }
            if ($query -match "EXEC sp_configure '([^']+)',\s*(-?\d+)") {
                $opt = $Matches[1].ToLowerInvariant()
                $val = [int]$Matches[2]
                $cfgStore[$opt] = $val
                return $null
            }
            return $null
        }

        $rule = [pscustomobject]@{ Id = 'SQL-CFG-001'; Target = 'SpConfigure'; Property = 'xp_cmdshell'; Op = 'eq'; Value = '0' }
        $before = Get-SqlServerState -Rule $rule
        Test-SqlServerCompliant -Rule $rule -Current $before | Should -BeFalse
        Format-SqlServerCurrentValue -Current $before | Should -Be '1'

        $bak = ConvertTo-SqlServerBackupEntry -Rule $rule -Current $before
        $res = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'en' }
        $res.Skipped | Should -BeFalse

        # show advanced options must be restored to 0 after Apply
        $cfgStore['show advanced options'] | Should -Be 0
        $after = Get-SqlServerState -Rule $rule
        Test-SqlServerCompliant -Rule $rule -Current $after | Should -BeTrue

        # Rollback restores xp_cmdshell=1
        Restore-SqlServerState -Entry $bak -Context @{ Language = 'en' }
        $restored = Get-SqlServerState -Rule $rule
        Format-SqlServerCurrentValue -Current $restored | Should -Be '1'
    }

    It 'names the database engine service per instance and builds EN/BG restart reasons' {
        Get-SqlServerServiceName -InstanceName 'MSSQLSERVER' | Should -Be 'MSSQLSERVER'
        Get-SqlServerServiceName -InstanceName 'SQLEXPRESS' | Should -Be 'MSSQL$SQLEXPRESS'
        Get-SqlServerRestartReason -InstanceName @('MSSQLSERVER', 'PROD') -Language 'en' |
            Should -Be 'Set; takes effect after restarting the SQL Server service (MSSQLSERVER, MSSQL$PROD).'
        Get-SqlServerRestartReason -InstanceName @('SQLEXPRESS') -Language 'bg' | Should -Match 'рестарт.*MSSQL\$SQLEXPRESS'
    }

    Context 'service restart handling' {
        BeforeEach {
            $script:inst = [pscustomobject]@{
                InstanceName = 'SQLEXPRESS'; InstanceId = 'MSSQL17.SQLEXPRESS'; ServerTarget = 'localhost\SQLEXPRESS'
                RegBasePath = 'MOCK:\Reg'; SuperSocketPath = 'MOCK:\Reg\SuperSocketNetLib'
            }
            $script:SqlServerInstancesOverride = @($script:inst)
            # sys.configurations mock: value (configured), value_in_use, is_dynamic
            $script:cfg = @{
                'show advanced options' = @{ Value = 0; InUse = 0; Dynamic = $true }
                'remote access'         = @{ Value = 1; InUse = 1; Dynamic = $false }
                'xp_cmdshell'           = @{ Value = 1; InUse = 1; Dynamic = $true }
            }
            $script:SqlServerQueryRunner = {
                param($srv, $q, $p)
                $null = $srv
                if ($q -match "LOWER\(name\) = 'show advanced options'") { return $script:cfg['show advanced options'].InUse }
                if ($q -match "EXEC sp_configure '([^']+)',\s*(-?\d+)") {
                    $o = $script:cfg[$Matches[1].ToLowerInvariant()]
                    $o.Value = [int]$Matches[2]
                    if ($o.Dynamic) { $o.InUse = $o.Value }
                    return $null
                }
                $name = "$(@($p.Values)[0])".ToLowerInvariant()
                if (-not $script:cfg.ContainsKey($name)) { return $null }
                $o = $script:cfg[$name]
                if ($q -match 'value <> value_in_use') { return [int]($o.Value -ne $o.InUse) }
                if ($q -match 'value_in_use AS INT') { return $o.InUse }
                if ($q -match 'CAST\(value AS INT\)') { return $o.Value }
                return $null
            }
        }

        It 'reports a static sp_configure option as pending restart after Apply, then compliant after the restart' {
            $rule = [pscustomobject]@{ Id = 'SQL-CFG-005'; Target = 'SpConfigure'; Property = 'Remote Access'; Op = 'eq'; Value = '0' }
            $before = Get-SqlServerState -Rule $rule
            Get-SqlServerPendingRestart -Rule $rule -Current $before | Should -BeNullOrEmpty
            $bak = ConvertTo-SqlServerBackupEntry -Rule $rule -Current $before

            $res = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'en' }
            $res.RestartNeeded | Should -BeFalse   # sp_configure: the engine asks Get-SqlServerPendingRestart
            $after = Get-SqlServerState -Rule $rule
            $after.Instances[0].Value | Should -Be 1
            $after.Instances[0].ConfiguredValue | Should -Be 0
            Test-SqlServerCompliant -Rule $rule -Current $after | Should -BeFalse
            Test-SqlServerCompliant -Rule $rule -Current (Get-SqlServerConfiguredState -Current $after) | Should -BeTrue
            Get-SqlServerPendingRestart -Rule $rule -Current $after -Language 'en' | Should -Match 'MSSQL\$SQLEXPRESS'
            Get-SqlServerPendingRestart -Rule $rule -Current $after -Language 'bg' | Should -Match 'рестарт'

            # service restart
            $script:cfg['remote access'].InUse = $script:cfg['remote access'].Value
            $restarted = Get-SqlServerState -Rule $rule
            Test-SqlServerCompliant -Rule $rule -Current $restarted | Should -BeTrue
            Get-SqlServerPendingRestart -Rule $rule -Current $restarted | Should -BeNullOrEmpty

            # Rollback writes the old configured value and says a restart is needed
            $rb = Restore-SqlServerState -Entry $bak -Context @{ Language = 'en' }
            $rb.RestartNeeded | Should -BeTrue
            $rb.RestartReason | Should -Match 'MSSQL\$SQLEXPRESS'
            $rolled = Get-SqlServerState -Rule $rule
            Format-SqlServerCurrentValue -Current $rolled | Should -Be '0 -> 1'
            Format-SqlServerCurrentValue -Current (Get-SqlServerConfiguredState -Current $rolled) | Should -Be '1'

            # Compliant in use but configured back to 1: DIFF now (not OK, not pending), so Audit
            # warns before the restart and Apply sets the configured value again.
            Test-SqlServerCompliant -Rule $rule -Current $rolled | Should -BeFalse
            Get-SqlServerPendingRestart -Rule $rule -Current $rolled | Should -BeNullOrEmpty
        }

        It 'backs up and restores the configured value of an option that is pending a restart' {
            $rule = [pscustomobject]@{ Id = 'SQL-CFG-005'; Target = 'SpConfigure'; Property = 'Remote Access'; Op = 'eq'; Value = '0' }
            # in use 0, configured 1 (e.g. after a Rollback, before the restart)
            $script:cfg['remote access'].Value = 1
            $script:cfg['remote access'].InUse = 0
            $before = Get-SqlServerState -Rule $rule
            $bak = ConvertTo-SqlServerBackupEntry -Rule $rule -Current $before
            $bak.PreviousState.FormattedValue | Should -Be '1'
            $bak.PreviousState.Instances[0].ConfiguredValue | Should -Be 1

            $null = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'en' }
            $after = Get-SqlServerState -Rule $rule
            Test-SqlServerCompliant -Rule $rule -Current $after | Should -BeTrue
            $script:cfg['remote access'].Value | Should -Be 0

            $null = Restore-SqlServerState -Entry $bak -Context @{ Language = 'en' }
            $script:cfg['remote access'].Value | Should -Be 1
        }

        It 'restores the in-use Value from backups written before ConfiguredValue existed' {
            $entry = [pscustomobject]@{
                Provider = 'SqlServer'; Id = 'SQL-CFG-005'; Target = 'SpConfigure'; Property = 'Remote Access'
                PreviousState = [pscustomobject]@{
                    InstancesFound = $true; FormattedValue = '1'
                    Instances = @([pscustomobject]@{ InstanceName = 'SQLEXPRESS'; ServerTarget = 'localhost\SQLEXPRESS'; RegPath = $null; Exists = $true; Value = 1 })
                }
            }
            $script:cfg['remote access'].Value = 0
            $null = Restore-SqlServerState -Entry $entry -Context @{ Language = 'en' }
            $script:cfg['remote access'].Value | Should -Be 1
        }

        It 'does not report a dynamic sp_configure option as pending' {
            $rule = [pscustomobject]@{ Id = 'SQL-CFG-001'; Target = 'SpConfigure'; Property = 'xp_cmdshell'; Op = 'eq'; Value = '0' }
            $before = Get-SqlServerState -Rule $rule
            $bak = ConvertTo-SqlServerBackupEntry -Rule $rule -Current $before
            $null = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'en' }
            $after = Get-SqlServerState -Rule $rule
            Test-SqlServerCompliant -Rule $rule -Current $after | Should -BeTrue
            Get-SqlServerPendingRestart -Rule $rule -Current $after | Should -BeNullOrEmpty
            Restore-SqlServerState -Entry $bak -Context @{ Language = 'en' } | Should -BeNullOrEmpty
        }

        It 'reports InstanceReg changes as needing a restart, but not under -WhatIf' {
            $mockReg = @{ 'MOCK:\Reg\SuperSocketNetLib|ForceEncryption' = 0 }
            $script:SqlServerRegReader = {
                param($path, $name)
                $k = "$path|$name"
                if ($mockReg.ContainsKey($k)) { return [pscustomobject]@{ Exists = $true; Value = $mockReg[$k] } }
                return [pscustomobject]@{ Exists = $false; Value = $null }
            }
            $script:SqlServerRegWriter = {
                param($path, $name, $val, $remove)
                if ($remove) { $null = $mockReg.Remove("$path|$name") } else { $mockReg["$path|$name"] = [int]$val }
            }
            $rule = [pscustomobject]@{ Id = 'SQL-REG-001'; Target = 'InstanceReg'; Property = 'ForceEncryption'; Op = 'eq'; Value = '1' }
            $before = Get-SqlServerState -Rule $rule
            $bak = ConvertTo-SqlServerBackupEntry -Rule $rule -Current $before

            $dry = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'en' } -WhatIf
            $dry.RestartNeeded | Should -BeFalse
            $mockReg['MOCK:\Reg\SuperSocketNetLib|ForceEncryption'] | Should -Be 0

            $res = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'bg' }
            $res.RestartNeeded | Should -BeTrue
            $res.RestartReason | Should -Match 'MSSQL\$SQLEXPRESS'
            Get-SqlServerPendingRestart -Rule $rule -Current (Get-SqlServerState -Rule $rule) | Should -BeNullOrEmpty

            $rb = Restore-SqlServerState -Entry $bak -Context @{ Language = 'en' }
            $rb.RestartNeeded | Should -BeTrue
        }
    }

    It 'treats missing SpConfigure options as compliant when expected value is 0 (disabled)' {
        $inst = [pscustomobject]@{
            InstanceName = 'SQLEXPRESS'; InstanceId = 'MSSQL16.SQLEXPRESS'; ServerTarget = 'localhost\SQLEXPRESS'
            RegBasePath = 'MOCK:\Reg'; SuperSocketPath = 'MOCK:\Reg\SuperSocketNetLib'
        }
        $script:SqlServerInstancesOverride = @($inst)
        $script:SqlServerQueryRunner = { return $null }

        $ruleDisable = [pscustomobject]@{ Id = 'SQL-CFG-014'; Target = 'SpConfigure'; Property = 'Hadoop Connectivity'; Op = 'eq'; Value = '0' }
        $st = Get-SqlServerState -Rule $ruleDisable
        Test-SqlServerCompliant -Rule $ruleDisable -Current $st | Should -BeTrue

        $ruleEnable = [pscustomobject]@{ Id = 'SQL-CFG-018'; Target = 'SpConfigure'; Property = 'default trace enabled'; Op = 'eq'; Value = '1' }
        Test-SqlServerCompliant -Rule $ruleEnable -Current $st | Should -BeFalse
    }

    It 'evaluates SecurityCheck rules and skips Apply as audit-only in EN and BG' {
        $inst = [pscustomobject]@{
            InstanceName = 'MSSQLSERVER'; InstanceId = 'MSSQL16.MSSQLSERVER'; ServerTarget = 'localhost'
            RegBasePath = 'MOCK:\Reg'; SuperSocketPath = 'MOCK:\Reg\SuperSocketNetLib'
        }
        $script:SqlServerInstancesOverride = @($inst)
        $script:SqlServerQueryRunner = {
            param($srv, $q, $p)
            $null = $srv, $p
            if ($q -match 'is_disabled = 1') { return 1 }
            if ($q -match 'sys\.server_audits') { return 2 }
            if ($q -match 'is_trustworthy_on') { return 0 }
            return 0
        }

        $rSa = [pscustomobject]@{ Id = 'SQL-SEC-001'; Target = 'SecurityCheck'; Property = 'SaDisabled'; Op = 'eq'; Value = 'True' }
        $stSa = Get-SqlServerState -Rule $rSa
        Test-SqlServerCompliant -Rule $rSa -Current $stSa | Should -BeTrue

        $rAud = [pscustomobject]@{ Id = 'SQL-SEC-003'; Target = 'SecurityCheck'; Property = 'ServerAuditEnabled'; Op = 'ge'; Value = '1' }
        $stAud = Get-SqlServerState -Rule $rAud
        Test-SqlServerCompliant -Rule $rAud -Current $stAud | Should -BeTrue

        $skipEn = Set-SqlServerState -Rule $rSa -Current $stSa -Context @{ Language = 'en' }
        $skipEn.Skipped | Should -BeTrue
        $skipEn.Reason | Should -Match 'audit-only'

        $skipBg = Set-SqlServerState -Rule $rSa -Current $stSa -Context @{ Language = 'bg' }
        $skipBg.Skipped | Should -BeTrue
        $skipBg.Reason | Should -Match 'само за одит'
    }

    It 'captures SQL login errors cleanly and sets NeedsAdmin on permission failures' {
        $inst = [pscustomobject]@{
            InstanceName = 'MSSQLSERVER'; InstanceId = 'MSSQL16.MSSQLSERVER'; ServerTarget = 'localhost'
            RegBasePath = 'MOCK:\Reg'; SuperSocketPath = 'MOCK:\Reg\SuperSocketNetLib'
        }
        $script:SqlServerInstancesOverride = @($inst)
        $script:SqlServerQueryRunner = { throw 'Login failed for user DOMAIN\User.' }

        $rule = [pscustomobject]@{ Id = 'SQL-CFG-001'; Target = 'SpConfigure'; Property = 'xp_cmdshell'; Op = 'eq'; Value = '0' }
        $st = Get-SqlServerState -Rule $rule
        $st.NeedsAdmin | Should -BeTrue
        $st.Error | Should -Match 'Login failed'
        Test-SqlServerCompliant -Rule $rule -Current $st | Should -BeFalse
    }

    It 'validates Microsoft/Baselines/SqlServer/modular-settings.csv has valid targets and properties' {
        $csvPath = Join-Path $script:BaselineDir 'modular-settings.csv'
        Test-Path -LiteralPath $csvPath | Should -BeTrue
        $rows = @(Import-Csv -LiteralPath $csvPath)
        $rows.Count | Should -BeGreaterOrEqual 30

        foreach ($r in ($rows | Where-Object { $_.Type -eq 'SqlServer' })) {
            $r.Target | Should -BeIn @('InstanceReg', 'SpConfigure', 'SecurityCheck')
            if ($r.Target -eq 'SpConfigure') {
                Test-SqlServerOptionNameValid -Name $r.Property | Should -BeTrue
            } elseif ($r.Target -eq 'SecurityCheck') {
                Get-SqlServerSecurityCheckQuery -CheckName $r.Property | Should -Not -BeNullOrEmpty
            }
        }
    }
}
