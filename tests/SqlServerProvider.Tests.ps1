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
        Test-SqlServerCompliance -Rule $rule -Current $st | Should -BeFalse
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
        Test-SqlServerCompliance -Rule $rule -Current $before | Should -BeFalse
        Format-SqlServerCurrentValue -Current $before | Should -Be 'MSSQLSERVER=0; PROD=NotSet'

        # 2. Backup + Apply
        $bak = ConvertTo-SqlServerBackupEntry -Rule $rule -Current $before
        $applyRes = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'en' }
        $applyRes.Skipped | Should -BeFalse

        # 3. Verify compliant across both instances
        $after = Get-SqlServerState -Rule $rule
        Test-SqlServerCompliance -Rule $rule -Current $after | Should -BeTrue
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
        Test-SqlServerCompliance -Rule $rule -Current $before | Should -BeFalse
        Format-SqlServerCurrentValue -Current $before | Should -Be '1'

        $bak = ConvertTo-SqlServerBackupEntry -Rule $rule -Current $before
        $res = Set-SqlServerState -Rule $rule -Current $before -Context @{ Language = 'en' }
        $res.Skipped | Should -BeFalse

        # show advanced options must be restored to 0 after Apply
        $cfgStore['show advanced options'] | Should -Be 0
        $after = Get-SqlServerState -Rule $rule
        Test-SqlServerCompliance -Rule $rule -Current $after | Should -BeTrue

        # Rollback restores xp_cmdshell=1
        Restore-SqlServerState -Entry $bak -Context @{ Language = 'en' }
        $restored = Get-SqlServerState -Rule $rule
        Format-SqlServerCurrentValue -Current $restored | Should -Be '1'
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
        Test-SqlServerCompliance -Rule $ruleDisable -Current $st | Should -BeTrue

        $ruleEnable = [pscustomobject]@{ Id = 'SQL-CFG-018'; Target = 'SpConfigure'; Property = 'default trace enabled'; Op = 'eq'; Value = '1' }
        Test-SqlServerCompliance -Rule $ruleEnable -Current $st | Should -BeFalse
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
        Test-SqlServerCompliance -Rule $rSa -Current $stSa | Should -BeTrue

        $rAud = [pscustomobject]@{ Id = 'SQL-SEC-003'; Target = 'SecurityCheck'; Property = 'ServerAuditEnabled'; Op = 'ge'; Value = '1' }
        $stAud = Get-SqlServerState -Rule $rAud
        Test-SqlServerCompliance -Rule $rAud -Current $stAud | Should -BeTrue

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
        Test-SqlServerCompliance -Rule $rule -Current $st | Should -BeFalse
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
