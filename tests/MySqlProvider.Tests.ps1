#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-SystemEnvironment.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Providers\MySQL.ps1')
}

Describe 'MySQL modular provider' {

    Context 'Provider metadata and discovery' {
        It 'returns expected provider info' {
            $info = Get-MySQLProviderInfo
            $info.Name | Should -Be 'MySQL'
            $info.SupportsApply | Should -BeTrue
            $info.OptInOnly | Should -BeFalse
        }

        It 'extracts --defaults-file from quoted and unquoted service ImagePath' {
            Resolve-MySqlConfigPathFromImagePath '"C:\Program Files\MySQL\MySQL Server 8.0\bin\mysqld.exe" --defaults-file="C:\ProgramData\MySQL\MySQL Server 8.0\my.ini" MySQL80' |
                Should -Be 'C:\ProgramData\MySQL\MySQL Server 8.0\my.ini'
            Resolve-MySqlConfigPathFromImagePath 'C:\mysql\bin\mysqld.exe --defaults-file=C:\mysql\my.ini MySQL' |
                Should -Be 'C:\mysql\my.ini'
            Resolve-MySqlConfigPathFromImagePath '"C:\Program Files\MySQL\bin\mysqld.exe" MySQL80' |
                Should -BeNullOrEmpty
        }
    }

    Context 'INI parsing and updating (pure helpers)' {
        BeforeAll {
            $script:sampleIni = @(
                '# MySQL Server Configuration'
                '[client]'
                'port=3306'
                ''
                '[mysqld]'
                'port=3306'
                'datadir="C:/ProgramData/MySQL/MySQL Server 8.0/Data"'
                'require-secure-transport = OFF  # default off'
                'tls_version=TLSv1.2,TLSv1.3'
                'max_user_connections=25'
                '; commented_out=1'
            )
        }

        It 'reads keys case-insensitively and treats hyphen and underscore as equivalent' {
            $r1 = Get-MySqlIniSectionValue -Lines $script:sampleIni -Section 'mysqld' -Key 'require_secure_transport'
            $r1.Exists | Should -BeTrue
            $r1.Value | Should -Be 'OFF'
            $r1.RawKey | Should -Be 'require-secure-transport'

            $r2 = Get-MySqlIniSectionValue -Lines $script:sampleIni -Section 'mysqld' -Key 'datadir'
            $r2.Exists | Should -BeTrue
            $r2.Value | Should -Be 'C:/ProgramData/MySQL/MySQL Server 8.0/Data'

            $r3 = Get-MySqlIniSectionValue -Lines $script:sampleIni -Section 'mysqld' -Key 'commented_out'
            $r3.Exists | Should -BeFalse
        }

        It 'updates existing keys, adds new keys in [mysqld], and removes keys cleanly' {
            $updated = ConvertTo-UpdatedMySqlIniContent -Lines $script:sampleIni -Section 'mysqld' -Key 'require_secure_transport' -Value 'ON'
            (Get-MySqlIniSectionValue -Lines $updated -Section 'mysqld' -Key 'require_secure_transport').Value | Should -Be 'ON'

            $added = ConvertTo-UpdatedMySqlIniContent -Lines $updated -Section 'mysqld' -Key 'local_infile' -Value 'OFF'
            (Get-MySqlIniSectionValue -Lines $added -Section 'mysqld' -Key 'local_infile').Value | Should -Be 'OFF'
            # [client] section remains intact
            (Get-MySqlIniSectionValue -Lines $added -Section 'client' -Key 'port').Value | Should -Be '3306'

            $removed = ConvertTo-UpdatedMySqlIniContent -Lines $added -Section 'mysqld' -Key 'local_infile' -Remove
            (Get-MySqlIniSectionValue -Lines $removed -Section 'mysqld' -Key 'local_infile').Exists | Should -BeFalse
        }
    }

    Context 'Operators and compliance evaluation' {
        It 'evaluates eq, in, between, ge, le, and absent operators accurately' {
            Test-MySqlValueCompliant -ActualValue 'ON' -ActualExists $true -Op 'in' -WantedValue 'ON;1' | Should -BeTrue
            Test-MySqlValueCompliant -ActualValue '1' -ActualExists $true -Op 'in' -WantedValue 'ON;1' | Should -BeTrue
            Test-MySqlValueCompliant -ActualValue 'OFF' -ActualExists $true -Op 'in' -WantedValue 'ON;1' | Should -BeFalse
            Test-MySqlValueCompliant -ActualValue 'TLSv1.2,TLSv1.3' -ActualExists $true -Op 'in' -WantedValue 'TLSv1.2,TLSv1.3;TLSv1.3;TLSv1.2' | Should -BeTrue
            Test-MySqlValueCompliant -ActualValue '25' -ActualExists $true -Op 'between' -WantedValue '1..50' | Should -BeTrue
            Test-MySqlValueCompliant -ActualValue '0' -ActualExists $true -Op 'between' -WantedValue '1..50' | Should -BeFalse
            Test-MySqlValueCompliant -ActualValue '5' -ActualExists $true -Op 'ge' -WantedValue '5' | Should -BeTrue
            Test-MySqlValueCompliant -ActualValue '3' -ActualExists $true -Op 'ge' -WantedValue '5' | Should -BeFalse
            Test-MySqlValueCompliant -ActualValue $null -ActualExists $false -Op 'absent' -WantedValue 'Absent' | Should -BeTrue
        }

        It 'resolves apply values deterministically for in and between operators' {
            Resolve-MySqlApplyValue -Op 'in' -WantedValue 'ON;1' | Should -Be 'ON'
            Resolve-MySqlApplyValue -Op 'in' -WantedValue 'TLSv1.2,TLSv1.3;TLSv1.3;TLSv1.2' | Should -Be 'TLSv1.2,TLSv1.3'
            Resolve-MySqlApplyValue -Op 'between' -WantedValue '1..50' | Should -Be '50'
            Resolve-MySqlApplyValue -Op 'eq' -WantedValue 'JSON' | Should -Be 'JSON'
        }

        It 'formats missing config and absent values cleanly' {
            $missing = [pscustomobject]@{ Exists = $false; ConfigFound = $false; Value = $null; NeedsAdmin = $false }
            Format-MySQLCurrentValue -Current $missing | Should -Be 'MySqlConfigNotFound'
            Test-MySQLCompliant -Rule ([pscustomobject]@{ Op = 'eq'; Value = 'ON' }) -Current $missing | Should -BeFalse

            $absent = [pscustomobject]@{ Exists = $false; ConfigFound = $true; Value = $null; NeedsAdmin = $false }
            Format-MySQLCurrentValue -Current $absent | Should -Be '<Absent>'
        }
    }

    Context 'End-to-end Apply, Backup, and Rollback on temp my.ini' {
        BeforeEach {
            $script:tmpIni = Join-Path $TestDrive 'my.ini'
            $script:tmpBak = Join-Path $TestDrive 'backup'
            New-Item -ItemType Directory -Path $script:tmpBak -Force | Out-Null
            Set-Content -LiteralPath $script:tmpIni -Value @(
                '[mysqld]'
                'require_secure_transport=OFF'
                'port=3306'
            ) -Encoding UTF8
        }

        It 'applies a setting, backs up my.ini, and rolls back to previous value' {
            $rule = [pscustomobject]@{ Id = 'MYSQL-001'; Target = 'mysqld'; Property = 'require_secure_transport'; Op = 'in'; Value = 'ON;1' }
            $cur = Get-MySQLState -Rule $rule -ConfigPathOverride $script:tmpIni
            $cur.Value | Should -Be 'OFF'
            Test-MySQLCompliant -Rule $rule -Current $cur | Should -BeFalse

            $entry = ConvertTo-MySQLBackupEntry -Rule $rule -Current $cur
            $res = Set-MySQLState -Rule $rule -Current $cur -Context @{ BackupDir = $script:tmpBak; Language = 'en' }
            $res.Skipped | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $script:tmpBak 'my.ini.bak') | Should -BeTrue

            $after = Get-MySQLState -Rule $rule -ConfigPathOverride $script:tmpIni
            $after.Value | Should -Be 'ON'
            Test-MySQLCompliant -Rule $rule -Current $after | Should -BeTrue

            Restore-MySQLState -Entry $entry -Context @{ Language = 'en' }
            $restored = Get-MySQLState -Rule $rule -ConfigPathOverride $script:tmpIni
            $restored.Value | Should -Be 'OFF'
        }

        It 'adds a missing setting and removes it on Rollback' {
            $rule = [pscustomobject]@{ Id = 'MYSQL-013'; Target = 'mysqld'; Property = 'local_infile'; Op = 'in'; Value = 'OFF;0' }
            $cur = Get-MySQLState -Rule $rule -ConfigPathOverride $script:tmpIni
            $cur.Exists | Should -BeFalse

            $entry = ConvertTo-MySQLBackupEntry -Rule $rule -Current $cur
            Set-MySQLState -Rule $rule -Current $cur -Context @{ BackupDir = $script:tmpBak; Language = 'en' } | Out-Null
            (Get-MySQLState -Rule $rule -ConfigPathOverride $script:tmpIni).Value | Should -Be 'OFF'

            Restore-MySQLState -Entry $entry -Context @{ Language = 'en' }
            (Get-MySQLState -Rule $rule -ConfigPathOverride $script:tmpIni).Exists | Should -BeFalse
        }

        It 'skips PathAcl rules during Apply (audit-only)' {
            $rule = [pscustomobject]@{ Id = 'MYSQL-018'; Target = 'PathAcl:Config'; Property = 'Acl'; Op = 'eq'; Value = 'Restricted' }
            $cur = Get-MySQLState -Rule $rule -ConfigPathOverride $script:tmpIni
            $res = Set-MySQLState -Rule $rule -Current $cur -Context @{ Language = 'en' }
            $res.Skipped | Should -BeTrue
            $res.Reason | Should -Match 'audit-only'
        }
    }

    Context 'Baseline applicability (MySqlInstalled)' {
        It 'marks MySQL applicable only when MySQL role is present' {
            $resNo = Test-BaselineApplicability -Detect 'MySqlInstalled' -Environment ([pscustomobject]@{ InstalledRoles = @('IIS') }) -Language 'en'
            $resNo.Applicable | Should -BeFalse
            $resNo.Reason | Should -Match 'MySQL Server'

            $resYes = Test-BaselineApplicability -Detect 'MySqlInstalled' -Environment ([pscustomobject]@{ InstalledRoles = @('MySQL') }) -Language 'en'
            $resYes.Applicable | Should -BeTrue
        }
    }
}
