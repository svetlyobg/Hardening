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

    Context 'my.ini encoding is preserved byte for byte' {
        BeforeAll {
            # U+2212 MINUS SIGN, as in the comment MySQL Configurator writes into my.ini
            $script:minus = [string][char]0x2212
            $script:roundTrip = {
                param([byte[]]$Bytes)
                $fmt = ConvertFrom-MySqlIniByteArray -Bytes $Bytes
                return [byte[]](ConvertTo-MySqlIniByteArray -Lines $fmt.Lines -Format $fmt)
            }
        }

        It 'decodes UTF-8 without BOM as UTF-8 and writes the same bytes back (CRLF)' {
            $text = "# range from 1 to 2^32 $($script:minus) 1`r`n[mysqld]`r`nport=3306`r`n"
            $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($text)
            $fmt = ConvertFrom-MySqlIniByteArray -Bytes $bytes
            $fmt.HasBom | Should -BeFalse
            $fmt.NewLine | Should -Be "`r`n"
            @($fmt.Lines).Count | Should -Be 3
            $fmt.Lines[0] | Should -Be "# range from 1 to 2^32 $($script:minus) 1"
            [Convert]::ToBase64String((& $script:roundTrip $bytes)) | Should -Be ([Convert]::ToBase64String($bytes))
        }

        It 'keeps a UTF-8 BOM, LF line endings and a missing final newline' {
            $bom = [System.Text.UTF8Encoding]::new($true)
            $withBom = [byte[]]($bom.GetPreamble() + $bom.GetBytes("[mysqld]`nport=3306`n# $($script:minus)`n"))
            [Convert]::ToBase64String((& $script:roundTrip $withBom)) | Should -Be ([Convert]::ToBase64String($withBom))
            (ConvertFrom-MySqlIniByteArray -Bytes $withBom).Lines[0] | Should -Be '[mysqld]'

            $noFinal = [System.Text.Encoding]::ASCII.GetBytes("[mysqld]`r`nport=3306")
            [Convert]::ToBase64String((& $script:roundTrip $noFinal)) | Should -Be ([Convert]::ToBase64String($noFinal))
        }

        It 'round-trips a legacy ANSI file that is not valid UTF-8' {
            $ansi = [byte[]](@([byte][char]'#', 0x20, 0xE9, 0xFC, 0x0D, 0x0A) + [System.Text.Encoding]::ASCII.GetBytes("[mysqld]`r`nport=3306`r`n"))
            [Convert]::ToBase64String((& $script:roundTrip $ansi)) | Should -Be ([Convert]::ToBase64String($ansi))
            @((ConvertFrom-MySqlIniByteArray -Bytes $ansi).Lines).Count | Should -Be 3
        }

        It 'leaves a Configurator-style UTF-8 my.ini identical after repeated Apply and Rollback' {
            $ini = Join-Path $TestDrive 'utf8-my.ini'
            $text = "# Other default tuning values`r`n[mysqld]`r`n# range from 1 to 2^32 $($script:minus) 1. `"Unique`"`r`nport=3306`r`nlocal_infile=ON`r`n"
            [System.IO.File]::WriteAllBytes($ini, [System.Text.UTF8Encoding]::new($false).GetBytes($text))
            $original = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($ini))

            $rules = @(
                [pscustomobject]@{ Id = 'MYSQL-001'; Target = 'mysqld'; Property = 'require_secure_transport'; Op = 'in'; Value = 'ON;1' }
                [pscustomobject]@{ Id = 'MYSQL-003'; Target = 'mysqld'; Property = 'tls_version'; Op = 'in'; Value = 'TLSv1.2,TLSv1.3' }
                [pscustomobject]@{ Id = 'MYSQL-013'; Target = 'mysqld'; Property = 'local_infile'; Op = 'in'; Value = 'OFF;0' }
            )
            for ($pass = 0; $pass -lt 3; $pass++) {
                $entries = @()
                foreach ($r in $rules) {
                    $cur = Get-MySQLState -Rule $r -ConfigPathOverride $ini
                    $entries += , (ConvertTo-MySQLBackupEntry -Rule $r -Current $cur)
                    Set-MySQLState -Rule $r -Current $cur -Context @{ Language = 'en' } | Out-Null
                }
                (Get-MySQLState -Rule $rules[0] -ConfigPathOverride $ini).Value | Should -Be 'ON'
                [array]::Reverse($entries)
                foreach ($e in $entries) {
                    # Backups go through JSON in the engine
                    Restore-MySQLState -Entry ($e | ConvertTo-Json -Depth 5 | ConvertFrom-Json) -Context @{ Language = 'en' }
                }
                [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($ini)) | Should -Be $original
            }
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

    Context 'Server version, edition and keyring' {
        It 'parses mysqld --version for Community and Enterprise' {
            $c = ConvertFrom-MySqlVersionOutput -Text 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqld.exe  Ver 8.4.9 for Win64 on x86_64 (MySQL Community Server - GPL)'
            $c.Version | Should -Be ([version]'8.4.9')
            $c.Edition | Should -Be 'Community'
            $e = ConvertFrom-MySqlVersionOutput -Text 'mysqld  Ver 8.0.36-commercial for Win64 on x86_64 (MySQL Enterprise Server - Commercial)'
            $e.Version | Should -Be ([version]'8.0.36')
            $e.Edition | Should -Be 'Enterprise'
            ConvertFrom-MySqlVersionOutput -Text 'not mysqld' | Should -BeNullOrEmpty
        }

        It 'takes mysqld.exe from quoted and unquoted service ImagePath' {
            Resolve-MySqlExePathFromImagePath '"C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqld.exe" --defaults-file="C:\x\my.ini" MySQL84' |
                Should -Be 'C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqld.exe'
            Resolve-MySqlExePathFromImagePath 'C:\mysql\bin\mysqld.exe --defaults-file=C:\mysql\my.ini MySQL' | Should -Be 'C:\mysql\bin\mysqld.exe'
        }

        It 'detects a keyring from mysqld.my next to mysqld.exe or early-plugin-load' {
            $bin = Join-Path $TestDrive 'bin'; New-Item -ItemType Directory -Path $bin -Force | Out-Null
            Test-MySqlKeyringConfigured -BinDir $bin -IniLines @('[mysqld]', 'port=3306') | Should -BeFalse
            Test-MySqlKeyringConfigured -BinDir $bin -IniLines @('[mysqld]', 'early-plugin-load=keyring_okv.dll') | Should -BeTrue
            Set-Content -LiteralPath (Join-Path $bin 'mysqld.my') -Value '{ "components": "file://component_keyring_file" }'
            Test-MySqlKeyringConfigured -BinDir $bin -IniLines @('[mysqld]') | Should -BeTrue
        }
    }

    Context 'Apply guards: options mysqld would refuse at startup' {
        BeforeAll {
            $script:c84 = [pscustomobject]@{ ServiceName = 'MySQL84'; ExePath = 'C:\x\mysqld.exe'; Version = [version]'8.4.9'; Edition = 'Community'; KeyringConfigured = $false }
            $script:c80 = [pscustomobject]@{ ServiceName = 'MySQL80'; ExePath = 'C:\x\mysqld.exe'; Version = [version]'8.0.36'; Edition = 'Community'; KeyringConfigured = $true }
            $script:e80 = [pscustomobject]@{ ServiceName = 'MySQL80'; ExePath = 'C:\x\mysqld.exe'; Version = [version]'8.0.36'; Edition = 'Enterprise'; KeyringConfigured = $true }
        }

        It 'blocks options removed in 8.4 only on 8.4 and later' {
            foreach ($p in 'ssl_fips_mode', 'default_authentication_plugin', 'default-authentication-plugin') {
                Get-MySqlApplyBlockReason -Property $p -Server $script:c84 | Should -Match 'removed in MySQL 8\.4'
                Get-MySqlApplyBlockReason -Property $p -Server $script:c80 | Should -BeNullOrEmpty
            }
        }

        It 'blocks Enterprise Audit options unless the server is Enterprise' {
            foreach ($p in 'audit_log', 'audit_log_format', 'audit_log_encryption') {
                Get-MySqlApplyBlockReason -Property $p -Server $script:c80 | Should -Match 'Enterprise Audit'
                Get-MySqlApplyBlockReason -Property $p -Server $script:e80 | Should -BeNullOrEmpty
            }
        }

        It 'blocks encryption options without a keyring' {
            foreach ($p in 'binlog_encryption', 'innodb_redo_log_encrypt', 'innodb_undo_log_encrypt', 'default_table_encryption') {
                Get-MySqlApplyBlockReason -Property $p -Server $script:c84 | Should -Match 'keyring'
                Get-MySqlApplyBlockReason -Property $p -Server $script:c80 | Should -BeNullOrEmpty
            }
        }

        It 'blocks nothing else, nothing when the server is unknown, and speaks Bulgarian' {
            foreach ($p in 'require_secure_transport', 'tls_version', 'local_infile', 'mysqlx', 'password_history') {
                Get-MySqlApplyBlockReason -Property $p -Server $script:c84 | Should -BeNullOrEmpty
            }
            Get-MySqlApplyBlockReason -Property 'ssl_fips_mode' -Server $null | Should -BeNullOrEmpty
            Get-MySqlApplyBlockReason -Property 'audit_log' -Server $script:c84 -Language bg | Should -Match 'Enterprise Audit'
            Get-MySqlRestartReason -ServiceName 'MySQL84' -Language bg | Should -Match 'MySQL84'
        }

        It 'returns the first [ERROR] line from mysqld --validate-config and removes the temp file' {
            $ini = Join-Path $TestDrive 'v-my.ini'
            $fmt = ConvertFrom-MySqlIniByteArray -Bytes ([System.Text.Encoding]::ASCII.GetBytes("[mysqld]`r`nport=3306`r`n"))
            Mock Invoke-MySqlNativeCommand {
                Test-Path -LiteralPath "$ini.hardening-validate.ini" | Should -BeTrue
                [pscustomobject]@{ ExitCode = 1; Output = "2026-12-15T20:57:23.726758Z 0 [Note] x`r`n2026-12-15T20:57:23.726758Z 0 [ERROR] [MY-000067] [Server] unknown variable 'audit_log=ON'.`r`n" }
            }
            Test-MySqlConfigCandidate -ExePath 'C:\x\mysqld.exe' -ConfigPath $ini -Lines @('[mysqld]', 'audit_log=ON') -Format $fmt |
                Should -Be "[ERROR] [MY-000067] [Server] unknown variable 'audit_log=ON'."
            Test-Path -LiteralPath "$ini.hardening-validate.ini" | Should -BeFalse

            Mock Invoke-MySqlNativeCommand { [pscustomobject]@{ ExitCode = 0; Output = '' } }
            Test-MySqlConfigCandidate -ExePath 'C:\x\mysqld.exe' -ConfigPath $ini -Lines @('[mysqld]') -Format $fmt | Should -BeNullOrEmpty
        }

        It 'runs a native command and returns exit code and stderr without throwing' {
            $r = Invoke-MySqlNativeCommand -FilePath "$env:SystemRoot\System32\cmd.exe" -Arguments '/d /c "echo to-stderr 1>&2 & exit 3"'
            $r.ExitCode | Should -Be 3
            $r.Output | Should -Match 'to-stderr'
        }

        Context 'Set-MySQLState and Restore-MySQLState on a mocked 8.4 Community server' {
            BeforeEach {
                $script:gIni = Join-Path $TestDrive 'g-my.ini'
                Set-Content -LiteralPath $script:gIni -Value @('[mysqld]', 'port=3306') -Encoding Ascii
                $script:gHash = (Get-FileHash -LiteralPath $script:gIni).Hash
                Mock Get-MySqlServerInfo { $script:c84 }
            }

            It 'skips a removed option before writing and without running mysqld' {
                Mock Test-MySqlConfigCandidate { throw 'must not validate a blocked option' }
                $rule = [pscustomobject]@{ Id = 'MYSQL-002'; Target = 'mysqld'; Property = 'ssl_fips_mode'; Op = 'in'; Value = 'ON;STRICT' }
                $cur = Get-MySQLState -Rule $rule -ConfigPathOverride $script:gIni
                $res = Set-MySQLState -Rule $rule -Current $cur -Context @{ Language = 'en' }
                $res.Skipped | Should -BeTrue
                $res.Reason | Should -Match 'removed in MySQL 8\.4'
                (Get-FileHash -LiteralPath $script:gIni).Hash | Should -Be $script:gHash
            }

            It 'skips a change that mysqld --validate-config rejects and leaves my.ini unchanged' {
                Mock Test-MySqlConfigCandidate { "[ERROR] [MY-000067] [Server] unknown variable 'tls_version=x'." }
                $rule = [pscustomobject]@{ Id = 'MYSQL-003'; Target = 'mysqld'; Property = 'tls_version'; Op = 'in'; Value = 'TLSv1.2,TLSv1.3' }
                $cur = Get-MySQLState -Rule $rule -ConfigPathOverride $script:gIni
                $res = Set-MySQLState -Rule $rule -Current $cur -Context @{ Language = 'en' }
                $res.Skipped | Should -BeTrue
                $res.Reason | Should -Match 'validate-config'
                (Get-FileHash -LiteralPath $script:gIni).Hash | Should -Be $script:gHash
            }

            It 'writes a valid change and asks for a restart of the MySQL service; Rollback too' {
                Mock Test-MySqlConfigCandidate { $null }
                $rule = [pscustomobject]@{ Id = 'MYSQL-001'; Target = 'mysqld'; Property = 'require_secure_transport'; Op = 'in'; Value = 'ON;1' }
                $cur = Get-MySQLState -Rule $rule -ConfigPathOverride $script:gIni
                $entry = ConvertTo-MySQLBackupEntry -Rule $rule -Current $cur
                $res = Set-MySQLState -Rule $rule -Current $cur -Context @{ Language = 'en' }
                $res.Skipped | Should -BeFalse
                $res.RestartNeeded | Should -BeTrue
                $res.RestartReason | Should -Match 'MySQL84'
                (Get-MySQLState -Rule $rule -ConfigPathOverride $script:gIni).Value | Should -Be 'ON'

                $rb = Restore-MySQLState -Entry $entry -Context @{ Language = 'bg' }
                $rb.RestartNeeded | Should -BeTrue
                $rb.RestartReason | Should -Match 'MySQL84'
                (Get-FileHash -LiteralPath $script:gIni).Hash | Should -Be $script:gHash
            }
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
