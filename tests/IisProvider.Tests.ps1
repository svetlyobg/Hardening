#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-SystemEnvironment.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-HardeningProfile.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Providers\IIS.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Invoke-ModularHardening.ps1') -RulesFile 'dummy.csv'
}

Describe 'IIS 10.0 provider and baseline' {

    Context 'Provider discovery and metadata' {
        It 'registers IIS as a non-opt-in provider supporting Apply' {
            $info = Get-IISProviderInfo
            $info.Name | Should -Be 'IIS'
            $info.SupportsApply | Should -BeTrue
            $info.OptInOnly | Should -BeFalse
        }
    }

    Context 'IisInstalled baseline applicability' {
        It 'is applicable only when IIS role is present in InstalledRoles' {
            $withIis = [pscustomobject]@{ InstalledRoles = @('IIS', 'DNS') }
            $withoutIis = [pscustomobject]@{ InstalledRoles = @('HyperV') }

            (Test-BaselineApplicability -Detect 'IisInstalled' -Environment $withIis).Applicable | Should -BeTrue

            $resEn = Test-BaselineApplicability -Detect 'IisInstalled' -Environment $withoutIis -Language en
            $resEn.Applicable | Should -BeFalse
            $resEn.Reason | Should -Match 'IIS'

            $resBg = Test-BaselineApplicability -Detect 'IisInstalled' -Environment $withoutIis -Language bg
            $resBg.Applicable | Should -BeFalse
            $resBg.Reason | Should -Match 'IIS'
        }

        It 'discovers the IIS baseline with both custom-settings.csv and modular-settings.csv' {
            $avail = @(Get-AvailableBaseline)
            $iis = $avail | Where-Object { $_.Name -eq 'IIS' } | Select-Object -First 1
            $iis | Should -Not -BeNullOrEmpty
            $iis.Detect | Should -Be 'IisInstalled'
            $iis.StigFile | Should -Be 'U_MS_IIS_10-0_Y26M10_STIG.zip'
            $iis.CsvFiles.Count | Should -Be 1
            $iis.ModularFile | Should -Not -BeNullOrEmpty
            Test-Path -LiteralPath $iis.ModularFile | Should -BeTrue
        }
    }

    Context 'Target parsing and operator evaluation' {
        It 'parses Server, Site:*, AppPool:*, SamplePaths, and PathAcl targets' {
            $s = Resolve-IisRuleTarget -Target 'Server:system.webServer/directoryBrowse'
            $s.Scope | Should -Be 'Server'
            $s.Section | Should -Be 'system.webServer/directoryBrowse'

            $site = Resolve-IisRuleTarget -Target 'Site:*:system.webServer/httpErrors'
            $site.Scope | Should -Be 'Site'
            $site.SiteFilter | Should -Be '*'
            $site.Section | Should -Be 'system.webServer/httpErrors'

            $pool = Resolve-IisRuleTarget -Target 'AppPool:*'
            $pool.Scope | Should -Be 'AppPool'
            $pool.SiteFilter | Should -Be '*'

            (Resolve-IisRuleTarget -Target 'SamplePaths').Scope | Should -Be 'SamplePaths'
            $acl = Resolve-IisRuleTarget -Target 'PathAcl:%SystemDrive%\inetpub'
            $acl.Scope | Should -Be 'PathAcl'
            $acl.Section | Should -Be '%SystemDrive%\inetpub'
        }

        It 'evaluates eq, contains, absent, le_nz (numeric and TimeSpan), and no_nonadmin_write' {
            Test-IisSingleValueCompliant -ActualValue 'False' -ActualExists $true -Op 'eq' -WantedValue 'False' | Should -BeTrue
            Test-IisSingleValueCompliant -ActualValue 'True'  -ActualExists $true -Op 'eq' -WantedValue 'False' | Should -BeFalse

            Test-IisSingleValueCompliant -ActualValue 'File,ETW' -ActualExists $true -Op 'contains' -WantedValue 'File,ETW' | Should -BeTrue
            Test-IisSingleValueCompliant -ActualValue 'File'     -ActualExists $true -Op 'contains' -WantedValue 'File,ETW' | Should -BeFalse

            Test-IisSingleValueCompliant -ActualValue $null      -ActualExists $false -Op 'absent' -WantedValue 'Absent' | Should -BeTrue
            Test-IisSingleValueCompliant -ActualValue 'ASP.NET'  -ActualExists $true  -Op 'absent' -WantedValue 'Absent' | Should -BeFalse

            Test-IisSingleValueCompliant -ActualValue '4096'     -ActualExists $true -Op 'le_nz' -WantedValue '4096' | Should -BeTrue
            Test-IisSingleValueCompliant -ActualValue '0'        -ActualExists $true -Op 'le_nz' -WantedValue '4096' | Should -BeFalse
            Test-IisSingleValueCompliant -ActualValue '8192'     -ActualExists $true -Op 'le_nz' -WantedValue '4096' | Should -BeFalse

            Test-IisSingleValueCompliant -ActualValue '00:02:00' -ActualExists $true -Op 'le_nz' -WantedValue '00:02:00' | Should -BeTrue
            Test-IisSingleValueCompliant -ActualValue '00:00:00' -ActualExists $true -Op 'le_nz' -WantedValue '00:02:00' | Should -BeFalse
            Test-IisSingleValueCompliant -ActualValue '00:05:00' -ActualExists $true -Op 'le_nz' -WantedValue '00:02:00' | Should -BeFalse
            Test-IisSingleValueCompliant -ActualValue '1.05:00:00' -ActualExists $true -Op 'le_nz' -WantedValue '1.05:00:00' | Should -BeTrue

            Test-IisSingleValueCompliant -ActualValue 'Compliant' -ActualExists $true -Op 'no_nonadmin_write' -WantedValue 'Compliant' | Should -BeTrue
            Test-IisSingleValueCompliant -ActualValue 'NonAdminWrite(BUILTIN\Users:Modify)' -ActualExists $true -Op 'no_nonadmin_write' -WantedValue 'Compliant' | Should -BeFalse
        }
    }

    Context 'Site-by-site and AppPool compliance, formatting, backup, and rollback verification' {
        It 'evaluates site-by-site compliance and formats every site deterministically' {
            $rule = [pscustomobject]@{ Id = 'IIS-SITE-001'; Target = 'Site:*:system.webServer/directoryBrowse'; Property = 'enabled'; Op = 'eq'; Value = 'False' }

            $allOk = [pscustomobject]@{
                Exists = $true; Scope = 'Site'; NeedsAdmin = $false
                Sites  = @(
                    [pscustomobject]@{ Name = 'Intranet'; Exists = $true; Value = 'False' }
                    [pscustomobject]@{ Name = 'Default Web Site'; Exists = $true; Value = 'False' }
                )
            }
            Test-IISCompliant -Rule $rule -Current $allOk | Should -BeTrue
            Format-IISCurrentValue -Current $allOk | Should -Be 'Default Web Site=False; Intranet=False'

            $oneBad = [pscustomobject]@{
                Exists = $true; Scope = 'Site'; NeedsAdmin = $false
                Sites  = @(
                    [pscustomobject]@{ Name = 'Default Web Site'; Exists = $true; Value = 'False' }
                    [pscustomobject]@{ Name = 'Intranet'; Exists = $true; Value = 'True' }
                )
            }
            Test-IISCompliant -Rule $rule -Current $oneBad | Should -BeFalse
            Format-IISCurrentValue -Current $oneBad | Should -Be 'Default Web Site=False; Intranet=True'

            $bk = ConvertTo-IISBackupEntry -Rule $rule -Current $oneBad
            $bk.Provider | Should -Be 'IIS'
            $bk.PreviousState.FormattedValue | Should -Be 'Default Web Site=False; Intranet=True'
            Test-RollbackEntryRestored -Entry ([pscustomobject]$bk) -Current $oneBad | Should -BeTrue
            Test-RollbackEntryRestored -Entry ([pscustomobject]$bk) -Current $allOk | Should -BeFalse
        }

        It 'evaluates AppPool-by-AppPool compliance and formats every pool deterministically' {
            $rule = [pscustomobject]@{ Id = 'IIS-POOL-001'; Target = 'AppPool:*'; Property = 'processModel.identityType'; Op = 'eq'; Value = 'ApplicationPoolIdentity' }
            $pools = [pscustomobject]@{
                Exists = $true; Scope = 'AppPool'; NeedsAdmin = $false
                Pools  = @(
                    [pscustomobject]@{ Name = 'DefaultAppPool'; Exists = $true; Value = 'ApplicationPoolIdentity' }
                    [pscustomobject]@{ Name = 'LegacyApp'; Exists = $true; Value = 'LocalSystem' }
                )
            }
            Test-IISCompliant -Rule $rule -Current $pools | Should -BeFalse
            Format-IISCurrentValue -Current $pools | Should -Be 'DefaultAppPool=ApplicationPoolIdentity; LegacyApp=LocalSystem'
        }

        It 'detects non-admin write permissions in NTFS ACL rules' {
            $safeAcls = @(
                [pscustomobject]@{ IdentityReference = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; FileSystemRights = 'FullControl' }
                [pscustomobject]@{ IdentityReference = 'BUILTIN\Users'; AccessControlType = 'Allow'; FileSystemRights = 'ReadAndExecute' }
            )
            (Test-IisAclNonAdminWrite -AccessRules $safeAcls).Compliant | Should -BeTrue

            $unsafeAcls = @(
                [pscustomobject]@{ IdentityReference = 'BUILTIN\Users'; AccessControlType = 'Allow'; FileSystemRights = 'Modify' }
            )
            $res = Test-IisAclNonAdminWrite -AccessRules $unsafeAcls
            $res.Compliant | Should -BeFalse
            $res.Summary | Should -Match 'BUILTIN\\Users'
        }

        It 'classifies IIS SCHANNEL rules as High risk and other IIS registry rules as Medium risk' {
            $cfg = Import-HardeningProfileConfig
            $schannel = [pscustomobject]@{ Id = 'IIS-REG-003'; Set = 'IIS'; Path = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server'; Name = 'Enabled'; Value = '0' }
            $httpHdr  = [pscustomobject]@{ Id = 'IIS-REG-010'; Set = 'IIS'; Path = 'HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'; Name = 'DisableServerHeader'; Value = '2' }

            Get-RuleRiskLevel -Rule $schannel -Engine 'Registry' -Config $cfg | Should -Be 'High'
            Get-RuleRiskLevel -Rule $httpHdr  -Engine 'Registry' -Config $cfg | Should -Be 'Medium'
        }
    }

    Context 'Config location, file snapshot and Rollback restore' {
        It 'sends server-level system.web sections to the .NET root web.config and everything else to APPHOST' {
            Resolve-IisConfigPath -Scope Server -Section 'system.web/machineKey' | Should -Be 'MACHINE/WEBROOT'
            Resolve-IisConfigPath -Scope Server -Section 'System.Web/httpCookies' | Should -Be 'MACHINE/WEBROOT'
            Resolve-IisConfigPath -Scope Server -Section 'system.webServer/directoryBrowse' | Should -Be 'MACHINE/WEBROOT/APPHOST'
            Resolve-IisConfigPath -Scope Server -Section 'system.applicationHost/sites/siteDefaults/logFile' | Should -Be 'MACHINE/WEBROOT/APPHOST'
            Resolve-IisConfigPath -Scope Site -Section 'system.web/httpCookies' -SiteName 'TestSite' | Should -Be 'MACHINE/WEBROOT/APPHOST/TestSite'
        }

        It 'reads and writes every server-level IIS rule in the baseline at a valid config path' {
            $rows = @(Import-Csv -LiteralPath (Join-Path $script:repoRoot 'Microsoft\Baselines\IIS\modular-settings.csv') | Where-Object { $_.Target -like 'Server:*' })
            foreach ($r in $rows) {
                $sec = (Resolve-IisRuleTarget -Target $r.Target).Section
                $path = Resolve-IisConfigPath -Scope Server -Section $sec
                if ($sec -like 'system.web/*') { $path | Should -Be 'MACHINE/WEBROOT' -Because $r.Id }
                else { $path | Should -Be 'MACHINE/WEBROOT/APPHOST' -Because $r.Id }
            }
            # IIS 10 keeps "log file and ETW" on the site log settings, not on centralW3CLogFile
            $log = @($rows | Where-Object Id -eq 'IIS-SRV-001')[0]
            $log.Target | Should -Be 'Server:system.applicationHost/sites/siteDefaults/logFile'
            $log.Property | Should -Be 'logTargetW3C'
        }

        It 'lists IIS config files, both .NET root web.config files and each site web.config once' {
            $files = @(Get-IisConfigFileList -SystemRoot 'C:\Windows' -SitePhysicalPaths @('C:\inetpub\wwwroot\', 'C:\inetpub\testsite', 'c:\INETPUB\wwwroot', ''))
            $files | Should -Contain 'C:\Windows\System32\inetsrv\config\applicationHost.config'
            $files | Should -Contain 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config'
            $files | Should -Contain 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\Config\web.config'
            $files | Should -Contain 'C:\inetpub\testsite\web.config'
            @($files | Where-Object { $_ -ieq 'C:\inetpub\wwwroot\web.config' }).Count | Should -Be 1
            $files.Count | Should -Be 7
        }

        It 'turns a snapshot index into Copy actions for existing files and Delete actions for new ones' {
            $index = [pscustomobject]@{ Files = @(
                [pscustomobject]@{ Path = 'C:\a\applicationHost.config'; Existed = $true; Copy = '01-applicationHost.config' },
                [pscustomobject]@{ Path = 'C:\site\web.config'; Existed = $false; Copy = $null }
            ) }
            $actions = @(Get-IisFileRestoreAction -Index $index -SnapshotDir 'D:\bk\iis-config')
            $actions.Count | Should -Be 2
            $actions[0].Action | Should -Be 'Copy'
            $actions[0].Source | Should -Be 'D:\bk\iis-config\01-applicationHost.config'
            $actions[1].Action | Should -Be 'Delete'
            $actions[1].Path | Should -Be 'C:\site\web.config'
        }

        It 'restores changed files byte for byte and deletes files that Apply created' {
            $live = Join-Path $TestDrive 'live'
            $bk = Join-Path $TestDrive 'backup'
            New-Item -ItemType Directory -Path $live, $bk -Force | Out-Null
            $appHost = Join-Path $live 'applicationHost.config'
            $siteCfg = Join-Path $live 'web.config'
            Set-Content -LiteralPath $appHost -Value '<configuration><original/></configuration>' -Encoding UTF8
            $origHash = (Get-FileHash -LiteralPath $appHost).Hash

            $index = Save-IisConfigFileSnapshot -Paths @($appHost, $siteCfg) -BackupDir $bk
            Test-Path -LiteralPath $index | Should -BeTrue

            # simulate Apply: change the server config and create a site web.config
            Set-Content -LiteralPath $appHost -Value '<configuration><system.web/></configuration>' -Encoding UTF8
            Set-Content -LiteralPath $siteCfg -Value '<configuration/>' -Encoding UTF8

            Restore-IisConfigFileSnapshot -BackupDir $bk
            (Get-FileHash -LiteralPath $appHost).Hash | Should -Be $origHash
            Test-Path -LiteralPath $siteCfg | Should -BeFalse
        }

        It 'restores the snapshot once per Rollback even with several IIS entries' {
            $live = Join-Path $TestDrive 'once'
            $bk = Join-Path $TestDrive 'once-bk'
            New-Item -ItemType Directory -Path $live, $bk -Force | Out-Null
            $f = Join-Path $live 'applicationHost.config'
            Set-Content -LiteralPath $f -Value 'before' -Encoding UTF8
            $null = Save-IisConfigFileSnapshot -Paths @($f) -BackupDir $bk
            $ctx = [pscustomobject]@{ BackupDir = $bk; IisRestoreState = @{} }
            $entry = [pscustomobject]@{ Provider = 'IIS'; Id = 'IIS-SRV-005'; Target = 'Server:system.web/machineKey'; Property = 'validation'; PreviousState = [pscustomobject]@{ Exists = $true; Scope = 'Server'; Value = 'SHA1'; FormattedValue = 'SHA1' } }

            Set-Content -LiteralPath $f -Value 'after apply' -Encoding UTF8
            Restore-IISState -Entry $entry -Context $ctx
            (Get-Content -LiteralPath $f -Raw).Trim() | Should -Be 'before'
            $ctx.IisRestoreState.FilesRestored | Should -BeTrue

            # a later entry in the same Rollback must not copy the files again
            Set-Content -LiteralPath $f -Value 'changed later' -Encoding UTF8
            Restore-IISState -Entry $entry -Context $ctx
            (Get-Content -LiteralPath $f -Raw).Trim() | Should -Be 'changed later'
        }
    }

    Context 'Audit-only rules (allowUnlisted would block every file)' {
        It 'flags requestFiltering fileExtensions.allowUnlisted at any scope and letter case, EN and BG' {
            $en = Get-IisAuditOnlyReason -Section 'system.webServer/security/requestFiltering' -Property 'fileExtensions.allowUnlisted'
            $en | Should -Match '404\.7'
            $en | Should -Match 'Audit-only'
            Get-IisAuditOnlyReason -Section 'System.WebServer/Security/RequestFiltering' -Property 'FileExtensions.AllowUnlisted' | Should -Be $en
            $bg = Get-IisAuditOnlyReason -Section 'system.webServer/security/requestFiltering' -Property 'fileExtensions.allowUnlisted' -Language bg
            $bg | Should -Match '404\.7'
            $bg | Should -Not -Be $en
        }

        It 'does not flag other requestFiltering settings' {
            foreach ($p in 'allowHighBitCharacters', 'allowDoubleEscaping', 'requestLimits.maxUrl', 'verbs.allowUnlisted') {
                Get-IisAuditOnlyReason -Section 'system.webServer/security/requestFiltering' -Property $p | Should -BeNullOrEmpty
            }
            Get-IisAuditOnlyReason -Section 'system.webServer/directoryBrowse' -Property 'fileExtensions.allowUnlisted' | Should -BeNullOrEmpty
        }

        It 'Set-IISState skips IIS-SITE-008 before any backup or IIS change' {
            Mock Import-IisAdminModule { $true }
            Mock Invoke-IisConfigBackupOnce { 'should-not-run' }
            $rule = Import-Csv -LiteralPath (Join-Path $script:repoRoot 'Microsoft\Baselines\IIS\modular-settings.csv') | Where-Object Id -eq 'IIS-SITE-008'
            $current = [pscustomobject]@{ Sites = @([pscustomobject]@{ Name = 'Default Web Site'; Exists = $true; Value = 'True' }) }
            $res = Set-IISState -Rule $rule -Current $current -Context ([pscustomobject]@{ Language = 'en' }) -WarningAction SilentlyContinue
            $res.Skipped | Should -BeTrue
            $res.Reason | Should -Match '404\.7'
            Should -Invoke Invoke-IisConfigBackupOnce -Times 0 -Exactly
            Should -Invoke Import-IisAdminModule -Times 0 -Exactly
        }

        It 'the baseline CSV marks exactly the audit-only IIS rows as Audit: in the description' {
            $rows = @(Import-Csv -LiteralPath (Join-Path $script:repoRoot 'Microsoft\Baselines\IIS\modular-settings.csv') | Where-Object Type -eq 'IIS')
            $flagged = @($rows | Where-Object {
                $t = Resolve-IisRuleTarget -Target $_.Target
                $t.Scope -in 'Server', 'Site' -and (Get-IisAuditOnlyReason -Section $t.Section -Property $_.Property)
            })
            @($flagged.Id) | Should -Be @('IIS-SITE-008')
            $flagged[0].Description | Should -Match '^Audit:'
        }
    }
}
