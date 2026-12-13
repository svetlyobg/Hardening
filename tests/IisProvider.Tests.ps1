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
}
