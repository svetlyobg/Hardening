#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $repoRoot 'Microsoft\Common\Get-SystemEnvironment.ps1')
}

Describe 'Get-SystemEnvironment pure helpers' {

    Context 'ConvertFrom-DsregcmdOutput' {
        It 'detects Workgroup when both AzureAdJoined and DomainJoined are NO' {
            $lines = @(
                '    AzureAdJoined : NO'
                '    EnterpriseJoined : NO'
                '    DomainJoined : NO'
            )
            $res = ConvertFrom-DsregcmdOutput -Lines $lines
            $res.AzureAdJoined | Should -BeFalse
            $res.DomainJoined  | Should -BeFalse
            $res.JoinType      | Should -Be 'Workgroup'
        }

        It 'detects DomainJoined when only DomainJoined is YES' {
            $lines = @(
                '    AzureAdJoined : NO'
                '    DomainJoined : YES'
            )
            $res = ConvertFrom-DsregcmdOutput -Lines $lines
            $res.AzureAdJoined | Should -BeFalse
            $res.DomainJoined  | Should -BeTrue
            $res.JoinType      | Should -Be 'DomainJoined'
        }

        It 'detects EntraJoined when only AzureAdJoined is YES' {
            $lines = @(
                '    AzureAdJoined : YES'
                '    DomainJoined : NO'
            )
            $res = ConvertFrom-DsregcmdOutput -Lines $lines
            $res.AzureAdJoined | Should -BeTrue
            $res.DomainJoined  | Should -BeFalse
            $res.JoinType      | Should -Be 'EntraJoined'
        }

        It 'detects HybridJoined when both AzureAdJoined and DomainJoined are YES' {
            $lines = @(
                '    AzureAdJoined : YES'
                '    DomainJoined : YES'
            )
            $res = ConvertFrom-DsregcmdOutput -Lines $lines
            $res.AzureAdJoined | Should -BeTrue
            $res.DomainJoined  | Should -BeTrue
            $res.JoinType      | Should -Be 'HybridJoined'
        }

        It 'handles empty input gracefully as Workgroup' {
            $res = ConvertFrom-DsregcmdOutput -Lines @()
            $res.JoinType | Should -Be 'Workgroup'
        }
    }

    Context 'Get-VirtualizationPlatform' {
        It 'detects <ExpectedPlatform> (IsVirtual=<ExpectedVirtual>) for <Manufacturer> / <Model>' -TestCases @(
            @{ Manufacturer = 'Microsoft Corporation'; Model = 'Virtual Machine';          ExpectedPlatform = 'Hyper-V';    ExpectedVirtual = $true }
            @{ Manufacturer = 'Microsoft Corporation'; Model = 'Azure Virtual Machine';    ExpectedPlatform = 'Azure';      ExpectedVirtual = $true }
            @{ Manufacturer = 'VMware, Inc.';          Model = 'VMware Virtual Platform';  ExpectedPlatform = 'VMware';     ExpectedVirtual = $true }
            @{ Manufacturer = 'innotek GmbH';          Model = 'VirtualBox';               ExpectedPlatform = 'VirtualBox'; ExpectedVirtual = $true }
            @{ Manufacturer = 'QEMU';                  Model = 'Standard PC (Q35)';        ExpectedPlatform = 'KVM/QEMU';   ExpectedVirtual = $true }
            @{ Manufacturer = 'Amazon EC2';            Model = 'c6i.large';                ExpectedPlatform = 'AWS/Xen';    ExpectedVirtual = $true }
            @{ Manufacturer = 'Dell Inc.';             Model = 'XPS 15 9530';              ExpectedPlatform = 'Physical';   ExpectedVirtual = $false }
        ) {
            param($Manufacturer, $Model, $ExpectedPlatform, $ExpectedVirtual)
            $res = Get-VirtualizationPlatform -Manufacturer $Manufacturer -Model $Model
            $res.Platform  | Should -Be $ExpectedPlatform
            $res.IsVirtual | Should -Be $ExpectedVirtual
        }
    }

    Context 'Test-RuleApplicability' {
        BeforeAll {
            $script:serverIisEnv = [pscustomobject]@{
                IsServer         = $true
                IsHome           = $false
                InstallationType = 'ServerCore'
                IsDC             = $false
                JoinType         = 'DomainJoined'
                IsVirtual        = $true
                InstalledRoles   = @('IIS', 'DNS')
            }
            $script:homeWorkgroupEnv = [pscustomobject]@{
                IsServer         = $false
                IsHome           = $true
                InstallationType = 'DesktopExperience'
                IsDC             = $false
                JoinType         = 'Workgroup'
                IsVirtual        = $false
                InstalledRoles   = @()
            }
        }

        It 'returns true when AppliesTo is empty or All' {
            Test-RuleApplicability -Rule ([pscustomobject]@{ Id = 'R1'; AppliesTo = '' }) -Environment $script:homeWorkgroupEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ Id = 'R2'; AppliesTo = 'All' }) -Environment $script:homeWorkgroupEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ Id = 'R3' }) -Environment $script:homeWorkgroupEnv | Should -BeTrue
        }

        It 'matches single environment and role tags correctly' {
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'IIS' }) -Environment $script:serverIisEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'IIS' }) -Environment $script:homeWorkgroupEnv | Should -BeFalse
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'ServerCore' }) -Environment $script:serverIisEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'DC' }) -Environment $script:serverIisEnv | Should -BeFalse
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'Workgroup' }) -Environment $script:homeWorkgroupEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'VM' }) -Environment $script:serverIisEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'Physical' }) -Environment $script:homeWorkgroupEnv | Should -BeTrue
        }

        It 'supports AND (+) and OR (,) tag combinations' {
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'Server+IIS' }) -Environment $script:serverIisEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'Server+ADDS' }) -Environment $script:serverIisEnv | Should -BeFalse
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'DC,IIS' }) -Environment $script:serverIisEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'DC,Entra' }) -Environment $script:serverIisEnv | Should -BeFalse
        }

        It 'accepts the Role: prefix used by the baseline CSVs (any case)' {
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'Role:IIS' }) -Environment $script:serverIisEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'role:iis' }) -Environment $script:serverIisEnv | Should -BeTrue
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'Role:IIS' }) -Environment $script:homeWorkgroupEnv | Should -BeFalse
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'Role:SqlServer' }) -Environment $script:serverIisEnv | Should -BeFalse
            Test-RuleApplicability -Rule ([pscustomobject]@{ AppliesTo = 'Server+Role:DNS' }) -Environment $script:serverIisEnv | Should -BeTrue
        }

        It 'makes every Role: rule in the baseline modular CSVs applicable when that role is installed' {
            $repoRoot = Split-Path -Parent $PSScriptRoot
            $rows = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'Microsoft\Baselines') -Recurse -Filter 'modular-settings.csv' |
                ForEach-Object { Import-Csv -LiteralPath $_.FullName } | Where-Object { $_.AppliesTo -match '^Role:' })
            $rows.Count | Should -BeGreaterThan 0
            $notApplicable = @($rows | Where-Object {
                $role = ($_.AppliesTo -replace '^Role:', '').Trim()
                $env = [pscustomobject]@{ IsServer = $true; IsDC = $false; InstalledRoles = @($role) }
                -not (Test-RuleApplicability -Rule $_ -Environment $env)
            } | ForEach-Object { "$($_.Id): $($_.AppliesTo)" })
            $notApplicable | Should -BeNullOrEmpty
        }
    }

    Context 'Get-JoinCompatibilityWarning' {
        It 'returns both Hybrid and Domain-member warnings when HybridJoined + DomainMember + Apply' {
            $hybridMember = [pscustomobject]@{
                JoinType       = 'HybridJoined'
                IsDomainMember = $true
                RoleName       = 'Domain Member (Workstation)'
            }
            $warningsEn = @(Get-JoinCompatibilityWarning -Environment $hybridMember -Mode 'Apply' -Language 'en')
            $warningsEn.Count | Should -Be 2
            ($warningsEn -join ' ') | Should -Match 'Hybrid joined'
            ($warningsEn -join ' ') | Should -Match 'domain member'

            $warningsBg = @(Get-JoinCompatibilityWarning -Environment $hybridMember -Mode 'Apply' -Language 'bg')
            $warningsBg.Count | Should -Be 2
            ($warningsBg -join ' ') | Should -Match 'Hybrid joined'
            ($warningsBg -join ' ') | Should -Match 'член на домейн'
        }

        It 'returns only the Hybrid warning in Audit mode' {
            $hybridMember = [pscustomobject]@{
                JoinType       = 'HybridJoined'
                IsDomainMember = $true
                RoleName       = 'Domain Member (Workstation)'
            }
            $warnings = @(Get-JoinCompatibilityWarning -Environment $hybridMember -Mode 'Audit' -Language 'en')
            $warnings.Count | Should -Be 1
            $warnings[0] | Should -Match 'Hybrid joined'
        }
    }
}
