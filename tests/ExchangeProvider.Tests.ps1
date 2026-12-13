#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-SystemEnvironment.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-HardeningProfile.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Providers\Exchange.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Invoke-ModularHardening.ps1') -RulesFile 'dummy.csv'
}

Describe 'Microsoft Exchange Server provider and baseline' {

    Context 'Provider discovery and baseline applicability' {
        It 'registers Exchange as a non-opt-in provider supporting Apply' {
            $info = Get-ExchangeProviderInfo
            $info.Name | Should -Be 'Exchange'
            $info.SupportsApply | Should -BeTrue
            $info.OptInOnly | Should -BeFalse
        }

        It 'checks ExchangeInstalled applicability via InstalledRoles' {
            $withEx = [pscustomobject]@{ InstalledRoles = @('IIS', 'Exchange') }
            $withoutEx = [pscustomobject]@{ InstalledRoles = @('IIS') }

            (Test-BaselineApplicability -Detect 'ExchangeInstalled' -Environment $withEx).Applicable | Should -BeTrue

            $resEn = Test-BaselineApplicability -Detect 'ExchangeInstalled' -Environment $withoutEx -Language en
            $resEn.Applicable | Should -BeFalse
            $resEn.Reason | Should -Match 'Exchange'

            $resBg = Test-BaselineApplicability -Detect 'ExchangeInstalled' -Environment $withoutEx -Language bg
            $resBg.Applicable | Should -BeFalse
            $resBg.Reason | Should -Match 'Exchange'
        }

        It 'discovers the Exchange baseline with custom-settings.csv and modular-settings.csv' {
            $avail = @(Get-AvailableBaseline)
            $ex = $avail | Where-Object { $_.Name -eq 'Exchange' } | Select-Object -First 1
            $ex | Should -Not -BeNullOrEmpty
            $ex.Detect | Should -Be 'ExchangeInstalled'
            $ex.StigFile | Should -Be 'U_MS_Exchange_2019_Y26M10_STIG.zip'
            $ex.CsvFiles.Count | Should -Be 1
            $ex.ModularFile | Should -Not -BeNullOrEmpty
            Test-Path -LiteralPath $ex.ModularFile | Should -BeTrue
        }
    }

    Context 'Compliance evaluation, multi-object formatting, backup, and rollback verification' {
        It 'parses single-object and collection targets and converts typed values' {
            $s = Resolve-ExchangeRuleTarget -Target 'AdminAuditLogConfig'
            $s.Kind | Should -Be 'AdminAuditLogConfig'
            $s.IsCollection | Should -BeFalse

            $c = Resolve-ExchangeRuleTarget -Target 'MailboxDatabase:*'
            $c.Kind | Should -Be 'MailboxDatabase'
            $c.Filter | Should -Be '*'
            $c.IsCollection | Should -BeTrue

            ConvertTo-ExchangeTypedValue -Value 'True'  | Should -Be $true
            ConvertTo-ExchangeTypedValue -Value 'False' | Should -Be $false
            ConvertTo-ExchangeTypedValue -Value '60'    | Should -Be 60
            ConvertTo-ExchangeTypedValue -Value '*'     | Should -Be '*'
        }

        It 'evaluates single-object and multi-object compliance and verifies rollback restoration' {
            $rule = [pscustomobject]@{ Id = 'EX-MB-012'; Target = 'MailboxDatabase:*'; Property = 'CircularLoggingEnabled'; Op = 'eq'; Value = 'False' }

            $allOk = [pscustomobject]@{
                Exists = $true; ShellAvailable = $true; NeedsAdmin = $false
                Items  = @(
                    [pscustomobject]@{ Name = 'DB02'; Identity = 'DB02'; Exists = $true; Value = 'False' }
                    [pscustomobject]@{ Name = 'DB01'; Identity = 'DB01'; Exists = $true; Value = 'False' }
                )
            }
            Test-ExchangeCompliant -Rule $rule -Current $allOk | Should -BeTrue
            Format-ExchangeCurrentValue -Current $allOk | Should -Be 'DB01=False; DB02=False'

            $oneBad = [pscustomobject]@{
                Exists = $true; ShellAvailable = $true; NeedsAdmin = $false
                Items  = @(
                    [pscustomobject]@{ Name = 'DB01'; Identity = 'DB01'; Exists = $true; Value = 'False' }
                    [pscustomobject]@{ Name = 'DB02'; Identity = 'DB02'; Exists = $true; Value = 'True' }
                )
            }
            Test-ExchangeCompliant -Rule $rule -Current $oneBad | Should -BeFalse
            Format-ExchangeCurrentValue -Current $oneBad | Should -Be 'DB01=False; DB02=True'

            $bk = ConvertTo-ExchangeBackupEntry -Rule $rule -Current $oneBad
            $bk.Provider | Should -Be 'Exchange'
            $bk.PreviousState.FormattedValue | Should -Be 'DB01=False; DB02=True'
            Test-RollbackEntryRestored -Entry ([pscustomobject]$bk) -Current $oneBad | Should -BeTrue
            Test-RollbackEntryRestored -Entry ([pscustomobject]$bk) -Current $allOk | Should -BeFalse
        }

        It 'reports ExchangeShellUnavailable cleanly when Exchange snap-in is absent' {
            $rule = [pscustomobject]@{ Id = 'EX-MB-001'; Target = 'AdminAuditLogConfig'; Property = 'AdminAuditLogEnabled'; Op = 'eq'; Value = 'True' }
            $noShell = [pscustomobject]@{ Exists = $false; ShellAvailable = $false; Value = $null; NeedsAdmin = $false }
            Test-ExchangeCompliant -Rule $rule -Current $noShell | Should -BeFalse
            Format-ExchangeCurrentValue -Current $noShell | Should -Be 'ExchangeShellUnavailable'
        }

        It 'classifies Exchange registry rules as Medium risk by default' {
            $cfg = Import-HardeningProfileConfig
            $exReg = [pscustomobject]@{ Id = 'EX-REG-001'; Set = 'Exchange'; Path = 'HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319'; Name = 'SchUseStrongCrypto'; Value = '1' }
            Get-RuleRiskLevel -Rule $exReg -Engine 'Registry' -Config $cfg | Should -Be 'Medium'
        }
    }
}
