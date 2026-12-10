#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Invoke-PolicyHardening.ps1') -PolicyFile 'x'
    . (Join-Path $script:repoRoot 'Microsoft\Common\Invoke-ModularHardening.ps1')
    $script:profilesPath = Join-Path $script:repoRoot 'Microsoft\Common\profiles.psd1'
    $script:config = Import-HardeningProfileConfig -Path $script:profilesPath -KnownRuleTypes @($script:Providers.Keys)
}

Describe 'Data-driven profiles, risk evaluation, canonical values, and plans' {

    Context 'Import-HardeningProfileConfig & Resolve-HardeningProfile' {
        It 'maps Basic, Recommended, and Maximum identically to existing behavior' {
            $basic = Resolve-HardeningProfile -Config $script:config -ProfileName 'Basic'
            $basic.Severity   | Should -Be @('CAT1')
            $basic.PolicyType | Should -Be @('Audit')
            $basic.RuleType   | Should -Contain 'Firewall'
            $basic.RuleType   | Should -Not -Contain 'LocalAccount'
            $basic.RuleType   | Should -Not -Contain 'Script'

            $rec = Resolve-HardeningProfile -Config $script:config -ProfileName 'Recommended'
            $rec.Severity   | Should -Be @('CAT1', 'CAT2')
            $rec.PolicyType | Should -Be @('Audit', 'Account')
            $rec.RuleType   | Should -Not -Contain 'LocalAccount'
            $rec.RuleType   | Should -Not -Contain 'Script'

            $max = Resolve-HardeningProfile -Config $script:config -ProfileName 'Maximum'
            $max.Severity   | Should -Be @('CAT1', 'CAT2', 'CAT3')
            $max.PolicyType | Should -Be @('Audit', 'Account', 'Right')
            $max.RuleType   | Should -Contain 'LocalAccount'
            $max.RuleType   | Should -Contain 'Script'
        }

        It 'allows explicit overrides on top of a profile' {
            $res = Resolve-HardeningProfile -Config $script:config -ProfileName 'Basic' `
                -ExplicitSeverity @('CAT2') -ExplicitPolicyType @('Account') -ExplicitRuleType @('Service')
            $res.Severity   | Should -Be @('CAT2')
            $res.PolicyType | Should -Be @('Account')
            $res.RuleType   | Should -Be @('Service')
        }

        It 'throws a bilingual error listing valid profile names for unknown profiles' {
            { Resolve-HardeningProfile -Config $script:config -ProfileName 'NoSuchProfile' -Language 'en' } | Should -Throw '*Valid profiles*Basic*Maximum*Recommended*'
            { Resolve-HardeningProfile -Config $script:config -ProfileName 'NoSuchProfile' -Language 'bg' } | Should -Throw '*Валидни профили*Basic*Maximum*Recommended*'
        }

        It 'rejects invalid Severity, PolicyType, RuleType, or Risk in a profile file' {
            $tmpFile = Join-Path ([IO.Path]::GetTempPath()) ("bad-profile-{0}.psd1" -f [guid]::NewGuid())
            try {
                "@{ Profiles = @{ Custom = @{ Severity = @('CAT9'); PolicyType = @('Audit'); RuleType = @('Service') } }; DefaultRisk = 'Low' }" | Set-Content -LiteralPath $tmpFile -Encoding UTF8
                { Import-HardeningProfileConfig -Path $tmpFile } | Should -Throw '*Unknown Severity*'

                "@{ Profiles = @{ Custom = @{ Severity = @('CAT1'); PolicyType = @('Bogus'); RuleType = @('Service') } }; DefaultRisk = 'Low' }" | Set-Content -LiteralPath $tmpFile -Encoding UTF8
                { Import-HardeningProfileConfig -Path $tmpFile } | Should -Throw '*Unknown PolicyType*'

                "@{ Profiles = @{ Custom = @{ Severity = @('CAT1'); PolicyType = @('Audit'); RuleType = @('Bogus') } }; DefaultRisk = 'Low' }" | Set-Content -LiteralPath $tmpFile -Encoding UTF8
                { Import-HardeningProfileConfig -Path $tmpFile } | Should -Throw '*Unknown RuleType*'

                "@{ Profiles = @{ Custom = @{ Severity = @('CAT1'); PolicyType = @('Audit'); RuleType = @('Service') } }; DefaultRisk = 'Extreme' }" | Set-Content -LiteralPath $tmpFile -Encoding UTF8
                { Import-HardeningProfileConfig -Path $tmpFile } | Should -Throw '*Unknown DefaultRisk*'
            } finally {
                Remove-Item -LiteralPath $tmpFile -ErrorAction SilentlyContinue
            }
        }
    }

    Context 'Get-RuleRiskLevel (data-driven risk rules)' {
        It 'gives per-row Risk column precedence over RiskRules' {
            $rule = [pscustomobject]@{ Id = 'R1'; Type = 'Audit'; Risk = 'High' }
            Get-RuleRiskLevel -Rule $rule -Engine 'Policy' -Config $script:config | Should -Be 'High'
        }

        It 'classifies high-risk registry keys by Path/Name and does not treat CAT1 severity as risk' {
            $lm = [pscustomobject]@{ Id = 'V-1'; Severity = 'CAT2'; Path = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'LmCompatibilityLevel' }
            $fips = [pscustomobject]@{ Id = 'V-2'; Severity = 'CAT2'; Path = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy'; Name = 'Enabled' }
            $smb = [pscustomobject]@{ Id = 'V-3'; Severity = 'CAT2'; Path = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'RequireSecuritySignature' }
            $cat1Benign = [pscustomobject]@{ Id = 'V-4'; Severity = 'CAT1'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Example'; Name = 'HarmlessToggle' }

            Get-RuleRiskLevel -Rule $lm         -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $fips       -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $smb        -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $cat1Benign -Engine 'Registry' -Config $script:config | Should -Be 'Low'
        }

        It 'classifies Policy and Modular rules from profiles.psd1 RiskRules' {
            Get-RuleRiskLevel -Rule ([pscustomobject]@{ Id = 'P1'; Type = 'Right' })   -Engine 'Policy' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule ([pscustomobject]@{ Id = 'P2'; Type = 'Account' }) -Engine 'Policy' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule ([pscustomobject]@{ Id = 'P3'; Type = 'Audit' })   -Engine 'Policy' -Config $script:config | Should -Be 'Low'

            Get-RuleRiskLevel -Rule ([pscustomobject]@{ Id = 'M1'; Type = 'LocalAccount'; Target = 'BuiltInGuest'; Value = 'False' }) -Engine 'Modular' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule ([pscustomobject]@{ Id = 'M2'; Type = 'Firewall'; Property = 'DefaultInboundAction'; Value = 'Block' }) -Engine 'Modular' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule ([pscustomobject]@{ Id = 'M3'; Type = 'Service'; Value = 'Disabled' }) -Engine 'Modular' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule ([pscustomobject]@{ Id = 'M4'; Type = 'Defender'; Target = 'ASR'; Value = 'Block' }) -Engine 'Modular' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule ([pscustomobject]@{ Id = 'M5'; Type = 'Defender'; Target = 'ASR'; Value = 'Audit' }) -Engine 'Modular' -Config $script:config | Should -Be 'Low'
        }
    }

    Context 'Canonical serialization & stale-value matching' {
        It 'serializes Registry values canonically (Absent, DWord, MultiString, Binary)' {
            $absent = ConvertTo-CanonicalRegistryValue -Value $null -Kind 'Absent'
            $absent.Value | Should -BeNullOrEmpty
            $absent.Kind  | Should -Be 'Absent'

            $dword = ConvertTo-CanonicalRegistryValue -Value 1 -Kind 'DWord'
            $dword.Value | Should -Be '1'
            $dword.Kind  | Should -Be 'DWord'

            $multi = ConvertTo-CanonicalRegistryValue -Value @('one', 'two') -Kind 'MultiString'
            $multi.Value | Should -Be '["one","two"]'
            $multi.Kind  | Should -Be 'MultiString'

            $bin = ConvertTo-CanonicalRegistryValue -Value ([byte[]]@(0x0A, 0xFF, 0x10)) -Kind 'Binary'
            $bin.Value | Should -Be '0AFF10'
            $bin.Kind  | Should -Be 'Binary'
        }

        It 'serializes Modular Service current value using only the checked property' {
            $cur = [pscustomobject]@{ Exists = $true; StartType = 'AutomaticDelayedStart'; Status = 'Running' }
            ConvertTo-CanonicalModularCurrent -ProviderName 'Service' -Rule ([pscustomobject]@{ Property = 'StartType' }) -Current $cur | Should -Be 'Automatic'
            ConvertTo-CanonicalModularCurrent -ProviderName 'Service' -Rule ([pscustomobject]@{ Property = 'Status' })    -Current $cur | Should -Be 'Running'
            ConvertTo-CanonicalModularCurrent -ProviderName 'Service' -Rule ([pscustomobject]@{ Property = 'State' })     -Current $cur | Should -Be 'Automatic:Running'
        }

        It 'serializes Policy Right SIDs sorted and normalized and keeps Audit values in English' {
            ConvertTo-CanonicalPolicyCurrent -Type 'Right' -Current '*S-1-5-32-544,*S-1-5-19,*S-1-5-32-544' | Should -Be 'S-1-5-19,S-1-5-32-544'
            ConvertTo-CanonicalPolicyCurrent -Type 'Audit' -Current 'No Auditing' | Should -Be 'No Auditing'
        }

        It 'detects matching and drifted plan items via Test-PlanItemCurrentMatch' {
            $regAbsent = [pscustomobject]@{ Engine = 'Registry'; ExpectedCurrent = $null; ExpectedCurrentKind = 'Absent' }
            Test-PlanItemCurrentMatch -PlanItem $regAbsent -LiveCurrent $null -LiveKind 'Absent' | Should -BeTrue
            Test-PlanItemCurrentMatch -PlanItem $regAbsent -LiveCurrent '0'   -LiveKind 'DWord'  | Should -BeFalse

            $regDword = [pscustomobject]@{ Engine = 'Registry'; ExpectedCurrent = '1'; ExpectedCurrentKind = 'DWord' }
            Test-PlanItemCurrentMatch -PlanItem $regDword -LiveCurrent '1' -LiveKind 'DWord'  | Should -BeTrue
            Test-PlanItemCurrentMatch -PlanItem $regDword -LiveCurrent '1' -LiveKind 'String' | Should -BeFalse
            Test-PlanItemCurrentMatch -PlanItem $regDword -LiveCurrent '0' -LiveKind 'DWord'  | Should -BeFalse

            $modItem = [pscustomobject]@{ Engine = 'Modular'; ExpectedCurrent = 'Manual' }
            Test-PlanItemCurrentMatch -PlanItem $modItem -LiveCurrent 'Manual'   | Should -BeTrue
            Test-PlanItemCurrentMatch -PlanItem $modItem -LiveCurrent 'Disabled' | Should -BeFalse
        }
    }

    Context 'Test-HardeningPlanDocument validation' {
        BeforeAll {
            $script:validPlan = [pscustomobject]@{
                SchemaVersion = 1
                TargetOS      = 'Windows11'
                Host          = [pscustomobject]@{ ComputerName = 'TEST-PC' }
                Items         = @(
                    [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Id = 'V-1'; Wanted = '1' }
                )
            }
        }

        It 'accepts a valid plan matching TargetOS and TargetHostName' {
            Test-HardeningPlanDocument -Plan $script:validPlan -TargetOS 'Windows11' -TargetHostName 'TEST-PC' | Should -BeTrue
        }

        It 'rejects unknown SchemaVersion, wrong TargetOS, wrong TargetHostName, and audit-only items' {
            $badVer = [pscustomobject]@{ SchemaVersion = 99; TargetOS = 'Windows11'; Host = [pscustomobject]@{ ComputerName = 'TEST-PC' }; Items = @() }
            { Test-HardeningPlanDocument -Plan $badVer -TargetOS 'Windows11' -TargetHostName 'TEST-PC' } | Should -Throw '*SchemaVersion*'

            { Test-HardeningPlanDocument -Plan $script:validPlan -TargetOS 'Server2025' -TargetHostName 'TEST-PC' } | Should -Throw '*Server2025*'
            { Test-HardeningPlanDocument -Plan $script:validPlan -TargetOS 'Windows11'  -TargetHostName 'OTHER-PC' } | Should -Throw '*OTHER-PC*'

            $auditOnlyPlan = [pscustomobject]@{
                SchemaVersion = 1
                TargetOS      = 'Windows11'
                Host          = [pscustomobject]@{ ComputerName = 'TEST-PC' }
                Items         = @(
                    [pscustomobject]@{ Engine = 'Modular'; Type = 'SecurityState'; Id = 'MOD-SEC-001'; Wanted = 'True' }
                )
            }
            { Test-HardeningPlanDocument -Plan $auditOnlyPlan -TargetOS 'Windows11' -TargetHostName 'TEST-PC' } | Should -Throw '*audit-only*'

            $scriptPlan = [pscustomobject]@{
                SchemaVersion = 1
                TargetOS      = 'Windows11'
                Host          = [pscustomobject]@{ ComputerName = 'TEST-PC' }
                Items         = @(
                    [pscustomobject]@{ Engine = 'Modular'; Type = 'Script'; Id = 'SCR-1'; Wanted = 'OK' }
                )
            }
            { Test-HardeningPlanDocument -Plan $scriptPlan -TargetOS 'Windows11' -TargetHostName 'TEST-PC' -Language 'bg' } | Should -Throw '*само за одит*'
        }
    }

    Context 'IncludeId filtering and secedit INF generation' {
        It 'filters rows strictly to IncludeId and builds secpol INF with only selected Account/Right keys' {
            $allPolicyRows = @(
                [pscustomobject]@{ Type = 'Account'; Id = 'V-253298'; Severity = 'CAT2'; Role = 'All'; Key = 'LockoutBadCount'; Value = '3' }
                [pscustomobject]@{ Type = 'Account'; Id = 'V-253303'; Severity = 'CAT2'; Role = 'All'; Key = 'MinimumPasswordLength'; Value = '14' }
                [pscustomobject]@{ Type = 'Right';   Id = 'V-253400'; Severity = 'CAT2'; Role = 'All'; Key = 'SeDenyNetworkLogonRight'; Value = '*S-1-5-32-546' }
                [pscustomobject]@{ Type = 'Audit';   Id = 'V-253306'; Severity = 'CAT2'; Role = 'All'; Key = 'Credential Validation'; Value = 'Failure' }
            )
            $selected = Select-PolicyRow -Rows $allPolicyRows -Types @('Account', 'Right', 'Audit') -TargetRole 'Member' -FilterIds @('V-253298', 'V-253306')
            @($selected.Id) | Should -Be @('V-253298', 'V-253306')

            $acctSet = [ordered]@{}
            $rightSet = [ordered]@{}
            foreach ($r in $selected) {
                if ($r.Type -eq 'Account') { $acctSet[$r.Key] = $r.Value }
                elseif ($r.Type -eq 'Right') { $rightSet[$r.Key] = $r.Value }
            }
            $inf = ConvertTo-SecPolicyInfContent -AccountSet $acctSet -RightSet $rightSet
            $inf | Should -Match 'LockoutBadCount = 3'
            $inf | Should -Not -Match 'MinimumPasswordLength'
            $inf | Should -Not -Match 'Privilege Rights'
        }
    }

    Context 'Review NEEDS_ADMIN warning, wrapper parameter validation, and STIG converter path checks' {
        BeforeAll {
            $script:repoRoot = Split-Path -Parent $PSScriptRoot
            . (Join-Path $script:repoRoot 'Microsoft\Common\Convert-StigToCsv.ps1')
        }

        It 'formats bilingual warning listing modular NEEDS_ADMIN rule Ids' {
            $en = Format-ModularNeedsAdminWarning -Ids @('MOD-FEAT-001', 'MOD-SEC-001', 'MOD-FEAT-001') -Language 'en'
            $en | Should -Be '2 modular rule(s) need Administrator and were left out of this review: MOD-FEAT-001, MOD-SEC-001'

            $bg = Format-ModularNeedsAdminWarning -Ids @('MOD-FEAT-001', 'MOD-SEC-001') -Language 'bg'
            $bg | Should -Match '^2 модулни правила изискват администраторски права'
            $bg | Should -Match 'MOD-FEAT-001, MOD-SEC-001'

            Format-ModularNeedsAdminWarning -Ids @() -Language 'en' | Should -BeNullOrEmpty
        }

        It 'rejects -Mode Apply combined with -Review or -ApplyPlan in both Run-Hardening.ps1 wrappers' {
            $w11 = Join-Path $script:repoRoot 'Microsoft\Windows 11\Run-Hardening.ps1'
            $s25 = Join-Path $script:repoRoot 'Microsoft\Windows Server 2025\Run-Hardening.ps1'

            { & $w11 -Mode Apply -Review } | Should -Throw '*do not combine them with -Mode Apply*'
            { & $w11 -Mode Apply -ApplyPlan 'plan.json' -Language bg } | Should -Throw '*не ги комбинирайте с -Mode Apply*'
            { & $s25 -Mode Apply -Review } | Should -Throw '*do not combine them with -Mode Apply*'
            { & $s25 -Mode Apply -ApplyPlan 'plan.json' -Language bg } | Should -Throw '*не ги комбинирайте с -Mode Apply*'
        }

        It 'rejects malformed registry paths/names with notes, parentheses, double spaces, or padded segments' {
            Test-ValidStigRegistryPath '\SOFTWARE\Policies\Microsoft\Windows\System\' | Should -BeTrue
            Test-ValidStigRegistryPath '\Software\Microsoft\Policymanager\current\device\search  (For Intune-managed systems)' | Should -BeFalse
            Test-ValidStigRegistryPath '\SOFTWARE\Microsoft\Policies\PassportForWork\Biometrics\   (For Intune-managed systems)' | Should -BeFalse
            Test-ValidStigRegistryPath '\SOFTWARE\Policies\Microsoft\ Windows\System' | Should -BeFalse
            Test-ValidStigRegistryPath '\SOFTWARE\Policies\Microsoft\Windows  System' | Should -BeFalse

            Test-ValidStigRegistryValueName 'AllowIndexingEncryptedStoresOrItems' | Should -BeTrue
            Test-ValidStigRegistryValueName 'FacialFeaturesUseEnhancedAntiSpoofing  (For Intune-managed systems)' | Should -BeFalse
            Test-ValidStigRegistryValueName ' PaddedName' | Should -BeFalse
        }
    }
}
