#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-SystemEnvironment.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-HardeningProfile.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Invoke-RegistryHardening.ps1')
    $script:profilesPath = Join-Path $script:repoRoot 'Microsoft\Common\profiles.psd1'
    $script:config = Import-HardeningProfileConfig -Path $script:profilesPath
}

Describe 'Overlay Baselines, ASR rewriting, RiskRules, Conflict Merge, and Lockout Guard' {

    Context 'Test-BaselineApplicability' {
        It 'always returns Applicable for Always' {
            $envObj = [pscustomobject]@{ DefenderInstalled = $false; DefenderRunningMode = $null; DefenderStatusReadable = $true }
            $res = Test-BaselineApplicability -Detect 'Always' -Environment $envObj -Language 'en'
            $res.Applicable | Should -BeTrue
            $res.Reason | Should -BeNullOrEmpty
        }

        It 'returns Applicable for DefenderActive when AMRunningMode is Normal' {
            $envObj = [pscustomobject]@{ DefenderInstalled = $true; DefenderRunningMode = 'Normal'; DefenderStatusReadable = $true }
            $res = Test-BaselineApplicability -Detect 'DefenderActive' -Environment $envObj -Language 'en'
            $res.Applicable | Should -BeTrue
        }

        It 'returns Not Applicable with bilingual reason when Defender is in Passive mode or another AV is active' {
            $envObj = [pscustomobject]@{ DefenderInstalled = $true; DefenderRunningMode = 'Passive'; DefenderStatusReadable = $true }
            $en = Test-BaselineApplicability -Detect 'DefenderActive' -Environment $envObj -Language 'en'
            $en.Applicable | Should -BeFalse
            $en.Reason | Should -Match 'Passive'

            $bg = Test-BaselineApplicability -Detect 'DefenderActive' -Environment $envObj -Language 'bg'
            $bg.Applicable | Should -BeFalse
            $bg.Reason | Should -Match 'пасивен режим'
        }

        It 'returns Not Applicable with bilingual reason when Defender is not installed' {
            $envObj = [pscustomobject]@{ DefenderInstalled = $false; DefenderRunningMode = $null; DefenderStatusReadable = $true }
            $en = Test-BaselineApplicability -Detect 'DefenderActive' -Environment $envObj -Language 'en'
            $en.Applicable | Should -BeFalse
            $en.Reason | Should -Match 'not installed'

            $bg = Test-BaselineApplicability -Detect 'DefenderActive' -Environment $envObj -Language 'bg'
            $bg.Applicable | Should -BeFalse
            $bg.Reason | Should -Match 'не е инсталиран'
        }

        It 'treats DefenderActive as Applicable when status cannot be read without elevation (does not guess)' {
            $envObj = [pscustomobject]@{ DefenderInstalled = $true; DefenderRunningMode = $null; DefenderStatusReadable = $false }
            $res = Test-BaselineApplicability -Detect 'DefenderActive' -Environment $envObj -Language 'en'
            $res.Applicable | Should -BeTrue
        }

        It 'returns Not Applicable for unknown Detect values' {
            $envObj = [pscustomobject]@{}
            $res = Test-BaselineApplicability -Detect 'UnknownCheck' -Environment $envObj -Language 'en'
            $res.Applicable | Should -BeFalse
            $res.Reason | Should -Match 'UnknownCheck'
        }
    }

    Context 'Baseline discovery and Resolve-RequestedBaseline' {
        BeforeAll {
            $script:avail = @(Get-AvailableBaseline)
        }

        It 'discovers Firewall and Defender baselines from Microsoft/Baselines' {
            @($script:avail | ForEach-Object { $_.Name }) | Should -Contain 'Firewall'
            @($script:avail | ForEach-Object { $_.Name }) | Should -Contain 'Defender'
        }

        It 'handles Auto by separating applicable and inapplicable baselines alphabetically' {
            $passiveEnv = [pscustomobject]@{ DefenderInstalled = $true; DefenderRunningMode = 'Passive'; DefenderStatusReadable = $true }
            $res = Resolve-RequestedBaseline -Requested @('Auto') -Available $script:avail -Environment $passiveEnv -Language 'en'
            @($res.Applicable.Name)   | Should -Be @('Firewall')
            @($res.Inapplicable.Name) | Should -Be @('Defender')
            $res.Inapplicable[0].Reason | Should -Match 'Passive'
        }

        It 'handles None and rejects combining None with other baselines' {
            $res = Resolve-RequestedBaseline -Requested @('None') -Available $script:avail -Language 'en'
            $res.Applicable.Count   | Should -Be 0
            $res.Inapplicable.Count | Should -Be 0

            { Resolve-RequestedBaseline -Requested @('None', 'Firewall') -Available $script:avail -Language 'en' } | Should -Throw '*Cannot combine*'
            { Resolve-RequestedBaseline -Requested @('None', 'Firewall') -Available $script:avail -Language 'bg' } | Should -Throw '*Не може да комбинирате*'
        }

        It 'rejects unknown baseline names with a bilingual error listing valid values' {
            { Resolve-RequestedBaseline -Requested @('Bogus') -Available $script:avail -Language 'en' } | Should -Throw '*Unknown baseline*Bogus*Valid values*Firewall*Auto*None*'
            { Resolve-RequestedBaseline -Requested @('Bogus') -Available $script:avail -Language 'bg' } | Should -Throw '*Непознат набор*Bogus*Валидни стойности*Firewall*Auto*None*'
        }
    }

    Context 'Profiles with Baselines and AsrMode' {
        It 'resolves Basic, Recommended, and Maximum with expected Baselines and AsrMode' {
            $basic = Resolve-HardeningProfile -Config $script:config -ProfileName 'Basic'
            @($basic.Baselines) | Should -Be @('Firewall')
            $basic.AsrMode      | Should -BeNullOrEmpty

            $rec = Resolve-HardeningProfile -Config $script:config -ProfileName 'Recommended'
            @($rec.Baselines) | Should -Be @('Firewall', 'Defender')
            $rec.AsrMode      | Should -Be 'Audit'

            $max = Resolve-HardeningProfile -Config $script:config -ProfileName 'Maximum'
            @($max.Baselines) | Should -Be @('Firewall', 'Defender')
            $max.AsrMode      | Should -Be 'Block'
        }

        It 'gives explicit -Baseline precedence over profile Baselines (including None)' {
            $override = Resolve-HardeningProfile -Config $script:config -ProfileName 'Recommended' -ExplicitBaseline @('Firewall')
            @($override.Baselines) | Should -Be @('Firewall')

            $noneOverride = Resolve-HardeningProfile -Config $script:config -ProfileName 'Maximum' -ExplicitBaseline @('None')
            $noneOverride.Baselines.Count | Should -Be 0
        }

        It 'rejects unknown Baselines or AsrMode in profile configuration' {
            $tmpFile = Join-Path ([IO.Path]::GetTempPath()) ("bad-bl-profile-{0}.psd1" -f [guid]::NewGuid())
            try {
                "@{ Profiles = @{ Custom = @{ Severity = @('CAT1'); PolicyType = @('Audit'); RuleType = @('Service'); Baselines = @('NonExistent') } }; DefaultRisk = 'Low' }" | Set-Content -LiteralPath $tmpFile -Encoding UTF8
                { Import-HardeningProfileConfig -Path $tmpFile -KnownBaselines @('Firewall', 'Defender') } | Should -Throw '*Unknown baseline*'

                "@{ Profiles = @{ Custom = @{ Severity = @('CAT1'); PolicyType = @('Audit'); RuleType = @('Service'); AsrMode = 'Silent' } }; DefaultRisk = 'Low' }" | Set-Content -LiteralPath $tmpFile -Encoding UTF8
                { Import-HardeningProfileConfig -Path $tmpFile -KnownBaselines @('Firewall', 'Defender') } | Should -Throw '*Unknown AsrMode*'
            } finally {
                Remove-Item -LiteralPath $tmpFile -ErrorAction SilentlyContinue
            }
        }
    }

    Context 'ASR rule detection, rewriting, and stricter-state preservation' {
        BeforeAll {
            $script:asrRuleBlock = [pscustomobject]@{
                Id    = 'V-213456'
                Path  = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
                Name  = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'
                Type  = 'String'
                Value = '1'
            }
            $script:nonAsrRule = [pscustomobject]@{
                Id    = 'V-213426'
                Path  = 'HKLM\Software\Policies\Microsoft\Windows Defender'
                Name  = 'PUAProtection'
                Type  = 'DWord'
                Value = '1'
            }
        }

        It 'detects ASR GUID registry rules and ignores non-ASR rules' {
            Test-IsAsrRegistryRule -Rule $script:asrRuleBlock | Should -BeTrue
            Test-IsAsrRegistryRule -Rule $script:nonAsrRule   | Should -BeFalse
        }

        It 'rewrites ASR wanted values according to AsrMode and emits bilingual Review notes' {
            $none = Resolve-AsrRuleWantedValue -Rule $script:asrRuleBlock -AsrMode '' -Language 'en'
            $none.WantedValue | Should -Be '1'
            $none.Note        | Should -BeNullOrEmpty

            $auditEn = Resolve-AsrRuleWantedValue -Rule $script:asrRuleBlock -AsrMode 'Audit' -Language 'en'
            $auditEn.WantedValue | Should -Be '2'
            $auditEn.Note        | Should -Be 'Audit (STIG requires Block)'

            $auditBg = Resolve-AsrRuleWantedValue -Rule $script:asrRuleBlock -AsrMode 'Audit' -Language 'bg'
            $auditBg.WantedValue | Should -Be '2'
            $auditBg.Note        | Should -Be 'Audit (STIG изисква Block)'

            $warn = Resolve-AsrRuleWantedValue -Rule $script:asrRuleBlock -AsrMode 'Warn' -Language 'en'
            $warn.WantedValue | Should -Be '6'
            $warn.Note        | Should -Be 'Warn (STIG requires Block)'

            $block = Resolve-AsrRuleWantedValue -Rule $script:asrRuleBlock -AsrMode 'Block' -Language 'en'
            $block.WantedValue | Should -Be '1'
            $block.Note        | Should -BeNullOrEmpty

            # Non-ASR rule is untouched even when AsrMode is set
            $nonAsr = Resolve-AsrRuleWantedValue -Rule $script:nonAsrRule -AsrMode 'Audit' -Language 'en'
            $nonAsr.WantedValue | Should -Be '1'
        }

        It 'enforces full ASR strictness order Block(1) > Warn(6) > Audit(2) > Off(0) > NotConfigured(5)/unknown' {
            # Block (1) satisfies Block, Warn, Audit
            Test-AsrStricterCompliant -CurrentValue '1' -WantedValue '1' -CurrentKind 'String' -ExpectedType 'String' | Should -BeTrue
            Test-AsrStricterCompliant -CurrentValue '1' -WantedValue '6' -CurrentKind 'String' -ExpectedType 'String' | Should -BeTrue
            Test-AsrStricterCompliant -CurrentValue '1' -WantedValue '2' -CurrentKind 'String' -ExpectedType 'String' | Should -BeTrue

            # Warn (6) satisfies Warn and Audit, but NOT Block
            Test-AsrStricterCompliant -CurrentValue '6' -WantedValue '6' -CurrentKind 'String' -ExpectedType 'String' | Should -BeTrue
            Test-AsrStricterCompliant -CurrentValue '6' -WantedValue '2' -CurrentKind 'String' -ExpectedType 'String' | Should -BeTrue
            Test-AsrStricterCompliant -CurrentValue '6' -WantedValue '1' -CurrentKind 'String' -ExpectedType 'String' | Should -BeFalse

            # Audit (2) satisfies Audit, but NOT Warn or Block
            Test-AsrStricterCompliant -CurrentValue '2' -WantedValue '2' -CurrentKind 'String' -ExpectedType 'String' | Should -BeTrue
            Test-AsrStricterCompliant -CurrentValue '2' -WantedValue '6' -CurrentKind 'String' -ExpectedType 'String' | Should -BeFalse
            Test-AsrStricterCompliant -CurrentValue '2' -WantedValue '1' -CurrentKind 'String' -ExpectedType 'String' | Should -BeFalse

            # Off (0), NotConfigured (5), unknown (9) do NOT satisfy Audit (2)
            Test-AsrStricterCompliant -CurrentValue '0' -WantedValue '2' -CurrentKind 'String' -ExpectedType 'String' | Should -BeFalse
            Test-AsrStricterCompliant -CurrentValue '5' -WantedValue '2' -CurrentKind 'String' -ExpectedType 'String' | Should -BeFalse
            Test-AsrStricterCompliant -CurrentValue '9' -WantedValue '2' -CurrentKind 'String' -ExpectedType 'String' | Should -BeFalse

            # Wrong registry type is never compliant
            Test-AsrStricterCompliant -CurrentValue '1' -WantedValue '2' -CurrentKind 'DWord'  -ExpectedType 'String' | Should -BeFalse
            Test-AsrStricterCompliant -CurrentValue '6' -WantedValue '2' -CurrentKind 'DWord'  -ExpectedType 'String' | Should -BeFalse
        }
    }

    Context 'RiskRules for Firewall and Defender baselines' {
        It 'classifies ASR Block, Firewall EnableFirewall=1, DefaultInboundAction=1, and LocalPolicyMerge=0 as High, and others as Medium' {
            $asrBlock = [pscustomobject]@{ Id = 'V-213456'; Set = 'Defender'; Path = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'; Value = '1' }
            $asrAudit = [pscustomobject]@{ Id = 'V-213456'; Set = 'Defender'; Path = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'; Value = '2' }
            $fwEnable = [pscustomobject]@{ Id = 'V-241990'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile'; Name = 'EnableFirewall'; Value = '1' }
            $fwInb    = [pscustomobject]@{ Id = 'V-241997'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile'; Name = 'DefaultInboundAction'; Value = '1' }
            $fwMerge1 = [pscustomobject]@{ Id = 'V-242004'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';  Name = 'AllowLocalPolicyMerge'; Value = '0' }
            $fwMerge2 = [pscustomobject]@{ Id = 'V-242005'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';  Name = 'AllowLocalIPsecPolicyMerge'; Value = '0' }
            $fwOther  = [pscustomobject]@{ Id = 'V-241998'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile'; Name = 'DefaultOutboundAction'; Value = '0' }
            $defOther = [pscustomobject]@{ Id = 'V-213426'; Set = 'Defender'; Path = 'HKLM\Software\Policies\Microsoft\Windows Defender'; Name = 'PUAProtection'; Value = '1' }

            Get-RuleRiskLevel -Rule $asrBlock -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $asrAudit -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $fwEnable -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $fwInb    -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $fwMerge1 -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $fwMerge2 -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $fwOther  -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $defOther -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
        }
    }

    Context 'Duplicate Path+Name merge and conflict warnings' {
        It 'keeps the first rule and emits no warning when duplicate values match' {
            $inputRows = @(
                [pscustomobject]@{ Id = 'V-1'; Set = 'OS';       Path = 'HKLM\SOFTWARE\Test'; Name = 'Val'; Type = 'DWord'; Value = '1' }
                [pscustomobject]@{ Id = 'V-2'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Test'; Name = 'Val'; Type = 'DWord'; Value = '1' }
            )
            $warns = @()
            $merged = Merge-RegistryRuleSet -InputRows $inputRows -Language 'en' -WarningVariable warns 3>$null
            $merged.Count | Should -Be 1
            $merged[0].Id | Should -Be 'V-1'
            $warns.Count  | Should -Be 0
        }

        It 'keeps the first rule and emits a bilingual conflict warning with both Ids when values differ' {
            $inputRows = @(
                [pscustomobject]@{ Id = 'V-OS-1'; Set = 'OS';       Path = 'HKLM\SOFTWARE\Test'; Name = 'Val'; Type = 'DWord'; Value = '1' }
                [pscustomobject]@{ Id = 'V-BL-2'; Set = 'Defender'; Path = 'HKLM\SOFTWARE\Test'; Name = 'Val'; Type = 'DWord'; Value = '0' }
            )
            $warnsEn = @()
            $mergedEn = Merge-RegistryRuleSet -InputRows $inputRows -Language 'en' -WarningVariable warnsEn 3>$null
            $mergedEn.Count | Should -Be 1
            $mergedEn[0].Id | Should -Be 'V-OS-1'
            $warnsEn.Count  | Should -Be 1
            "$($warnsEn[0])" | Should -Match 'V-OS-1.*V-BL-2'

            $warnsBg = @()
            $null = Merge-RegistryRuleSet -InputRows $inputRows -Language 'bg' -WarningVariable warnsBg 3>$null
            $warnsBg.Count | Should -Be 1
            "$($warnsBg[0])" | Should -Match 'Конфликт.*V-OS-1.*V-BL-2'
        }
    }

    Context 'Set derivation and Firewall High-risk lockout protection' {
        It 'derives Set label from baseline folder path or defaults to OS' {
            Get-RegistrySetLabelFromPath 'C:\Repo\Microsoft\Baselines\Firewall\stig-settings.csv' | Should -Be 'Firewall'
            Get-RegistrySetLabelFromPath 'C:\Repo\Microsoft\Baselines\Defender\stig-settings.csv' | Should -Be 'Defender'
            Get-RegistrySetLabelFromPath 'C:\Repo\Microsoft\Windows 11\stig-settings.csv'         | Should -Be 'OS'
        }

        It 'validates Set and Wanted in plan items and refuses mismatched or missing baseline Sets' {
            $pi = [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Set = 'Firewall'; Id = 'V-241990'; Wanted = '1' }
            Test-RegistryPlanItemSetAndWanted -PlanItem $pi -ActualSet 'Firewall' -ActualWanted '1' | Should -BeTrue
            Test-RegistryPlanItemSetAndWanted -PlanItem $pi -ActualSet 'OS'       -ActualWanted '1' | Should -BeFalse
            Test-RegistryPlanItemSetAndWanted -PlanItem $pi -ActualSet 'Firewall' -ActualWanted '0' | Should -BeFalse

            # Plan item whose Set/baseline no longer exists is not matched by Select-FilteredHardeningRow -> post-loop skips it
            $loadedOnlyOs = @([pscustomobject]@{ Id = 'V-253254'; Set = 'OS'; Path = 'HKLM\SOFTWARE\Test'; Name = 'A'; Type = 'DWord'; Value = '1' })
            $matched = Select-FilteredHardeningRow -Rows $loadedOnlyOs -IncludeId @('V-241990')
            $matched.Count | Should -Be 0
        }

        It 'skips High-risk Firewall registry rules (incl. EnableFirewall=1) in Apply when remote session is active or check fails, unless already compliant' {
            $fwInbound  = [pscustomobject]@{ Id = 'V-241997'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile'; Name = 'DefaultInboundAction'; Value = '1' }
            $fwMerge    = [pscustomobject]@{ Id = 'V-242004'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile';  Name = 'AllowLocalPolicyMerge'; Value = '0' }
            $fwEnable   = [pscustomobject]@{ Id = 'V-241990'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile'; Name = 'EnableFirewall'; Value = '1' }
            $fwOutbound = [pscustomobject]@{ Id = 'V-241998'; Set = 'Firewall'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile'; Name = 'DefaultOutboundAction'; Value = '0' }

            # Active remote session -> skip High-risk Firewall rules (including EnableFirewall=1) in Apply
            $skipEn = Test-RegistryRemoteLockoutSkip -Rule $fwInbound -Mode 'Apply' -RemoteSessionCheck { $true } -Language 'en'
            $skipEn.Skip   | Should -BeTrue
            $skipEn.Reason | Should -Match 'lockout protection'

            $skipEnable = Test-RegistryRemoteLockoutSkip -Rule $fwEnable -Mode 'Apply' -RemoteSessionCheck { $true } -Language 'en'
            $skipEnable.Skip | Should -BeTrue

            $skipEnableFail = Test-RegistryRemoteLockoutSkip -Rule $fwEnable -Mode 'Apply' -RemoteSessionCheck { throw 'cannot query' } -Language 'en'
            $skipEnableFail.Skip | Should -BeTrue

            # Already compliant EnableFirewall=1 -> NOT skipped
            $alreadyOk = Test-RegistryRemoteLockoutSkip -Rule $fwEnable -Mode 'Apply' -IsAlreadyCompliant $true -RemoteSessionCheck { $true } -Language 'en'
            $alreadyOk.Skip | Should -BeFalse

            $skipBg = Test-RegistryRemoteLockoutSkip -Rule $fwMerge -Mode 'Apply' -RemoteSessionCheck { $true } -Language 'bg'
            $skipBg.Skip   | Should -BeTrue
            $skipBg.Reason | Should -Match 'защита срещу заключване'

            # Fail-safe when remote session detection throws
            $skipFailSafe = Test-RegistryRemoteLockoutSkip -Rule $fwInbound -Mode 'Apply' -RemoteSessionCheck { throw 'cannot query' } -Language 'en'
            $skipFailSafe.Skip | Should -BeTrue

            # Inactive remote session -> do not skip
            $noSkip = Test-RegistryRemoteLockoutSkip -Rule $fwInbound -Mode 'Apply' -RemoteSessionCheck { $false } -Language 'en'
            $noSkip.Skip | Should -BeFalse

            # Non-High-risk Firewall rule (DefaultOutboundAction=0) -> do not skip even during remote session
            $noSkipOutbound = Test-RegistryRemoteLockoutSkip -Rule $fwOutbound -Mode 'Apply' -RemoteSessionCheck { $true } -Language 'en'
            $noSkipOutbound.Skip | Should -BeFalse

            # Audit mode -> never skips
            $noSkipAudit = Test-RegistryRemoteLockoutSkip -Rule $fwInbound -Mode 'Audit' -RemoteSessionCheck { $true } -Language 'en'
            $noSkipAudit.Skip | Should -BeFalse
        }
    }

    Context 'Baseline-managed ASR deduplication, ApplyPlan elevation, and re-applicability' {
        It 'collects ASR GUIDs case-insensitively from applicable baselines and returns empty without Defender' {
            $fwOnly = @([pscustomobject]@{
                Name = 'Firewall'
                Rows = @([pscustomobject]@{ Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile'; Name = 'EnableFirewall'; Value = '1' })
            })
            $emptySet = Get-BaselineManagedAsrGuid -Baselines $fwOnly
            $emptySet.Count | Should -Be 0

            $withDef = @([pscustomobject]@{
                Name = 'Defender'
                Rows = @(
                    [pscustomobject]@{ Path = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A'; Value = '1' }
                    [pscustomobject]@{ Path = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'; Value = '1' }
                )
            })
            $guids = Get-BaselineManagedAsrGuid -Baselines $withDef
            $guids.Count | Should -Be 2
            $guids.Contains('d4f940ab-401b-4efc-aadc-ad5f3c50688a') | Should -BeTrue
            $guids.Contains('7674BA52-37EB-4A4F-A9A1-F0F9A1619A2C') | Should -BeTrue
        }

        It 'filters modular ASR rules and old-plan items managed by Defender baseline with bilingual reasons' {
            $avail = @(Get-AvailableBaseline | Where-Object { $_.Name -eq 'Defender' })
            $guids = Get-BaselineManagedAsrGuid -Baselines $avail

            $modAsrRule = [pscustomobject]@{ Id = 'MOD-ASR-001'; Type = 'Defender'; Target = 'ASR'; Property = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a' }
            $resEn = Test-ModularAsrManagedByBaseline -Item $modAsrRule -ManagedAsrGuids $guids -AsrMode 'Block' -Language 'en'
            $resEn.IsManaged | Should -BeTrue
            $resEn.Reason    | Should -Be 'managed by the Defender baseline (AsrMode=Block)'

            $resBg = Test-ModularAsrManagedByBaseline -Item $modAsrRule -ManagedAsrGuids $guids -AsrMode 'Audit' -Language 'bg'
            $resBg.IsManaged | Should -BeTrue
            $resBg.Reason    | Should -Be 'управлява се от набор Defender (AsrMode=Audit)'

            # Old plan.json item format (real Setting = 'ASR.<guid>', lowercase GUID matched against uppercase baseline GUID)
            $oldPlanItem = [pscustomobject]@{ Engine = 'Modular'; Type = 'Defender'; Id = 'MOD-ASR-002'; Setting = 'ASR.3b576869-a4ec-4529-8536-b80a7769e899' }
            $resPlan = Test-ModularAsrManagedByBaseline -Item $oldPlanItem -ManagedAsrGuids $guids -AsrMode 'Block' -Language 'en'
            $resPlan.IsManaged | Should -BeTrue

            # GUID not present in the Defender baseline is NOT filtered
            $unmanagedPlanItem = [pscustomobject]@{ Engine = 'Modular'; Type = 'Defender'; Id = 'MOD-ASR-999'; Setting = 'ASR.00000000-0000-0000-0000-000000000000' }
            (Test-ModularAsrManagedByBaseline -Item $unmanagedPlanItem -ManagedAsrGuids $guids -AsrMode 'Block' -Language 'en').IsManaged | Should -BeFalse

            # Non-ASR modular Defender rule is NOT filtered
            $modNonAsr = [pscustomobject]@{ Id = 'MOD-DEF-001'; Type = 'Defender'; Target = 'MpPreference'; Property = 'DisableRealtimeMonitoring' }
            (Test-ModularAsrManagedByBaseline -Item $modNonAsr -ManagedAsrGuids $guids -AsrMode 'Block' -Language 'en').IsManaged | Should -BeFalse
        }

        It 'enforces ApplyPlan elevation rules for non-admin runs (normal, WhatIf+Modular/Policy, WhatIf+Registry-only)' {
            $regOnlyItems = @([pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Id = 'V-1' })
            $mixedItems   = @(
                [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Id = 'V-1' }
                [pscustomobject]@{ Engine = 'Modular';  Type = 'Service';  Id = 'MOD-SVC-001' }
            )
            $policyItems  = @([pscustomobject]@{ Engine = 'Policy'; Type = 'Audit'; Id = 'V-2' })

            # 1. Not admin, not WhatIf -> throws immediately
            { Test-ApplyPlanElevationRequirement -Items $regOnlyItems -IsAdmin $false -WhatIfMode $false -Language 'en' } | Should -Throw '*Administrator*'
            { Test-ApplyPlanElevationRequirement -Items $regOnlyItems -IsAdmin $false -WhatIfMode $false -Language 'bg' } | Should -Throw '*администратор*'

            # 2. Not admin, WhatIf, plan has Modular or Policy -> throws immediately
            { Test-ApplyPlanElevationRequirement -Items $mixedItems  -IsAdmin $false -WhatIfMode $true -Language 'en' } | Should -Throw '*Modular*WhatIf*'
            { Test-ApplyPlanElevationRequirement -Items $policyItems -IsAdmin $false -WhatIfMode $true -Language 'bg' } | Should -Throw '*Policy*WhatIf*'

            # 3. Not admin, WhatIf, Registry-only -> allowed
            Test-ApplyPlanElevationRequirement -Items $regOnlyItems -IsAdmin $false -WhatIfMode $true -Language 'en' | Should -BeTrue

            # 4. Admin -> always allowed
            Test-ApplyPlanElevationRequirement -Items $mixedItems -IsAdmin $true -WhatIfMode $false -Language 'en' | Should -BeTrue
        }

        It 're-checks baseline applicability during ApplyPlan and skips items from newly inapplicable baselines' {
            $avail = @(Get-AvailableBaseline)
            $passiveEnv = [pscustomobject]@{ DefenderInstalled = $true; DefenderRunningMode = 'Passive'; DefenderStatusReadable = $true }
            $planItems = @(
                [pscustomobject]@{ Engine = 'Registry'; Set = 'OS';       Id = 'V-253254' }
                [pscustomobject]@{ Engine = 'Registry'; Set = 'Firewall'; Id = 'V-241990' }
                [pscustomobject]@{ Engine = 'Registry'; Set = 'Defender'; Id = 'V-213426' }
                [pscustomobject]@{ Engine = 'Registry'; Set = 'Defender'; Id = 'V-213456' }
            )

            $resEn = Test-ApplyPlanBaselineApplicability -PlanItems $planItems -AvailableBaselines $avail -Environment $passiveEnv -Language 'en'
            @($resEn.ActiveItems.Id)  | Should -Be @('V-253254', 'V-241990')
            @($resEn.SkippedItems.Count) | Should -Be 2
            $resEn.SkippedItems[0].Set    | Should -Be 'Defender'
            $resEn.SkippedItems[0].Reason | Should -Match 'Passive'

            $resBg = Test-ApplyPlanBaselineApplicability -PlanItems $planItems -AvailableBaselines $avail -Environment $passiveEnv -Language 'bg'
            $resBg.SkippedItems[0].Reason | Should -Match 'пасивен режим'
        }
    }
}
