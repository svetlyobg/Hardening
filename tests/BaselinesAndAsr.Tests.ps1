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

        It 'discovers Firewall, Defender, Edge, Chrome, Firefox, and M365Apps baselines from Microsoft/Baselines' {
            $names = @($script:avail | ForEach-Object { $_.Name })
            $names | Should -Contain 'Firewall'
            $names | Should -Contain 'Defender'
            $names | Should -Contain 'Edge'
            $names | Should -Contain 'Chrome'
            $names | Should -Contain 'Firefox'
            $names | Should -Contain 'M365Apps'
        }

        It 'handles Auto by separating applicable and inapplicable baselines alphabetically' {
            $passiveEnv = [pscustomobject]@{
                DefenderInstalled      = $true
                DefenderRunningMode    = 'Passive'
                DefenderStatusReadable = $true
                EdgeInstalled          = $true
                ChromeInstalled        = $false
                FirefoxInstalled       = $false
                OfficeInstalled        = $false
                AdobeReaderInstalled   = $false
                AdobeAcrobatInstalled  = $false
                ProjectInstalled       = $false
                DotNet4Installed       = $false
            }
            $res = Resolve-RequestedBaseline -Requested @('Auto') -Available $script:avail -Environment $passiveEnv -Language 'en'
            @($res.Applicable.Name)   | Should -Be @('Edge', 'Firewall')
            @($res.Inapplicable.Name) | Should -Be @('AdobeAcrobat', 'AdobeReader', 'Chrome', 'Defender', 'DHCP', 'DNS', 'DotNet4', 'Exchange', 'Firefox', 'IIS', 'M365Apps', 'MySQL', 'Project2016', 'SqlServer')
            ($res.Inapplicable | Where-Object Name -eq 'Defender').Reason | Should -Match 'Passive'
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
            @($basic.Baselines) | Should -Not -Contain 'Edge'
            @($basic.Baselines) | Should -Not -Contain 'Chrome'
            @($basic.Baselines) | Should -Not -Contain 'Firefox'
            @($basic.Baselines) | Should -Not -Contain 'M365Apps'
            $basic.AsrMode      | Should -BeNullOrEmpty

            $rec = Resolve-HardeningProfile -Config $script:config -ProfileName 'Recommended'
            @($rec.Baselines) | Should -Be @('Firewall', 'Defender', 'Edge', 'Chrome', 'Firefox', 'M365Apps', 'Project2016', 'AdobeReader', 'AdobeAcrobat', 'IIS', 'Exchange', 'DotNet4', 'DNS', 'DHCP', 'SqlServer', 'MySQL')
            $rec.AsrMode      | Should -Be 'Audit'

            $max = Resolve-HardeningProfile -Config $script:config -ProfileName 'Maximum'
            @($max.Baselines) | Should -Be @('Firewall', 'Defender', 'Edge', 'Chrome', 'Firefox', 'M365Apps', 'Project2016', 'AdobeReader', 'AdobeAcrobat', 'IIS', 'Exchange', 'DotNet4', 'DNS', 'DHCP', 'SqlServer', 'MySQL')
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
            $merged = @(Merge-RegistryRuleSet -InputRows $inputRows -Language 'en' -WarningVariable warns 3>$null)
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
            $mergedEn = @(Merge-RegistryRuleSet -InputRows $inputRows -Language 'en' -WarningVariable warnsEn 3>$null)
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

    Context 'Browser and Office baseline applicability and pure software detection' {
        It 'handles EdgeInstalled, ChromeInstalled, FirefoxInstalled, and OfficeInstalled for true, false, and null (bilingual)' {
            $cases = @(
                @{ Detect = 'EdgeInstalled';    Prop = 'EdgeInstalled';    EnMatch = 'Microsoft Edge'; BgMatch = 'Microsoft Edge' }
                @{ Detect = 'ChromeInstalled';  Prop = 'ChromeInstalled';  EnMatch = 'Google Chrome';  BgMatch = 'Google Chrome' }
                @{ Detect = 'FirefoxInstalled'; Prop = 'FirefoxInstalled'; EnMatch = 'Mozilla Firefox'; BgMatch = 'Mozilla Firefox' }
                @{ Detect = 'OfficeInstalled';  Prop = 'OfficeInstalled';  EnMatch = 'Office';            BgMatch = 'Office' }
                @{ Detect = 'ProjectInstalled'; Prop = 'ProjectInstalled'; EnMatch = 'Microsoft Project'; BgMatch = 'Microsoft Project' }
            )
            foreach ($c in $cases) {
                $envTrue = [pscustomobject]@{ $c.Prop = $true }
                (Test-BaselineApplicability -Detect $c.Detect -Environment $envTrue -Language 'en').Applicable | Should -BeTrue

                $envNull = [pscustomobject]@{ $c.Prop = $null }
                (Test-BaselineApplicability -Detect $c.Detect -Environment $envNull -Language 'en').Applicable | Should -BeTrue

                $envFalse = [pscustomobject]@{ $c.Prop = $false }
                $en = Test-BaselineApplicability -Detect $c.Detect -Environment $envFalse -Language 'en'
                $en.Applicable | Should -BeFalse
                $en.Reason     | Should -Match $c.EnMatch
                $en.Reason     | Should -Match 'not installed'

                $bg = Test-BaselineApplicability -Detect $c.Detect -Environment $envFalse -Language 'bg'
                $bg.Applicable | Should -BeFalse
                $bg.Reason     | Should -Match $c.BgMatch
                $bg.Reason     | Should -Match 'не е инсталиран'
            }
        }

        It 'detects installed software purely from App Paths, Uninstall DisplayNames, and ClickToRun without touching the registry' {
            $none = Resolve-InstalledSoftwareFromRegistryData -AppPathKeys @() -UninstallDisplayNames @('Microsoft Edge WebView2 Runtime', '7-Zip 24.08') -ClickToRunPresent $false
            $none.EdgeInstalled    | Should -BeFalse
            $none.ChromeInstalled  | Should -BeFalse
            $none.FirefoxInstalled | Should -BeFalse
            $none.OfficeInstalled  | Should -BeFalse
            $none.ProjectInstalled | Should -BeFalse

            $byApp = Resolve-InstalledSoftwareFromRegistryData -AppPathKeys @('msedge.exe', 'CHROME.EXE', 'firefox.exe', 'winword.exe', 'winproj.exe') -UninstallDisplayNames @() -ClickToRunPresent $false
            $byApp.EdgeInstalled    | Should -BeTrue
            $byApp.ChromeInstalled  | Should -BeTrue
            $byApp.FirefoxInstalled | Should -BeTrue
            $byApp.OfficeInstalled  | Should -BeTrue
            $byApp.ProjectInstalled | Should -BeTrue

            $byUn = Resolve-InstalledSoftwareFromRegistryData -AppPathKeys @() -UninstallDisplayNames @('Microsoft Edge', 'Google Chrome', 'Mozilla Firefox (x64 en-US)', 'Microsoft 365 Apps for enterprise - en-us', 'Microsoft Project Professional 2016') -ClickToRunPresent $false
            $byUn.EdgeInstalled    | Should -BeTrue
            $byUn.ChromeInstalled  | Should -BeTrue
            $byUn.FirefoxInstalled | Should -BeTrue
            $byUn.OfficeInstalled  | Should -BeTrue
            $byUn.ProjectInstalled | Should -BeTrue

            $byC2r = Resolve-InstalledSoftwareFromRegistryData -AppPathKeys @() -UninstallDisplayNames @() -ClickToRunPresent $true
            $byC2r.OfficeInstalled  | Should -BeTrue
            $byC2r.ProjectInstalled | Should -BeFalse
            $byC2r.EdgeInstalled    | Should -BeFalse

            $unreadable = Resolve-InstalledSoftwareFromRegistryData -RegistryReadable $false
            $unreadable.EdgeInstalled    | Should -BeNullOrEmpty
            $unreadable.ChromeInstalled  | Should -BeNullOrEmpty
            $unreadable.FirefoxInstalled | Should -BeNullOrEmpty
            $unreadable.OfficeInstalled  | Should -BeNullOrEmpty
            $unreadable.ProjectInstalled | Should -BeNullOrEmpty

            # Per-user Chrome detected purely from passed exe path (no disk access)
            $perUserChrome = Resolve-InstalledSoftwareFromRegistryData `
                -PerUserBrowserPaths @('C:\Users\alice\AppData\Local\Google\Chrome\Application\chrome.exe') `
                -PerUserScanComplete $true
            $perUserChrome.ChromeInstalled  | Should -BeTrue
            $perUserChrome.FirefoxInstalled | Should -BeFalse

            # Nothing found, but per-user scan was incomplete -> $null (fail-open / applicable)
            $incomplete = Resolve-InstalledSoftwareFromRegistryData -PerUserScanComplete $false
            $incomplete.ChromeInstalled  | Should -BeNullOrEmpty
            $incomplete.FirefoxInstalled | Should -BeNullOrEmpty

            # Nothing found and per-user scan was complete -> explicit $false
            $completeEmpty = Resolve-InstalledSoftwareFromRegistryData -PerUserScanComplete $true
            $completeEmpty.ChromeInstalled  | Should -BeFalse
            $completeEmpty.FirefoxInstalled | Should -BeFalse
        }

        It 're-checks applicability during ApplyPlan for browser/Office baselines too' {
            $avail = @(Get-AvailableBaseline)
            $envNoChrome = [pscustomobject]@{ EdgeInstalled = $true; ChromeInstalled = $false; FirefoxInstalled = $false; OfficeInstalled = $false }
            $planItems = @(
                [pscustomobject]@{ Engine = 'Registry'; Set = 'Edge';     Id = 'V-235723' }
                [pscustomobject]@{ Engine = 'Registry'; Set = 'Chrome';   Id = 'V-221567' }
                [pscustomobject]@{ Engine = 'Registry'; Set = 'M365Apps'; Id = 'V-223309' }
            )
            $res = Test-ApplyPlanBaselineApplicability -PlanItems $planItems -AvailableBaselines $avail -Environment $envNoChrome -Language 'en'
            @($res.ActiveItems.Id) | Should -Be @('V-235723')
            @($res.SkippedItems | ForEach-Object { $_.Item.Id }) | Should -Be @('V-221567', 'V-223309')
        }
    }

    Context 'RiskRules for Edge, Chrome, Firefox, and M365Apps baselines' {
        It 'classifies ExtensionInstallBlocklist=*, Office macros, browser password/sync/auth/revocation/cookies, and Set catch-alls' {
            $extBlock   = [pscustomobject]@{ Id = 'T-1'; Set = 'Chrome';   Path = 'HKLM\Software\Policies\Google\Chrome'; Name = 'ExtensionInstallBlockList'; Value = '*' }
            $officeMac1 = [pscustomobject]@{ Id = 'T-2'; Set = 'M365Apps'; Path = 'HKLM\Software\Policies\Microsoft\Office\16.0\Word\Security'; Name = 'VBAWarnings'; Value = '3' }
            $officeMac2 = [pscustomobject]@{ Id = 'T-3'; Set = 'M365Apps'; Path = 'HKLM\Software\Policies\Microsoft\Office\16.0\Word\Security'; Name = 'blockcontentexecutionfrominternet'; Value = '1' }
            $pwdMgr     = [pscustomobject]@{ Id = 'T-4'; Set = 'Edge';     Path = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'PasswordManagerEnabled'; Value = '0' }
            $syncDis    = [pscustomobject]@{ Id = 'T-5'; Set = 'Chrome';   Path = 'HKLM\Software\Policies\Google\Chrome'; Name = 'SyncDisabled'; Value = '1' }
            $ffAcct     = [pscustomobject]@{ Id = 'T-6'; Set = 'Firefox';  Path = 'HKLM\SOFTWARE\Policies\Mozilla\Firefox'; Name = 'DisableFirefoxAccounts'; Value = '1' }
            $authSch    = [pscustomobject]@{ Id = 'T-7'; Set = 'Edge';     Path = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'AuthSchemes'; Value = 'ntlm,negotiate' }
            $revCheck   = [pscustomobject]@{ Id = 'T-8'; Set = 'Chrome';   Path = 'HKLM\Software\Policies\Google\Chrome'; Name = 'EnableOnlineRevocationChecks'; Value = '1' }
            $cookies    = [pscustomobject]@{ Id = 'T-9'; Set = 'Edge';     Path = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'DefaultCookiesSetting'; Value = '4' }
            $devEdge    = [pscustomobject]@{ Id = 'T-9a'; Set = 'Edge';    Path = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'DeveloperToolsAvailability'; Value = '2' }
            $devFf      = [pscustomobject]@{ Id = 'T-9b'; Set = 'Firefox'; Path = 'HKLM\SOFTWARE\Policies\Mozilla\Firefox'; Name = 'DisableDeveloperTools'; Value = '1' }

            $edgeLow    = [pscustomobject]@{ Id = 'T-10'; Set = 'Edge';     Path = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'AutoplayAllowed'; Value = '0' }
            $chromeLow  = [pscustomobject]@{ Id = 'T-11'; Set = 'Chrome';   Path = 'HKLM\Software\Policies\Google\Chrome'; Name = 'AutoplayAllowed'; Value = '0' }
            $ffLow      = [pscustomobject]@{ Id = 'T-12'; Set = 'Firefox';  Path = 'HKLM\SOFTWARE\Policies\Mozilla\Firefox'; Name = 'DisableTelemetry'; Value = '1' }
            $m365Med    = [pscustomobject]@{ Id = 'T-13'; Set = 'M365Apps'; Path = 'HKLM\Software\Policies\Microsoft\office\16.0\lync'; Name = 'enablesiphighsecuritymode'; Value = '1' }

            Get-RuleRiskLevel -Rule $extBlock   -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $officeMac1 -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $officeMac2 -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $pwdMgr     -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $syncDis    -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $ffAcct     -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $authSch    -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $revCheck   -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $cookies    -Engine 'Registry' -Config $script:config | Should -Be 'High'
            Get-RuleRiskLevel -Rule $devEdge    -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $devFf      -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
            Get-RuleRiskLevel -Rule $edgeLow    -Engine 'Registry' -Config $script:config | Should -Be 'Low'
            Get-RuleRiskLevel -Rule $chromeLow  -Engine 'Registry' -Config $script:config | Should -Be 'Low'
            Get-RuleRiskLevel -Rule $ffLow      -Engine 'Registry' -Config $script:config | Should -Be 'Low'
            Get-RuleRiskLevel -Rule $m365Med    -Engine 'Registry' -Config $script:config | Should -Be 'Medium'
        }
    }

    Context 'Convert-StigToCsv browser/Office check-content formats and HKCU handling' {
        It 'parses Edge, Chrome, Firefox, and HKCU Office rules, trims trailing path periods, and sends multi-value/list/unsupported-hive rules to needs-review' {
            $tmpDir = Join-Path ([IO.Path]::GetTempPath()) ("conv-test-{0}" -f [guid]::NewGuid())
            New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
            try {
                $xmlPath = Join-Path $tmpDir 'sample-xccdf.xml'
                $xccdf = @'
<?xml version="1.0" encoding="utf-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.1" id="Sample">
  <Group id="V-900001">
    <Rule id="SV-900001" severity="medium">
      <version>TEST-EDGE-01</version>
      <title>Edge InPrivate disabled</title>
      <fixtext>Configure policy.</fixtext>
      <check><check-content>The policy value for "Computer Configuration/Administrative Templates/Microsoft Edge/Configure InPrivate mode availability" must be set to "enabled".
Use the Windows Registry Editor to navigate to the following key:
HKLM\SOFTWARE\Policies\Microsoft\Edge
If the value for "InPrivateModeAvailability" is not set to "REG_DWORD = 1", this is a finding.</check-content></check>
    </Rule>
  </Group>
  <Group id="V-900002">
    <Rule id="SV-900002" severity="medium">
      <version>TEST-CHR-01</version>
      <title>Chrome password manager disabled</title>
      <fixtext>Configure policy.</fixtext>
      <check><check-content>Universal method:
1. Type chrome://policy
Windows method:
1. Start regedit
2. Navigate to HKLM\Software\Policies\Google\Chrome\
3. If the PasswordManagerEnabled value name does not exist or its value data is not set to 0, then this is a finding.</check-content></check>
    </Rule>
  </Group>
  <Group id="V-900003">
    <Rule id="SV-900003" severity="medium">
      <version>TEST-FF-01</version>
      <title>Firefox telemetry disabled</title>
      <fixtext>Windows group policy:
1. Open gpedit.msc
2. Navigate to Policy Path: Computer Configuration\Administrative Templates\Mozilla\Firefox
Policy Name: Disable Telemetry
Policy State: Enabled</fixtext>
      <check><check-content>Type "about:policies" in the browser window.
If "DisableTelemetry" is not displayed under Policy Name or the Policy Value is not "true", this is a finding.</check-content></check>
    </Rule>
  </Group>
  <Group id="V-900004">
    <Rule id="SV-900004" severity="medium">
      <version>TEST-OFF-HKCU</version>
      <title>Office HKCU macro setting</title>
      <fixtext>Configure policy.</fixtext>
      <check><check-content>Use the Windows Registry Editor to navigate to the following key:
HKCU\Software\Policies\Microsoft\Office\16.0\access\security.
If the value blockcontentexecutionfrominternet is set to REG_DWORD = 1, this is not a finding.</check-content></check>
    </Rule>
  </Group>
  <Group id="V-900005">
    <Rule id="SV-900005" severity="medium">
      <version>TEST-EDGE-LIST</version>
      <title>Edge extension blocklist</title>
      <fixtext>Configure policy.</fixtext>
      <check><check-content>Use the Windows Registry Editor to navigate to the following key:
HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist\1
If the value for "1" is not set to "REG_SZ = *", this is a finding.</check-content></check>
    </Rule>
  </Group>
  <Group id="V-900006">
    <Rule id="SV-900006" severity="medium">
      <version>TEST-OFF-REGSZ</version>
      <title>Office HKCU quoted REG_SZ with commas</title>
      <fixtext>Configure policy.</fixtext>
      <check><check-content>Use the Windows Registry Editor to navigate to the following key:
HKCU\software\policies\microsoft\office\16.0\common\security
If the value defaultencryption12 is set to REG_SZ = "Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256", this is not a finding.</check-content></check>
    </Rule>
  </Group>
  <Group id="V-900007">
    <Rule id="SV-900007" severity="medium">
      <version>TEST-OFF-MULTI</version>
      <title>Office HKCU multi-value acceptable</title>
      <fixtext>Configure policy.</fixtext>
      <check><check-content>Use the Windows Registry Editor to navigate to the following key:
HKCU\software\policies\Microsoft\office\16.0\word\security
If the value vbawarnings is REG_DWORD = 3, this is not a finding. A value of REG_DWORD = 4 is also acceptable.</check-content></check>
    </Rule>
  </Group>
  <Group id="V-900008">
    <Rule id="SV-900008" severity="medium">
      <version>TEST-HKCR</version>
      <title>Unsupported hive</title>
      <fixtext>Configure policy.</fixtext>
      <check><check-content>Registry Hive: HKEY_CLASSES_ROOT
Registry Path: \TestKey\
Value Name: Flag
Value Type: REG_DWORD
Value: 1</check-content></check>
    </Rule>
  </Group>
</Benchmark>
'@
                Set-Content -LiteralPath $xmlPath -Value $xccdf -Encoding UTF8
                $convPath = Join-Path $script:repoRoot 'Microsoft\Common\Convert-StigToCsv.ps1'
                & $convPath -XccdfFile $xmlPath -OutDir $tmpDir -Prefix stig 6>$null

                $ready = @(Import-Csv (Join-Path $tmpDir 'stig-settings.csv'))
                $nr    = @(Import-Csv (Join-Path $tmpDir 'stig-needs-review.csv'))

                $ready.Count | Should -Be 5
                ($ready | Where-Object Id -eq 'V-900001').Name  | Should -Be 'InPrivateModeAvailability'
                ($ready | Where-Object Id -eq 'V-900001').Value | Should -Be '1'
                ($ready | Where-Object Id -eq 'V-900002').Name  | Should -Be 'PasswordManagerEnabled'
                ($ready | Where-Object Id -eq 'V-900002').Value | Should -Be '0'
                ($ready | Where-Object Id -eq 'V-900003').Path  | Should -Be 'HKLM\SOFTWARE\Policies\Mozilla\Firefox'
                ($ready | Where-Object Id -eq 'V-900003').Name  | Should -Be 'DisableTelemetry'
                ($ready | Where-Object Id -eq 'V-900003').Value | Should -Be '1'
                ($ready | Where-Object Id -eq 'V-900004').Path  | Should -Be 'HKCU\Software\Policies\Microsoft\Office\16.0\access\security'
                ($ready | Where-Object Id -eq 'V-900004').Name  | Should -Be 'blockcontentexecutionfrominternet'
                ($ready | Where-Object Id -eq 'V-900004').Value | Should -Be '1'
                ($ready | Where-Object Id -eq 'V-900006').Path  | Should -Be 'HKCU\software\policies\microsoft\office\16.0\common\security'
                ($ready | Where-Object Id -eq 'V-900006').Type  | Should -Be 'String'
                ($ready | Where-Object Id -eq 'V-900006').Value | Should -Be 'Microsoft Enhanced RSA and AES Cryptographic Provider,AES 256,256'

                $nr.Count | Should -Be 3
                ($nr | Where-Object Id -eq 'V-900005').Reason | Should -Be 'list/indexed registry policy'
                ($nr | Where-Object Id -eq 'V-900007').Reason | Should -Be 'conditional / alternative values'
                ($nr | Where-Object Id -eq 'V-900008').Reason | Should -Be 'unsupported registry hive'
            } finally {
                Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Context 'HKCU per-user registry helpers' {
        It 'detects HKCU paths and extracts subpaths cleanly' {
            Test-IsHkcuRegistryPath -Path 'HKCU\Software\Policies\Microsoft\Office\16.0\word\security' | Should -BeTrue
            Test-IsHkcuRegistryPath -Path 'HKEY_CURRENT_USER\Software\Test' | Should -BeTrue
            Test-IsHkcuRegistryPath -Path 'HKLM\Software\Policies\Microsoft\Edge' | Should -BeFalse
            Test-IsHkcuRegistryPath -Path '' | Should -BeFalse

            Get-HkcuSubPath -Path 'HKCU\Software\Policies\Microsoft\Office\16.0\word\security' | Should -Be 'Software\Policies\Microsoft\Office\16.0\word\security'
            Get-HkcuSubPath -Path 'HKEY_CURRENT_USER\Software\Test' | Should -Be 'Software\Test'
            Get-HkcuSubPath -Path 'HKLM\Software\Test' | Should -BeNullOrEmpty
        }

        It 'filters interactive user SIDs (local/domain and Entra ID) and excludes system/Classes hives' {
            Test-InteractiveUserSid -Sid 'S-1-5-21-123456789-987654321-111111111-1001' | Should -BeTrue
            Test-InteractiveUserSid -Sid 'S-1-12-1-123456789-987654321-111111111-222222222' | Should -BeTrue
            Test-InteractiveUserSid -Sid 'S-1-5-21-123456789-987654321-111111111-1001_Classes' | Should -BeFalse
            Test-InteractiveUserSid -Sid '.DEFAULT' | Should -BeFalse
            Test-InteractiveUserSid -Sid 'S-1-5-18' | Should -BeFalse
            Test-InteractiveUserSid -Sid 'S-1-5-19' | Should -BeFalse
            Test-InteractiveUserSid -Sid 'S-1-5-20' | Should -BeFalse
        }

        It 'resolves loaded user SIDs, falls back to CurrentUser when empty, and appends DefaultUser when requested' {
            $p = 'HKCU\Software\Policies\Microsoft\Office\16.0\access\security'
            $sidA = 'S-1-5-21-1-2-3-1001'
            $sidB = 'S-1-5-21-1-2-3-1002'

            $t1 = @(Resolve-HkcuTargetHive -Path $p -LoadedUserSids @($sidB, $sidA, "$($sidA)_Classes", 'S-1-5-18') -DefaultUserMountKey 'HKEY_USERS\Hardening_DefaultUser_99')
            $t1.Count | Should -Be 3
            $t1[0].Scope | Should -Be 'UserProfile'
            $t1[0].RegistryPath | Should -Be "HKEY_USERS\$sidA\Software\Policies\Microsoft\Office\16.0\access\security"
            $t1[1].RegistryPath | Should -Be "HKEY_USERS\$sidB\Software\Policies\Microsoft\Office\16.0\access\security"
            $t1[2].Scope | Should -Be 'DefaultUser'
            $t1[2].RegistryPath | Should -Be 'HKEY_USERS\Hardening_DefaultUser_99\Software\Policies\Microsoft\Office\16.0\access\security'

            $tFallback = @(Resolve-HkcuTargetHive -Path $p -LoadedUserSids @() -IncludeDefaultUserPlaceholder)
            $tFallback.Count | Should -Be 2
            $tFallback[0].Scope | Should -Be 'CurrentUser'
            $tFallback[0].RegistryPath | Should -Be 'HKEY_CURRENT_USER\Software\Policies\Microsoft\Office\16.0\access\security'
            $tFallback[1].Scope | Should -Be 'DefaultUser'
            $tFallback[1].IsPlaceholder | Should -BeTrue
        }

        It 'evaluates single-profile and multi-profile HKCU aggregate compliance deterministically' {
            $oneOk = Test-HkcuAggregateCompliance -TargetStates @(
                [pscustomobject]@{ Label = 'SID-1'; Scope = 'UserProfile'; Value = 1; Kind = 'DWord'; IsPlaceholder = $false }
            ) -ExpectedType 'DWord' -WantedValue '1'
            $oneOk.Compliant | Should -BeTrue
            $oneOk.DisplayCurrent | Should -Be 1
            $oneOk.CanonicalKind | Should -Be 'DWord'
            $oneOk.NonCompliantTargets.Count | Should -Be 0

            $oneWrongType = Test-HkcuAggregateCompliance -TargetStates @(
                [pscustomobject]@{ Label = 'SID-1'; Scope = 'UserProfile'; Value = '1'; Kind = 'String'; IsPlaceholder = $false }
            ) -ExpectedType 'DWord' -WantedValue '1' -Language bg
            $oneWrongType.Compliant | Should -BeFalse
            $oneWrongType.DisplayCurrent | Should -Match 'String, а не DWord'

            $multiMixed = Test-HkcuAggregateCompliance -TargetStates @(
                [pscustomobject]@{ Label = 'SID-2'; Scope = 'UserProfile'; Value = $null; Kind = 'Absent'; IsPlaceholder = $false }
                [pscustomobject]@{ Label = 'SID-1'; Scope = 'UserProfile'; Value = 1; Kind = 'DWord'; IsPlaceholder = $false }
            ) -ExpectedType 'DWord' -WantedValue '1' -Language en
            $multiMixed.Compliant | Should -BeFalse
            $multiMixed.DisplayCurrent | Should -Be '1/2 OK'
            $multiMixed.CanonicalKind | Should -Be 'MultiUser'
            $multiMixed.CanonicalValue | Should -Be 'SID-1=DWord:1;SID-2=Absent:'
            $multiMixed.NonCompliantTargets.Count | Should -Be 1
            $multiMixed.NonCompliantTargets[0].Label | Should -Be 'SID-2'

            $multiMixedBg = Test-HkcuAggregateCompliance -TargetStates @(
                [pscustomobject]@{ Label = 'SID-1'; Scope = 'UserProfile'; Value = 1; Kind = 'DWord'; IsPlaceholder = $false }
                [pscustomobject]@{ Label = 'SID-2'; Scope = 'UserProfile'; Value = 0; Kind = 'DWord'; IsPlaceholder = $false }
            ) -ExpectedType 'DWord' -WantedValue '1' -Language bg
            $multiMixedBg.DisplayCurrent | Should -Be '1/2 ОК'
        }

        It 'builds scoped backup entries and resolves rollback paths for Machine, loaded/unloaded UserProfile, and DefaultUser' {
            $m = ConvertTo-RegistryBackupEntry -Path 'HKLM\Software\Test' -Name 'Flag' -Type 'DWord' -Old 0
            ($m.PSObject.Properties.Name -contains 'Scope') | Should -BeFalse
            (Resolve-RollbackTargetPath -BackupEntry $m).RegistryPath | Should -Be 'HKLM\Software\Test'

            $sid = 'S-1-5-21-1-2-3-1001'
            $u = ConvertTo-RegistryBackupEntry -Path "HKEY_USERS\$sid\Software\Test" -Name 'Flag' -Type 'DWord' -Old $null -Scope 'UserProfile' -UserSid $sid -RelativePath 'Software\Test'
            $resLoaded = Resolve-RollbackTargetPath -BackupEntry $u -LoadedUserSids @($sid)
            $resLoaded.NeedsProfileLoad | Should -BeFalse
            $resLoaded.RegistryPath | Should -Be "HKEY_USERS\$sid\Software\Test"

            $resUnloaded = Resolve-RollbackTargetPath -BackupEntry $u -LoadedUserSids @()
            $resUnloaded.NeedsProfileLoad | Should -BeTrue
            $resUnloaded.UserSid | Should -Be $sid
            $resUnloaded.RelativePath | Should -Be 'Software\Test'

            $d = ConvertTo-RegistryBackupEntry -Path 'HKCU\Software\Test' -Name 'Flag' -Type 'DWord' -Old $null -Scope 'DefaultUser' -RelativePath 'Software\Test'
            $resDef = Resolve-RollbackTargetPath -BackupEntry $d -DefaultUserMountKey 'HKEY_USERS\Hardening_DefaultUser_42'
            $resDef.Scope | Should -Be 'DefaultUser'
            $resDef.RegistryPath | Should -Be 'HKEY_USERS\Hardening_DefaultUser_42\Software\Test'
        }
    }

    Context 'Test-RegistryRollbackValueMatch (Rollback read-back)' {
        BeforeAll {
            # backups are read from JSON, so run every Old value through the same round trip
            function script:Get-JsonOld($Value) {
                $e = ConvertTo-RegistryBackupEntry -Path 'HKLM\Software\Test' -Name 'V' -Type 'String' -Old $Value
                (ConvertTo-Json -InputObject @($e) -Depth 5 | ConvertFrom-Json)[0].Old
            }
        }

        It 'accepts an absent value when the backup says it did not exist' {
            Test-RegistryRollbackValueMatch -Old $null -Type 'DWord' -Actual $null -ActualKind 'Absent' | Should -BeNullOrEmpty
        }

        It 'reports a value that should have been removed' {
            Test-RegistryRollbackValueMatch -Old $null -Type 'DWord' -Actual 1 -ActualKind 'DWord' | Should -Be 'expected absent, found DWord'
        }

        It 'reports a value that should have been restored but is missing' {
            Test-RegistryRollbackValueMatch -Old 5 -Type 'DWord' -Actual $null -ActualKind 'Absent' | Should -Be 'expected DWord, value is missing'
        }

        It 'reports a wrong registry type even when the value looks the same' {
            Test-RegistryRollbackValueMatch -Old 1 -Type 'DWord' -Actual '1' -ActualKind 'String' | Should -Be 'expected type DWord, found String'
        }

        It 'compares DWord numbers, treating -1 and 4294967295 as the same value' {
            Test-RegistryRollbackValueMatch -Old (Get-JsonOld 1) -Type 'DWord' -Actual ([int]1) -ActualKind 'DWord' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old (Get-JsonOld ([int]-1)) -Type 'DWord' -Actual ([int]-1) -ActualKind 'DWord' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old 4294967295 -Type 'DWord' -Actual ([int]-1) -ActualKind 'DWord' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old 0 -Type 'DWord' -Actual ([int]1) -ActualKind 'DWord' | Should -Be "value is '1'"
        }

        It 'compares QWord numbers, including negative .NET values' {
            Test-RegistryRollbackValueMatch -Old (Get-JsonOld ([long]5000000000)) -Type 'QWord' -Actual ([long]5000000000) -ActualKind 'QWord' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old '18446744073709551615' -Type 'QWord' -Actual ([long]-1) -ActualKind 'QWord' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old 1 -Type 'QWord' -Actual ([long]2) -ActualKind 'QWord' | Should -Not -BeNullOrEmpty
        }

        It 'compares String case-sensitively and ExpandString unexpanded' {
            Test-RegistryRollbackValueMatch -Old (Get-JsonOld 'Allow') -Type 'String' -Actual 'Allow' -ActualKind 'String' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old 'Allow' -Type 'String' -Actual 'allow' -ActualKind 'String' | Should -Be "value is 'allow'"
            Test-RegistryRollbackValueMatch -Old (Get-JsonOld '%SystemRoot%\Temp') -Type 'ExpandString' -Actual '%SystemRoot%\Temp' -ActualKind 'ExpandString' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old '%SystemRoot%\Temp' -Type 'ExpandString' -Actual 'C:\Windows\Temp' -ActualKind 'ExpandString' | Should -Not -BeNullOrEmpty
        }

        It 'compares MultiString element by element, also with a single element from JSON' {
            Test-RegistryRollbackValueMatch -Old (Get-JsonOld ([string[]]@('a', 'b'))) -Type 'MultiString' -Actual ([string[]]@('a', 'b')) -ActualKind 'MultiString' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old (Get-JsonOld ([string[]]@('only'))) -Type 'MultiString' -Actual ([string[]]@('only')) -ActualKind 'MultiString' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old @('a', 'b') -Type 'MultiString' -Actual ([string[]]@('b', 'a')) -ActualKind 'MultiString' | Should -Be "value is 'b,a'"
            Test-RegistryRollbackValueMatch -Old @('a', 'b') -Type 'MultiString' -Actual ([string[]]@('a')) -ActualKind 'MultiString' | Should -Not -BeNullOrEmpty
        }

        It 'compares Binary byte by byte' {
            Test-RegistryRollbackValueMatch -Old (Get-JsonOld ([byte[]]@(1, 2, 255))) -Type 'Binary' -Actual ([byte[]]@(1, 2, 255)) -ActualKind 'Binary' | Should -BeNullOrEmpty
            Test-RegistryRollbackValueMatch -Old @(1, 2, 255) -Type 'Binary' -Actual ([byte[]]@(1, 2, 254)) -ActualKind 'Binary' | Should -Not -BeNullOrEmpty
        }
    }
}
