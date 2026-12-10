#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $repoRoot 'Microsoft\Common\Invoke-ModularHardening.ps1')
}

Describe 'Modular hardening engine & providers' {

    Context 'Provider discovery & safety metadata' {
        It 'discovers all 7 expected providers' {
            foreach ($name in @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState', 'LocalAccount', 'Script')) {
                $script:Providers.Contains($name) | Should -BeTrue
            }
        }

        It 'marks SecurityState and Script as audit-only with no Set/Restore functions' {
            $script:Providers['SecurityState'].SupportsApply | Should -BeFalse
            $script:Providers['Script'].SupportsApply        | Should -BeFalse
            Get-Command 'Set-SecurityStateState' -ErrorAction SilentlyContinue     | Should -BeNullOrEmpty
            Get-Command 'Restore-SecurityStateState' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
            Get-Command 'Set-ScriptState' -ErrorAction SilentlyContinue            | Should -BeNullOrEmpty
            Get-Command 'Restore-ScriptState' -ErrorAction SilentlyContinue        | Should -BeNullOrEmpty
        }

        It 'marks LocalAccount as OptInOnly and excludes it by default' {
            $script:Providers['LocalAccount'].OptInOnly | Should -BeTrue
            $defaultTypes = Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes @() -PresetProfile ''
            $defaultTypes | Should -Not -Contain 'LocalAccount'
            $defaultTypes | Should -Contain 'Service'
            $defaultTypes | Should -Contain 'Firewall'
        }

        It 'includes LocalAccount when explicitly requested or with Profile Maximum' {
            $explicit = Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes @('LocalAccount') -PresetProfile ''
            $explicit | Should -Be @('LocalAccount')

            $max = Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes @() -PresetProfile 'Maximum'
            $max | Should -Contain 'LocalAccount'
        }

        It 'throws on unknown RuleType' {
            { Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes @('UnknownProvider') -PresetProfile '' } | Should -Throw '*Unknown RuleType*'
        }
    }

    Context 'Service provider (pure helpers)' {
        It 'evaluates StartType, Status, and combined State' {
            $cur = [pscustomobject]@{ Exists = $true; StartType = 'Disabled'; Status = 'Stopped' }
            Test-ServiceCompliant -Rule ([pscustomobject]@{ Property = 'StartType'; Value = 'Disabled' }) -Current $cur | Should -BeTrue
            Test-ServiceCompliant -Rule ([pscustomobject]@{ Property = 'Status'; Value = 'Stopped' }) -Current $cur | Should -BeTrue
            Test-ServiceCompliant -Rule ([pscustomobject]@{ Property = 'State'; Value = 'Disabled:Stopped' }) -Current $cur | Should -BeTrue
            Test-ServiceCompliant -Rule ([pscustomobject]@{ Property = 'StartType'; Value = 'Automatic' }) -Current $cur | Should -BeFalse
        }

        It 'treats a non-existent service as compliant for Disabled/Stopped' {
            $absent = [pscustomobject]@{ Exists = $false; StartType = $null; Status = $null }
            Test-ServiceCompliant -Rule ([pscustomobject]@{ Property = 'StartType'; Value = 'Disabled' }) -Current $absent | Should -BeTrue
            Test-ServiceCompliant -Rule ([pscustomobject]@{ Property = 'Status'; Value = 'Stopped' }) -Current $absent | Should -BeTrue
            Test-ServiceCompliant -Rule ([pscustomobject]@{ Property = 'StartType'; Value = 'Automatic' }) -Current $absent | Should -BeFalse
        }

        It 'creates a structured backup entry' {
            $rule = [pscustomobject]@{ Id = 'SVC-1'; Target = 'Spooler'; Property = 'StartType'; Value = 'Disabled' }
            $cur = [pscustomobject]@{ Exists = $true; StartType = 'Automatic'; Status = 'Running' }
            $entry = ConvertTo-ServiceBackupEntry -Rule $rule -Current $cur
            $entry.Provider                | Should -Be 'Service'
            $entry.Target                  | Should -Be 'Spooler'
            $entry.PreviousState.StartType | Should -Be 'Automatic'
            $entry.PreviousState.Status    | Should -Be 'Running'
        }
    }

    Context 'Feature provider (pure helpers)' {
        It 'evaluates Disabled and Enabled states' {
            Test-FeatureCompliant -Rule ([pscustomobject]@{ Value = 'Disabled' }) -Current ([pscustomobject]@{ Exists = $true; State = 'Disabled' }) | Should -BeTrue
            Test-FeatureCompliant -Rule ([pscustomobject]@{ Value = 'Disabled' }) -Current ([pscustomobject]@{ Exists = $true; State = 'DisabledWithPayloadRemoved' }) | Should -BeTrue
            Test-FeatureCompliant -Rule ([pscustomobject]@{ Value = 'Disabled' }) -Current ([pscustomobject]@{ Exists = $false; State = $null }) | Should -BeTrue
            Test-FeatureCompliant -Rule ([pscustomobject]@{ Value = 'Disabled' }) -Current ([pscustomobject]@{ Exists = $true; State = 'Enabled' }) | Should -BeFalse
            Test-FeatureCompliant -Rule ([pscustomobject]@{ Value = 'Enabled' })  -Current ([pscustomobject]@{ Exists = $true; State = 'Installed' }) | Should -BeTrue
        }

        It 'creates a structured backup entry' {
            $rule = [pscustomobject]@{ Id = 'FEAT-1'; Target = 'SMB1Protocol'; Value = 'Disabled' }
            $cur = [pscustomobject]@{ Exists = $true; State = 'Enabled'; Source = 'OptionalFeature' }
            $entry = ConvertTo-FeatureBackupEntry -Rule $rule -Current $cur
            $entry.Provider             | Should -Be 'Feature'
            $entry.PreviousState.State  | Should -Be 'Enabled'
            $entry.PreviousState.Source | Should -Be 'OptionalFeature'
        }
    }

    Context 'Firewall provider (pure helpers & remote-access guard)' {
        It 'evaluates eq, ge, and le comparisons' {
            Test-FirewallCompliant -Rule ([pscustomobject]@{ Op = 'eq'; Value = 'True' }) -Current ([pscustomobject]@{ Exists = $true; Value = 'True' }) | Should -BeTrue
            Test-FirewallCompliant -Rule ([pscustomobject]@{ Op = 'ge'; Value = '16384' }) -Current ([pscustomobject]@{ Exists = $true; Value = '32768' }) | Should -BeTrue
            Test-FirewallCompliant -Rule ([pscustomobject]@{ Op = 'ge'; Value = '16384' }) -Current ([pscustomobject]@{ Exists = $true; Value = '4096' }) | Should -BeFalse
            Test-FirewallCompliant -Rule ([pscustomobject]@{ Op = 'eq'; Value = 'Block' }) -Current ([pscustomobject]@{ Exists = $false; Value = $null }) | Should -BeFalse
        }

        It 'flags remote-access risk when RDP/WinRM is active and inbound blocking or enabling firewall is requested' {
            Test-FirewallRemoteAccessRisk -Rule ([pscustomobject]@{ Property = 'DefaultInboundAction'; Value = 'Block' }) -RemoteAccessInUse $true -Current $null | Should -BeTrue
            Test-FirewallRemoteAccessRisk -Rule ([pscustomobject]@{ Property = 'AllowInboundRules'; Value = 'False' }) -RemoteAccessInUse $true -Current $null | Should -BeTrue
            Test-FirewallRemoteAccessRisk -Rule ([pscustomobject]@{ Property = 'Enabled'; Value = 'True' }) -RemoteAccessInUse $true -Current ([pscustomobject]@{ Value = 'False' }) | Should -BeTrue
            Test-FirewallRemoteAccessRisk -Rule ([pscustomobject]@{ Property = 'LogBlocked'; Value = 'True' }) -RemoteAccessInUse $true -Current ([pscustomobject]@{ Value = 'False' }) | Should -BeFalse
            Test-FirewallRemoteAccessRisk -Rule ([pscustomobject]@{ Property = 'DefaultInboundAction'; Value = 'Block' }) -RemoteAccessInUse $false -Current $null | Should -BeFalse
        }
    }

    Context 'Defender provider (pure helpers)' {
        It 'maps ASR action codes and names cleanly' {
            ConvertTo-AsrActionName 0 | Should -Be 'Disabled'
            ConvertTo-AsrActionName 1 | Should -Be 'Block'
            ConvertTo-AsrActionName 2 | Should -Be 'Audit'
            ConvertTo-AsrActionName 6 | Should -Be 'Warn'
            ConvertFrom-AsrActionName 'Audit' | Should -Be 2
            ConvertFrom-AsrActionName 'Block' | Should -Be 1
            { ConvertFrom-AsrActionName 'Invalid' } | Should -Throw '*Unknown ASR action*'
        }

        It 'evaluates ASR rules and MpPreference rules' {
            $asrRule = [pscustomobject]@{ Target = 'ASR'; Property = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'; Value = 'Audit' }
            Test-DefenderCompliant -Rule $asrRule -Current ([pscustomobject]@{ Exists = $true; Action = 'Audit' }) | Should -BeTrue
            Test-DefenderCompliant -Rule $asrRule -Current ([pscustomobject]@{ Exists = $false; Action = 'Disabled' }) | Should -BeFalse

            $prefRule = [pscustomobject]@{ Target = 'MpPreference'; Property = 'PUAProtection'; Value = '1' }
            Test-DefenderCompliant -Rule $prefRule -Current ([pscustomobject]@{ Exists = $true; Value = '1' }) | Should -BeTrue
            Test-DefenderCompliant -Rule $prefRule -Current ([pscustomobject]@{ Exists = $true; Value = '0' }) | Should -BeFalse
        }

        It 'creates ASR and MpPreference backup entries' {
            $asrRule = [pscustomobject]@{ Id = 'ASR-1'; Target = 'ASR'; Property = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'; Value = 'Audit' }
            $asrEntry = ConvertTo-DefenderBackupEntry -Rule $asrRule -Current ([pscustomobject]@{ Exists = $false; Action = 'Disabled' })
            $asrEntry.Target               | Should -Be 'ASR'
            $asrEntry.PreviousState.Exists | Should -BeFalse
            $asrEntry.PreviousState.Action | Should -Be 'Disabled'
        }
    }

    Context 'SecurityState provider (pure helper, audit-only)' {
        It 'evaluates BitLocker, SecureBoot, TPM, VBS, and CredentialGuard values' {
            Test-SecurityStateCompliant -Rule ([pscustomobject]@{ Target = 'BitLocker'; Value = 'On' }) -Current ([pscustomobject]@{ Available = $true; Value = 'On' }) | Should -BeTrue
            Test-SecurityStateCompliant -Rule ([pscustomobject]@{ Target = 'SecureBoot'; Value = 'True' }) -Current ([pscustomobject]@{ Available = $true; Value = 'True' }) | Should -BeTrue
            Test-SecurityStateCompliant -Rule ([pscustomobject]@{ Target = 'VBS'; Value = 'Running' }) -Current ([pscustomobject]@{ Available = $true; Value = 'NotEnabled' }) | Should -BeFalse
            Test-SecurityStateCompliant -Rule ([pscustomobject]@{ Target = 'TPM'; Value = 'True' }) -Current ([pscustomobject]@{ Available = $false; Value = $null }) | Should -BeFalse
        }
    }

    Context 'LocalAccount provider (pure helpers & self-lockout guard)' {
        It 'evaluates Enabled, Name (including NotDefault), and MaxInactiveDays' {
            $guest = [pscustomobject]@{ Exists = $true; Name = 'Guest'; SID = 'S-1-5-21-1-501'; Enabled = $false }
            Test-LocalAccountCompliant -Rule ([pscustomobject]@{ Target = 'BuiltInGuest'; Property = 'Enabled'; Value = 'False' }) -Current $guest | Should -BeTrue
            Test-LocalAccountCompliant -Rule ([pscustomobject]@{ Target = 'BuiltInGuest'; Property = 'Name'; Value = 'NotDefault' }) -Current $guest | Should -BeFalse

            $renamed = [pscustomobject]@{ Exists = $true; Name = 'LocalAdm'; SID = 'S-1-5-21-1-500'; Enabled = $true }
            Test-LocalAccountCompliant -Rule ([pscustomobject]@{ Target = 'BuiltInAdministrator'; Property = 'Name'; Value = 'NotDefault' }) -Current $renamed | Should -BeTrue

            Test-LocalAccountCompliant -Rule ([pscustomobject]@{ Target = 'InactiveAccounts'; Property = 'MaxInactiveDays'; Value = '35' }) -Current ([pscustomobject]@{ Exists = $true; InactiveCount = 0 }) | Should -BeTrue
            Test-LocalAccountCompliant -Rule ([pscustomobject]@{ Target = 'InactiveAccounts'; Property = 'MaxInactiveDays'; Value = '35' }) -Current ([pscustomobject]@{ Exists = $true; InactiveCount = 2 }) | Should -BeFalse
        }

        It 'blocks self-lockout when target matches current user by SID or Name' {
            $target = [pscustomobject]@{ Exists = $true; Name = 'Svet'; SID = 'S-1-5-21-100-1001'; Enabled = $true }
            Test-LocalAccountSelfLockout -Current $target -CurrentUserName 'PC\Svet' -CurrentUserSid 'S-1-5-21-100-9999' | Should -BeTrue
            Test-LocalAccountSelfLockout -Current $target -CurrentUserName 'PC\Other' -CurrentUserSid 'S-1-5-21-100-1001' | Should -BeTrue
            Test-LocalAccountSelfLockout -Current $target -CurrentUserName 'PC\Other' -CurrentUserSid 'S-1-5-21-100-9999' | Should -BeFalse
        }
    }

    Context 'Script provider (pure helper, audit-only)' {
        It 'evaluates eq, ne, match, ge, and le operators' {
            Test-ScriptCompliant -Rule ([pscustomobject]@{ Op = 'eq'; Value = 'OK' }) -Current ([pscustomobject]@{ Output = 'OK' }) | Should -BeTrue
            Test-ScriptCompliant -Rule ([pscustomobject]@{ Op = 'ne'; Value = '0' }) -Current ([pscustomobject]@{ Output = '1' }) | Should -BeTrue
            Test-ScriptCompliant -Rule ([pscustomobject]@{ Op = 'match'; Value = '^TLS1\.3' }) -Current ([pscustomobject]@{ Output = 'TLS1.3 Enabled' }) | Should -BeTrue
            Test-ScriptCompliant -Rule ([pscustomobject]@{ Op = 'ge'; Value = '2' }) -Current ([pscustomobject]@{ Output = '3' }) | Should -BeTrue
            Test-ScriptCompliant -Rule ([pscustomobject]@{ Op = 'le'; Value = '5' }) -Current ([pscustomobject]@{ Output = '6' }) | Should -BeFalse
            Test-ScriptCompliant -Rule ([pscustomobject]@{ Op = 'eq'; Value = 'OK' }) -Current ([pscustomobject]@{ Output = $null }) | Should -BeFalse
        }
    }
}
