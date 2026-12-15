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

        It 'discovers every provider file in Providers\' {
            $files = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'Microsoft\Common\Providers') -Filter '*.ps1')
            $script:Providers.Count | Should -Be $files.Count
        }

        It 'every provider defines the functions the engine calls by name' {
            # Invoke-ModularHardening.ps1 builds these names from the provider's Name
            # ("Get-${provName}State", "Test-${provName}Compliant", ...). A typo in a
            # provider is invisible to its own unit tests, so check the contract here.
            $missing = foreach ($name in $script:Providers.Keys) {
                $required = @("Get-${name}State", "Test-${name}Compliant")
                if ($script:Providers[$name].SupportsApply) {
                    $required += @("Set-${name}State", "Restore-${name}State", "ConvertTo-${name}BackupEntry")
                }
                foreach ($cmd in $required) {
                    if (-not (Get-Command $cmd -CommandType Function -ErrorAction SilentlyContinue)) { "$name -> $cmd" }
                }
            }
            @($missing) | Should -BeNullOrEmpty
        }

        It 'marks SecurityState and Script as audit-only with no Set/Restore functions' {
            $script:Providers['SecurityState'].SupportsApply | Should -BeFalse
            $script:Providers['Script'].SupportsApply        | Should -BeFalse
            Get-Command 'Set-SecurityStateState' -ErrorAction SilentlyContinue     | Should -BeNullOrEmpty
            Get-Command 'Restore-SecurityStateState' -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
            Get-Command 'Set-ScriptState' -ErrorAction SilentlyContinue            | Should -BeNullOrEmpty
            Get-Command 'Restore-ScriptState' -ErrorAction SilentlyContinue        | Should -BeNullOrEmpty
        }

        It 'marks LocalAccount and Script as OptInOnly and excludes them by default' {
            $script:Providers['LocalAccount'].OptInOnly | Should -BeTrue
            $script:Providers['Script'].OptInOnly       | Should -BeTrue
            $defaultTypes = Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes @() -PresetProfile ''
            $defaultTypes | Should -Not -Contain 'LocalAccount'
            $defaultTypes | Should -Not -Contain 'Script'
            $defaultTypes | Should -Contain 'Service'
            $defaultTypes | Should -Contain 'Firewall'
        }

        It 'includes opt-in providers when explicitly requested or with Profile Maximum' {
            $explicit = Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes @('LocalAccount', 'Script') -PresetProfile ''
            $explicit | Should -Contain 'LocalAccount'
            $explicit | Should -Contain 'Script'

            $max = Resolve-ActiveRuleType -Providers $script:Providers -RequestedTypes @() -PresetProfile 'Maximum'
            $max | Should -Contain 'LocalAccount'
            $max | Should -Contain 'Script'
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

        It 'creates a structured backup entry and normalizes AutomaticDelayedStart' {
            $rule = [pscustomobject]@{ Id = 'SVC-1'; Target = 'Spooler'; Property = 'StartType'; Value = 'Disabled' }
            $cur = [pscustomobject]@{ Exists = $true; StartType = 'AutomaticDelayedStart'; Status = 'Running' }
            $entry = ConvertTo-ServiceBackupEntry -Rule $rule -Current $cur
            $entry.Provider                | Should -Be 'Service'
            $entry.Target                  | Should -Be 'Spooler'
            $entry.PreviousState.StartType | Should -Be 'Automatic'
            $entry.PreviousState.Status    | Should -Be 'Running'
            ConvertTo-NormalizedServiceStartType 'AutomaticDelayedStart' | Should -Be 'Automatic'
            ConvertTo-NormalizedServiceStartType 'Manual'                | Should -Be 'Manual'
            Test-ServiceCompliant -Rule ([pscustomobject]@{ Property = 'StartType'; Value = 'Automatic' }) -Current $cur | Should -BeTrue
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

        It 'detects EnablePending, DisablePending, and RestartNeeded as pending reboot' {
            Test-FeaturePendingReboot -Rule ([pscustomobject]@{ Value = 'Disabled' }) -Current ([pscustomobject]@{ Exists = $true; State = 'DisablePending' }) | Should -BeTrue
            Test-FeaturePendingReboot -Rule ([pscustomobject]@{ Value = 'Enabled' })  -Current ([pscustomobject]@{ Exists = $true; State = 'EnablePending' })  | Should -BeTrue
            Test-FeaturePendingReboot -Rule ([pscustomobject]@{ Value = 'Disabled' }) -Current ([pscustomobject]@{ Exists = $true; State = 'Disabled'; RestartNeeded = $true }) | Should -BeTrue
            Test-FeaturePendingReboot -Rule ([pscustomobject]@{ Value = 'Disabled' }) -Current ([pscustomobject]@{ Exists = $true; State = 'Enabled'; RestartNeeded = $false }) | Should -BeFalse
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

        It 'detects GPO override when local store matches wanted value but ActiveStore differs' {
            $rule = [pscustomobject]@{ Target = 'Public'; Property = 'DefaultInboundAction'; Op = 'eq'; Value = 'Block' }
            Test-FirewallGpoOverride -Rule $rule -Current ([pscustomobject]@{ Exists = $true; Value = 'Allow'; LocalValue = 'Block' }) | Should -BeTrue
            Test-FirewallGpoOverride -Rule $rule -Current ([pscustomobject]@{ Exists = $true; Value = 'Block'; LocalValue = 'Block' }) | Should -BeFalse
            Test-FirewallGpoOverride -Rule $rule -Current ([pscustomobject]@{ Exists = $true; Value = 'Allow'; LocalValue = 'NotConfigured' }) | Should -BeFalse
        }

        It 'detects active RDP sessions from qwinsta output while ignoring the rdp-tcp listener' {
            $listenerOnly = @(
                ' SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE'
                ' console           Svet                      1  Active'
                ' rdp-tcp                                 65536  Listen'
            )
            $activeRdp = @(
                ' SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE'
                ' rdp-tcp#0         Admin                     2  Active'
            )
            Test-ActiveRdpFromQueryOutput -Lines $listenerOnly | Should -BeFalse
            Test-ActiveRdpFromQueryOutput -Lines $activeRdp    | Should -BeTrue
        }

        It 'detects established WinRM TCP connections on ports 5985 and 5986' {
            Test-ActiveWinRmConnection -Connections @([pscustomobject]@{ LocalPort = 5985; State = 'Listen' })      | Should -BeFalse
            Test-ActiveWinRmConnection -Connections @([pscustomobject]@{ LocalPort = 5985; State = 'Established' }) | Should -BeTrue
            Test-ActiveWinRmConnection -Connections @([pscustomobject]@{ LocalPort = 5986; State = 'Established' }) | Should -BeTrue
            Test-ActiveWinRmConnection -Connections @([pscustomobject]@{ LocalPort = 443;  State = 'Established' }) | Should -BeFalse
        }

        It 'preserves both effective Value and LocalValue in Firewall backup entries' {
            $rule = [pscustomobject]@{ Id = 'FW-1'; Target = 'Public'; Property = 'DefaultInboundAction'; Value = 'Block' }
            $entry = ConvertTo-FirewallBackupEntry -Rule $rule -Current ([pscustomobject]@{ Exists = $true; Value = 'Block'; LocalValue = 'NotConfigured' })
            $entry.PreviousState.Value      | Should -Be 'Block'
            $entry.PreviousState.LocalValue | Should -Be 'NotConfigured'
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

        It 'distinguishes TPM elevation errors from genuinely absent TPM' {
            Test-SecurityStateElevationError -Exception ([System.Exception]::new('Administrator privileges are required to run this command.')) -IsElevated $false -IsTpm | Should -BeTrue
            Test-SecurityStateElevationError -Exception ([System.Exception]::new('WMI error 0x80041003')) -IsElevated $false -IsTpm | Should -BeTrue
            Test-SecurityStateElevationError -Exception ([System.Exception]::new('Localized TPM error')) -Category 'PermissionDenied' -IsElevated $false -IsTpm | Should -BeTrue
            Test-SecurityStateElevationError -Exception ([System.Exception]::new('Generic non-elevated TpmWmiException')) -IsElevated $false -IsTpm | Should -BeTrue

            # Genuinely absent TPM must stay Unavailable (not NeedsAdmin)
            Test-SecurityStateElevationError -Exception ([System.Exception]::new('A compatible Trusted Platform Module (TPM) Security Device cannot be found on this computer (0x8028400F).')) -IsElevated $false -IsTpm | Should -BeFalse
            Test-SecurityStateElevationError -Exception ([System.Exception]::new('Hardware TPM failure')) -IsElevated $true -IsTpm | Should -BeFalse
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

        It 'blocks disabling or renaming the last enabled local administrator' {
            $admin = [pscustomobject]@{ Exists = $true; Name = 'Administrator'; SID = 'S-1-5-21-100-500'; Enabled = $true }
            Test-LastEnabledLocalAdmin -Current $admin -EnabledAdminSids @('S-1-5-21-100-500') | Should -BeTrue
            Test-LastEnabledLocalAdmin -Current $admin -EnabledAdminSids @('S-1-5-21-100-500', 'S-1-5-21-100-1001') | Should -BeFalse
            Test-LastEnabledLocalAdmin -Current $admin -EnabledAdminSids @('S-1-5-21-100-1001') | Should -BeFalse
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

    Context 'Engine helpers (elevation detection & rollback verification)' {
        It 'identifies elevation exceptions cleanly' {
            Test-ElevationException -Exception ([System.UnauthorizedAccessException]::new('Access denied')) | Should -BeTrue
            Test-ElevationException -Exception ([System.Exception]::new('The requested operation requires elevation.')) | Should -BeTrue
            Test-ElevationException -Exception ([System.ArgumentException]::new('Invalid argument')) | Should -BeFalse
        }

        It 'formats NeedsAdmin current values as empty string' {
            Format-ModularCurrentValue -ProviderName 'SecurityState' -Current ([pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $true }) | Should -Be ''
        }

        It 'converts plan precondition blocks (NOT_APPLICABLE, NEEDS_ADMIN, PENDING_REBOOT) to SKIPPED with real bilingual reasons' {
            # Non-plan runs keep their native states
            $audNa = Resolve-ModularPlanPrecondition -IsPlanRow $false -IsApplicable $false -NeedsAdmin $false -PendingReboot $false -Language 'en'
            $audNa.Stop | Should -BeTrue; $audNa.State | Should -Be 'NOT_APPLICABLE'

            $audAdm = Resolve-ModularPlanPrecondition -IsPlanRow $false -IsApplicable $true -NeedsAdmin $true -PendingReboot $false -Language 'en'
            $audAdm.Stop | Should -BeTrue; $audAdm.State | Should -Be 'NEEDS_ADMIN'

            $audReb = Resolve-ModularPlanPrecondition -IsPlanRow $false -IsApplicable $true -NeedsAdmin $false -PendingReboot $true -Language 'en'
            $audReb.Stop | Should -BeTrue; $audReb.State | Should -Be 'PENDING_REBOOT'

            # ApplyPlan runs mark them SKIPPED with specific bilingual reasons
            $planNaEn = Resolve-ModularPlanPrecondition -IsPlanRow $true -IsApplicable $false -NeedsAdmin $false -PendingReboot $false -Language 'en'
            $planNaEn.State | Should -Be 'SKIPPED'; $planNaEn.Reason | Should -Match 'not applicable'

            $planNaBg = Resolve-ModularPlanPrecondition -IsPlanRow $true -IsApplicable $false -NeedsAdmin $false -PendingReboot $false -Language 'bg'
            $planNaBg.State | Should -Be 'SKIPPED'; $planNaBg.Reason | Should -Match 'не е приложимо'

            $planAdmEn = Resolve-ModularPlanPrecondition -IsPlanRow $true -IsApplicable $true -NeedsAdmin $true -PendingReboot $false -Language 'en'
            $planAdmEn.State | Should -Be 'SKIPPED'; $planAdmEn.Reason | Should -Match 'Administrator'

            $planRebBg = Resolve-ModularPlanPrecondition -IsPlanRow $true -IsApplicable $true -NeedsAdmin $false -PendingReboot $true -Language 'bg'
            $planRebBg.State | Should -Be 'SKIPPED'; $planRebBg.Reason | Should -Match 'рестарт'

            $ok = Resolve-ModularPlanPrecondition -IsPlanRow $true -IsApplicable $true -NeedsAdmin $false -PendingReboot $false -Language 'en'
            $ok.Stop | Should -BeFalse

            # A provider's pending-restart reason is carried into both the Audit row and the plan SKIPPED reason
            $audSvc = Resolve-ModularPlanPrecondition -IsPlanRow $false -IsApplicable $true -NeedsAdmin $false -PendingReboot $true -PendingReason 'restart X' -Language 'en'
            $audSvc.State | Should -Be 'PENDING_REBOOT'; $audSvc.Reason | Should -Be 'restart X'
            $planSvc = Resolve-ModularPlanPrecondition -IsPlanRow $true -IsApplicable $true -NeedsAdmin $false -PendingReboot $true -PendingReason 'restart X' -Language 'en'
            $planSvc.State | Should -Be 'SKIPPED'; $planSvc.Reason | Should -Be 'restart X'
        }

        It 'reports a value that is written but needs a service restart as PENDING_REBOOT, not APPLIED or FAILED' {
            $o = Resolve-ModularApplyOutcome -OkAfter $true -RestartNeeded $false -RestartReason '' -PendingReason $null
            $o.State | Should -Be 'APPLIED'
            $o = Resolve-ModularApplyOutcome -OkAfter $false -RestartNeeded $false -RestartReason '' -PendingReason $null
            $o.State | Should -Be 'FAILED'
            # InstanceReg: registry reads back compliant, but the service reads it only at startup
            $o = Resolve-ModularApplyOutcome -OkAfter $true -RestartNeeded $true -RestartReason 'restart MSSQL$X' -PendingReason $null
            $o.State | Should -Be 'PENDING_REBOOT'; $o.Reason | Should -Be 'restart MSSQL$X'
            # static sp_configure option: value_in_use unchanged until restart, configured value compliant
            $o = Resolve-ModularApplyOutcome -OkAfter $false -RestartNeeded $false -RestartReason 'r' -PendingReason 'pending MSSQL$X'
            $o.State | Should -Be 'PENDING_REBOOT'; $o.Reason | Should -Be 'pending MSSQL$X'
        }

        It 'asks only providers with a Get-<Type>PendingRestart hook for a pending-restart reason' {
            $rule = [pscustomobject]@{ Target = 'SpConfigure'; Property = 'remote access'; Op = 'eq'; Value = '0' }
            $pending = [pscustomobject]@{
                InstancesFound = $true; Exists = $true; Value = 1; Error = $null; NeedsAdmin = $false
                Instances = @([pscustomobject]@{ InstanceName = 'SQLEXPRESS'; Exists = $true; Value = 1; ConfiguredValue = 0; Error = $null })
            }
            Get-ModularPendingRestartReason -ProviderName 'SqlServer' -Rule $rule -Current $pending -Language 'en' | Should -Match 'MSSQL\$SQLEXPRESS'
            $inUse = [pscustomobject]@{
                InstancesFound = $true; Exists = $true; Value = 0; Error = $null; NeedsAdmin = $false
                Instances = @([pscustomobject]@{ InstanceName = 'SQLEXPRESS'; Exists = $true; Value = 0; ConfiguredValue = 0; Error = $null })
            }
            Get-ModularPendingRestartReason -ProviderName 'SqlServer' -Rule $rule -Current $inUse | Should -BeNullOrEmpty
            Get-ModularPendingRestartReason -ProviderName 'Service' -Rule $rule -Current $pending | Should -BeNullOrEmpty
        }

        It 'verifies a SqlServer rollback against configured values, so a restart-pending restore is not a mismatch' {
            $entry = [pscustomobject]@{
                Provider      = 'SqlServer'
                Target        = 'SpConfigure'
                Property      = 'remote access'
                PreviousState = [pscustomobject]@{ InstancesFound = $true; FormattedValue = '1' }
            }
            # restored configured value 1, still 0 in use until the service restarts
            $cur = [pscustomobject]@{
                InstancesFound = $true; Exists = $true; Value = 0; Error = $null; NeedsAdmin = $false
                Instances = @([pscustomobject]@{ InstanceName = 'SQLEXPRESS'; Exists = $true; Value = 0; ConfiguredValue = 1; Error = $null })
            }
            Test-RollbackEntryRestored -Entry $entry -Current $cur | Should -BeTrue
            $cur.Instances[0].ConfiguredValue = 0
            Test-RollbackEntryRestored -Entry $entry -Current $cur | Should -BeFalse
        }

        It 'verifies rollback restoration across providers' {
            $svcEntry = [pscustomobject]@{
                Provider      = 'Service'
                Target        = 'Spooler'
                Property      = 'StartType'
                PreviousState = [pscustomobject]@{ Exists = $true; StartType = 'AutomaticDelayedStart'; Status = 'Running' }
            }
            Test-RollbackEntryRestored -Entry $svcEntry -Current ([pscustomobject]@{ Exists = $true; StartType = 'Automatic'; Status = 'Running' }) | Should -BeTrue
            Test-RollbackEntryRestored -Entry $svcEntry -Current ([pscustomobject]@{ Exists = $true; StartType = 'Disabled'; Status = 'Stopped' })  | Should -BeFalse

            $fwEntry = [pscustomobject]@{
                Provider      = 'Firewall'
                Target        = 'Public'
                Property      = 'DefaultInboundAction'
                PreviousState = [pscustomobject]@{ Exists = $true; Value = 'Block'; LocalValue = 'NotConfigured' }
            }
            Test-RollbackEntryRestored -Entry $fwEntry -Current ([pscustomobject]@{ Exists = $true; Value = 'Block'; LocalValue = 'NotConfigured' }) | Should -BeTrue
            Test-RollbackEntryRestored -Entry $fwEntry -Current ([pscustomobject]@{ Exists = $true; Value = 'Block'; LocalValue = 'Block' })         | Should -BeFalse

            $featEntry = [pscustomobject]@{
                Provider      = 'Feature'
                Target        = 'SMB1Protocol'
                Property      = 'State'
                PreviousState = [pscustomobject]@{ Exists = $true; State = 'Enabled'; Source = 'OptionalFeature' }
            }
            Test-RollbackEntryRestored -Entry $featEntry -Current ([pscustomobject]@{ Exists = $true; State = 'EnablePending' }) | Should -BeTrue
            Test-RollbackEntryRestored -Entry $featEntry -Current ([pscustomobject]@{ Exists = $true; State = 'Disabled' })      | Should -BeFalse

            $asrEntry = [pscustomobject]@{
                Provider      = 'Defender'
                Target        = 'ASR'
                Property      = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'
                PreviousState = [pscustomobject]@{ Exists = $false; Action = 'Disabled' }
            }
            Test-RollbackEntryRestored -Entry $asrEntry -Current ([pscustomobject]@{ Exists = $false; Action = 'Disabled' }) | Should -BeTrue
            Test-RollbackEntryRestored -Entry $asrEntry -Current ([pscustomobject]@{ Exists = $true; Action = 'Audit' })     | Should -BeFalse

            $acctEntry = [pscustomobject]@{
                Provider      = 'LocalAccount'
                Target        = 'BuiltInGuest'
                Property      = 'Enabled'
                PreviousState = [pscustomobject]@{ Exists = $true; Name = 'Guest'; Enabled = $false }
            }
            Test-RollbackEntryRestored -Entry $acctEntry -Current ([pscustomobject]@{ Exists = $true; Name = 'Guest'; Enabled = $false }) | Should -BeTrue
            Test-RollbackEntryRestored -Entry $acctEntry -Current ([pscustomobject]@{ Exists = $true; Name = 'Guest'; Enabled = $true })  | Should -BeFalse
        }
    }
}
