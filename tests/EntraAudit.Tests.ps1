BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:EntraScript = Join-Path $script:RepoRoot 'Microsoft\EntraID\Invoke-EntraAudit.ps1'
    $script:EntraCsv    = Join-Path $script:RepoRoot 'Microsoft\EntraID\entra-stig-rules.csv'
    $script:ReportScript = Join-Path $script:RepoRoot 'Microsoft\Common\Export-HardeningReport.ps1'
    . $script:EntraScript
}

Describe 'Microsoft Entra ID STIG V1R2 Audit (Invoke-EntraAudit.ps1)' {
    Context 'Rule catalog validation' {
        It 'loads all 10 official DISA Entra ID STIG V1R2 rules with EN and BG descriptions' {
            $rules = Get-EntraStigRuleCatalog -CsvPath $script:EntraCsv
            $rules.Count | Should -Be 10
            @($rules | Where-Object { $_.StigId -notmatch '^ENTR-ID-\d{6}$' }).Count | Should -Be 0
            @($rules | Where-Object { $_.Id -notmatch '^V-\d+$' }).Count | Should -Be 0
            @($rules | Where-Object { $_.Severity -notin 'CAT1', 'CAT2', 'CAT3' }).Count | Should -Be 0
            @($rules | Where-Object { [string]::IsNullOrWhiteSpace($_.DescriptionBg) }).Count | Should -Be 0
        }
    }

    Context 'Compliant tenant snapshot' {
        It 'evaluates all 10 rules as OK when every STIG control is satisfied' {
            $refDate = [datetime]::new(2026, 12, 13, 12, 0, 0, [System.DateTimeKind]::Utc)
            $snapshot = [pscustomobject]@{
                TenantId   = '00000000-0000-0000-0000-000000000001'
                TenantName = 'Contoso Gov'
                ActivityTimeoutPolicies = @(
                    [pscustomobject]@{
                        definition = @('{"ActivityBasedTimeoutPolicy":{"Version":1,"WebSessionIdleTimeout":"PT15M"}}')
                    }
                )
                SignInActivityReadable = $true
                EnabledUsers = @(
                    [pscustomobject]@{
                        id                = 'u1'
                        userPrincipalName = 'alice@contoso.com'
                        accountEnabled    = $true
                        createdDateTime   = '2025-01-01T00:00:00Z'
                        signInActivity    = [pscustomobject]@{
                            lastSignInDateTime               = '2026-12-10T08:00:00Z'
                            lastNonInteractiveSignInDateTime = '2026-12-11T08:00:00Z'
                        }
                    }
                )
                DirectorySettings = @(
                    [pscustomobject]@{
                        displayName = 'Password Rule Settings'
                        values      = @(
                            [pscustomobject]@{ name = 'LockoutThreshold'; value = '3' }
                            [pscustomobject]@{ name = 'LockoutDurationInSeconds'; value = '900' }
                            [pscustomobject]@{ name = 'EnableBannedPasswordCheck'; value = 'True' }
                            [pscustomobject]@{ name = 'BannedPasswordList'; value = "Contoso`nWinter2026`nSecret123" }
                        )
                    }
                )
                Branding = [pscustomobject]@{
                    signInPageText = 'You are accessing a U.S. Government Information System.'
                }
                DiagnosticSettingsReadable = $true
                DiagnosticSettings = @(
                    [pscustomobject]@{
                        name       = 'SendToSentinel'
                        properties = [pscustomobject]@{
                            workspaceId = '/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/ws1'
                            logs        = @(
                                [pscustomobject]@{ category = 'SignInLogs'; enabled = $true }
                                [pscustomobject]@{ category = 'AuditLogs'; enabled = $true }
                            )
                        }
                    }
                )
                SecurityDefaultsEnabled = $false
                ConditionalAccessPolicies = @(
                    [pscustomobject]@{
                        displayName   = 'Require MFA for All Users'
                        state         = 'enabled'
                        conditions    = [pscustomobject]@{
                            users        = [pscustomobject]@{ includeUsers = @('All') }
                            applications = [pscustomobject]@{ includeApplications = @('All') }
                        }
                        grantControls = [pscustomobject]@{
                            builtInControls = @('mfa')
                        }
                    }
                )
                Domains = @(
                    [pscustomobject]@{
                        id                           = 'contoso.com'
                        isVerified                   = $true
                        authenticationType           = 'Managed'
                        passwordValidityPeriodInDays = 180
                    }
                )
                PimPoliciesReadable = $true
                PimRolePolicies = @(
                    [pscustomobject]@{
                        id    = 'pol1'
                        rules = @(
                            [pscustomobject]@{
                                '@odata.type'              = '#microsoft.graph.unifiedRoleManagementPolicyNotificationRule'
                                notificationType           = 'Email'
                                recipientType              = 'Admin'
                                isDefaultRecipientsEnabled = $true
                                target                     = [pscustomobject]@{ caller = 'EndUser'; level = 'Assignment' }
                            }
                        )
                    }
                )
                PimSchedulesReadable = $true
                PimEligibilitySchedules = @(
                    [pscustomobject]@{ id = 'elig1'; principalId = 'u1' }
                )
            }

            $results = Invoke-EntraStigEvaluation -Snapshot $snapshot -ReferenceDate $refDate -Language 'en'
            $results.Count | Should -Be 10
            foreach ($r in $results) {
                $r.State | Should -Be 'OK' -Because "$($r.StigId) ($($r.Current)) should be OK"
            }
        }
    }

    Context 'Non-compliant and manual-review cases' {
        It 'flags DIFF for stale users, weak lockout, missing banner, missing MFA, never-expiring passwords, empty PIM, and missing banned password list' {
            $refDate = [datetime]::new(2026, 12, 13, 12, 0, 0, [System.DateTimeKind]::Utc)
            $snapshot = [pscustomobject]@{
                TenantName                 = 'WeakTenant'
                ActivityTimeoutPolicies    = @()
                SignInActivityReadable     = $true
                EnabledUsers               = @(
                    [pscustomobject]@{
                        id                = 'u-stale'
                        userPrincipalName = 'stale@weak.com'
                        accountEnabled    = $true
                        createdDateTime   = '2025-01-01T00:00:00Z'
                        signInActivity    = [pscustomobject]@{ lastSignInDateTime = '2026-09-01T00:00:00Z' }
                    }
                )
                DirectorySettings          = @(
                    [pscustomobject]@{
                        displayName = 'Password Rule Settings'
                        values      = @(
                            [pscustomobject]@{ name = 'LockoutThreshold'; value = '10' }
                            [pscustomobject]@{ name = 'LockoutDurationInSeconds'; value = '60' }
                            [pscustomobject]@{ name = 'EnableBannedPasswordCheck'; value = 'False' }
                            [pscustomobject]@{ name = 'BannedPasswordList'; value = '' }
                        )
                    }
                )
                Branding                   = [pscustomobject]@{ signInPageText = '' }
                DiagnosticSettingsReadable = $false
                DiagnosticSettings         = @()
                SecurityDefaultsEnabled    = $false
                ConditionalAccessPolicies  = @()
                Domains                    = @(
                    [pscustomobject]@{
                        id                           = 'weak.com'
                        isVerified                   = $true
                        authenticationType           = 'Managed'
                        passwordValidityPeriodInDays = 2147483647
                    }
                )
                PimPoliciesReadable        = $true
                PimRolePolicies            = @()
                PimSchedulesReadable       = $true
                PimEligibilitySchedules    = @()
            }

            $results = Invoke-EntraStigEvaluation -Snapshot $snapshot -ReferenceDate $refDate -Language 'bg'
            $byId = @{}
            foreach ($r in $results) { $byId[$r.StigId] = $r }

            $byId['ENTR-ID-000030'].State | Should -Be 'MANUAL_REVIEW'
            $byId['ENTR-ID-000090'].State | Should -Be 'DIFF'
            $byId['ENTR-ID-000090'].Detail | Should -Match 'stale@weak\.com'
            $byId['ENTR-ID-000140'].State | Should -Be 'DIFF'
            $byId['ENTR-ID-000150'].State | Should -Be 'DIFF'
            $byId['ENTR-ID-000370'].State | Should -Be 'MANUAL_REVIEW'
            $byId['ENTR-ID-000440'].State | Should -Be 'DIFF'
            $byId['ENTR-ID-000610'].State | Should -Be 'DIFF'
            $byId['ENTR-ID-000835'].State | Should -Be 'DIFF'
            $byId['ENTR-ID-001900'].State | Should -Be 'DIFF'
            $byId['ENTR-ID-003350'].State | Should -Be 'DIFF'
            $byId['ENTR-ID-000440'].Description | Should -Match 'многофакторна'
        }

        It 'gracefully marks signInActivity and PIM rules as MANUAL_REVIEW when P1/P2 endpoints are inaccessible' {
            $mockInvoker = {
                param([string]$Uri)
                if ($Uri -like '/v1.0/organization?*') {
                    return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'tid-1'; displayName = 'FreeTenant' }) }
                }
                if ($Uri -like '/v1.0/users*') { throw '403 Forbidden: Tenant does not have Entra ID P1/P2' }
                if ($Uri -like '/v1.0/policies/roleManagementPolicies*') { throw '403 Forbidden: PIM requires P2' }
                if ($Uri -like '/v1.0/roleManagement/directory/roleEligibilitySchedules*') { throw '403 Forbidden: PIM requires P2' }
                if ($Uri -eq '/v1.0/policies/identitySecurityDefaultsEnforcementPolicy') {
                    return [pscustomobject]@{ isEnabled = $true }
                }
                return [pscustomobject]@{ value = @() }
            }

            $snap = Get-EntraTenantSnapshot -GraphInvoker $mockInvoker
            $snap.TenantName | Should -Be 'FreeTenant'
            $snap.SignInActivityReadable | Should -BeFalse
            $snap.PimPoliciesReadable | Should -BeFalse
            $snap.PimSchedulesReadable | Should -BeFalse

            $results = Invoke-EntraStigEvaluation -Snapshot $snap -Language 'en'
            $byId = @{}
            foreach ($r in $results) { $byId[$r.StigId] = $r }
            $byId['ENTR-ID-000440'].State | Should -Be 'OK'
            $byId['ENTR-ID-000090'].State | Should -Be 'MANUAL_REVIEW'
            $byId['ENTR-ID-000835'].State | Should -Be 'MANUAL_REVIEW'
            $byId['ENTR-ID-001900'].State | Should -Be 'MANUAL_REVIEW'
        }
    }

    Context 'Export-HardeningReport integration' {
        It 'exports Entra ID audit results to HTML, JSON, and CKLB cleanly' {
            $snap = [pscustomobject]@{
                TenantName                 = 'ReportTenant'
                SecurityDefaultsEnabled    = $true
                SignInActivityReadable     = $false
                DiagnosticSettingsReadable = $false
                PimPoliciesReadable        = $false
                PimSchedulesReadable       = $false
                Domains                    = @()
            }
            $rows = Invoke-EntraStigEvaluation -Snapshot $snap -Language 'en'
            $outDir = Join-Path $TestDrive 'entra-reports'
            & $script:ReportScript -Rows $rows -OutDir $outDir -Format @('Html', 'Json', 'Cklb') -TargetOS 'Microsoft Entra ID' -ProfileName 'STIG-V1R2' -Mode 'Audit' -HostName 'ReportTenant' -Language 'en'

            (Test-Path (Join-Path $outDir 'hardening-report.html')) | Should -BeTrue
            (Test-Path (Join-Path $outDir 'hardening-report.json')) | Should -BeTrue
            (Test-Path (Join-Path $outDir 'ReportTenant-MicrosoftEntraID.cklb')) | Should -BeTrue

            $json = Get-Content -Raw (Join-Path $outDir 'hardening-report.json') | ConvertFrom-Json
            $json.Summary.Overall.Total | Should -Be 10
            $json.Summary.Overall.Compliant | Should -BeGreaterOrEqual 1
        }
    }
}
