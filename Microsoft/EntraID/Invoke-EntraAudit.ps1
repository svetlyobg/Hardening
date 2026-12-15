<#
.SYNOPSIS
  Read-only DISA Microsoft Entra ID STIG (V1R2) compliance audit via Microsoft Graph.
.DESCRIPTION
  Audits a Microsoft Entra ID (Azure AD) tenant against the 10 rules in the official
  DISA Microsoft Entra ID STIG V1R2 (U_MS_Entra_ID_V1R2_STIG.zip).
  This script is strictly read-only — it never modifies tenant settings.

  Outputs structured rows compatible with Microsoft/Common/Export-HardeningReport.ps1
  (HTML, JSON, and DISA STIG Viewer v3 .cklb checklists) in English or Bulgarian.
.PARAMETER TenantId
  Optional Entra ID tenant ID or domain to connect to via Connect-MgGraph.
.PARAMETER Environment
  Microsoft Graph cloud environment: Global (default), USGov, USGovDoD, China.
.PARAMETER InactivityDays
  Threshold in days for V-270204 (ENTR-ID-000090) inactive account check (default: 35).
.PARAMETER MaxPasswordDays
  Maximum password lifetime in days for V-270239 (ENTR-ID-000610) (default: 180).
.PARAMETER ReportDir
  Optional output directory to generate HTML/JSON/CKLB reports via Export-HardeningReport.ps1.
.PARAMETER ReportFormat
  One or more report formats when -ReportDir is set: Html, Json, Cklb (default: Html, Json, Cklb).
.PARAMETER Language
  Output language: en (default) or bg.
.PARAMETER PassThru
  Return structured audit result objects to the pipeline.
.EXAMPLE
  .\Microsoft\EntraID\Invoke-EntraAudit.ps1 -Language en -ReportDir .\reports\entra
.EXAMPLE
  .\Microsoft\EntraID\Invoke-EntraAudit.ps1 -TenantId contoso.onmicrosoft.com -Language bg -PassThru
#>
[CmdletBinding()]
param(
    [string]$TenantId = '',
    [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')][string]$Environment = 'Global',
    [ValidateRange(1, 365)][int]$InactivityDays = 35,
    [ValidateRange(1, 365)][int]$MaxPasswordDays = 180,
    [string]$ReportDir = '',
    [ValidateSet('Html', 'Json', 'Cklb')][string[]]$ReportFormat = @('Html', 'Json', 'Cklb'),
    [ValidateSet('en', 'bg')][string]$Language = 'en',
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

$script:EntraRequiredScopes = @(
    'Policy.Read.All'
    'Directory.Read.All'
    'AuditLog.Read.All'
    'User.Read.All'
    'Organization.Read.All'
    'Domain.Read.All'
    'RoleManagement.Read.Directory'
    'RoleManagementPolicy.Read.Directory'
)

# ---------- pure helpers (unit-testable; dot-source guard at bottom) ----------

function Get-EntraStigRuleCatalog {
    param(
        [string]$CsvPath = (Join-Path $PSScriptRoot 'entra-stig-rules.csv')
    )
    if (-not (Test-Path -LiteralPath $CsvPath)) {
        throw "Entra STIG rules catalog not found: $CsvPath"
    }
    return @(Import-Csv -LiteralPath $CsvPath)
}

function ConvertTo-EntraSettingMap {
    param([object[]]$SettingsObjects)
    $map = @{}
    foreach ($obj in @($SettingsObjects)) {
        if ($null -eq $obj) { continue }
        $displayName = if ($obj.PSObject.Properties.Name -contains 'displayName') { "$($obj.displayName)" } else { '' }
        $values = @(if ($obj.PSObject.Properties.Name -contains 'values') { @($obj.values) } else { @() })
        if ($displayName -ieq 'Password Rule Settings' -or ($values | Where-Object { $_.name -in 'LockoutThreshold', 'LockoutDurationInSeconds', 'EnableBannedPasswordCheck', 'BannedPasswordList' })) {
            foreach ($v in $values) {
                if ($null -ne $v -and -not [string]::IsNullOrWhiteSpace("$($v.name)")) {
                    $map["$($v.name)"] = $v.value
                }
            }
        }
    }
    return $map
}

function Get-EntraIsoDurationMinute {
    param([string]$IsoDuration)
    if ([string]::IsNullOrWhiteSpace($IsoDuration)) { return $null }
    try {
        $ts = [System.Xml.XmlConvert]::ToTimeSpan($IsoDuration.Trim())
        return [Math]::Round($ts.TotalMinutes, 2)
    } catch {
        return $null
    }
}

function Test-EntraStigRule {
    param(
        [Parameter(Mandatory)]$Rule,
        [Parameter(Mandatory)]$Snapshot,
        [int]$InactivityDays = 35,
        [int]$MaxPasswordDays = 180,
        [datetime]$ReferenceDate = ([datetime]::UtcNow),
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )

    $tenantName = if ($Snapshot.PSObject.Properties.Name -contains 'TenantName' -and -not [string]::IsNullOrWhiteSpace("$($Snapshot.TenantName)")) {
        "$($Snapshot.TenantName)"
    } else { 'EntraID' }

    $desc = if ($Language -eq 'bg' -and $Rule.PSObject.Properties.Name -contains 'DescriptionBg' -and -not [string]::IsNullOrWhiteSpace("$($Rule.DescriptionBg)")) {
        "$($Rule.DescriptionBg)"
    } else {
        "$($Rule.Description)"
    }

    $state = 'MANUAL_REVIEW'
    $current = ''
    $detail = ''

    switch ($Rule.CheckName) {
        'SessionInactivityTimeout' {
            $policies = @(if ($Snapshot.PSObject.Properties.Name -contains 'ActivityTimeoutPolicies') { @($Snapshot.ActivityTimeoutPolicies) } else { @() })
            $bestMinutes = $null
            foreach ($p in $policies) {
                if ($null -eq $p) { continue }
                foreach ($defRaw in @($p.definition)) {
                    if ([string]::IsNullOrWhiteSpace("$defRaw")) { continue }
                    try {
                        $defObj = $defRaw | ConvertFrom-Json -ErrorAction Stop
                        $tp = $defObj.ActivityBasedTimeoutPolicy
                        if ($null -ne $tp) {
                            foreach ($propName in @('WebSessionIdleTimeout', 'ApplicationDefaultTimeout', 'DefaultTimeout')) {
                                if ($tp.PSObject.Properties.Name -contains $propName -and -not [string]::IsNullOrWhiteSpace("$($tp.$propName)")) {
                                    $mins = Get-EntraIsoDurationMinute -IsoDuration "$($tp.$propName)"
                                    if ($null -ne $mins -and ($null -eq $bestMinutes -or $mins -lt $bestMinutes)) {
                                        $bestMinutes = $mins
                                    }
                                }
                            }
                        }
                    } catch {
                        continue
                    }
                }
            }
            if ($null -ne $bestMinutes) {
                $current = "$bestMinutes min"
                if ($bestMinutes -le 15) {
                    $state = 'OK'
                    $detail = if ($Language -eq 'bg') { "Политика за неактивност: $bestMinutes мин." } else { "ActivityBasedTimeoutPolicy configured: $bestMinutes min." }
                } else {
                    $state = 'DIFF'
                    $detail = if ($Language -eq 'bg') { "Таймаутът ($bestMinutes мин.) надвишава 15 мин." } else { "Configured timeout ($bestMinutes min) exceeds 15 min." }
                }
            } else {
                $state = 'MANUAL_REVIEW'
                $current = if ($Language -eq 'bg') { 'Не е намерена политика (проверете портала)' } else { 'No Graph timeout policy (verify in Entra portal)' }
                $detail = if ($Language -eq 'bg') {
                    'Проверете Entra admin center -> Settings -> Signing out + notifications (<= 15 мин.).'
                } else {
                    'Verify Entra admin center -> Settings -> Signing out + notifications (<= 15 min).'
                }
            }
        }

        'InactiveAccounts35Days' {
            $signInReadable = ($Snapshot.PSObject.Properties.Name -contains 'SignInActivityReadable' -and [bool]$Snapshot.SignInActivityReadable)
            if (-not $signInReadable) {
                $state = 'MANUAL_REVIEW'
                $current = if ($Language -eq 'bg') { 'signInActivity недостъпно (изисква Entra P1/P2 + AuditLog.Read.All)' } else { 'signInActivity unavailable (requires Entra P1/P2 + AuditLog.Read.All)' }
                $detail = if ($Snapshot.PSObject.Properties.Name -contains 'SignInActivityError' -and -not [string]::IsNullOrWhiteSpace("$($Snapshot.SignInActivityError)")) {
                    "$($Snapshot.SignInActivityError)"
                } else { $current }
            } else {
                $users = @(if ($Snapshot.PSObject.Properties.Name -contains 'EnabledUsers') { @($Snapshot.EnabledUsers) } else { @() })
                $cutoff = $ReferenceDate.AddDays(-$InactivityDays)
                $stale = [System.Collections.Generic.List[string]]::new()
                foreach ($u in $users) {
                    if ($null -eq $u) { continue }
                    if ($u.PSObject.Properties.Name -contains 'accountEnabled' -and $u.accountEnabled -eq $false) { continue }
                    $lastDt = $null
                    if ($u.PSObject.Properties.Name -contains 'signInActivity' -and $null -ne $u.signInActivity) {
                        foreach ($f in @('lastSignInDateTime', 'lastNonInteractiveSignInDateTime')) {
                            $raw = if ($u.signInActivity.PSObject.Properties.Name -contains $f) { "$($u.signInActivity.$f)" } else { '' }
                            if (-not [string]::IsNullOrWhiteSpace($raw)) {
                                try {
                                    $parsed = [datetime]::Parse($raw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
                                    if ($null -eq $lastDt -or $parsed -gt $lastDt) { $lastDt = $parsed }
                                } catch { continue }
                            }
                        }
                    }
                    if ($null -eq $lastDt -and $u.PSObject.Properties.Name -contains 'createdDateTime' -and -not [string]::IsNullOrWhiteSpace("$($u.createdDateTime)")) {
                        try {
                            $lastDt = [datetime]::Parse("$($u.createdDateTime)", [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
                        } catch { $lastDt = $null }
                    }
                    if ($null -ne $lastDt -and $lastDt -lt $cutoff) {
                        $upn = if ($u.PSObject.Properties.Name -contains 'userPrincipalName' -and -not [string]::IsNullOrWhiteSpace("$($u.userPrincipalName)")) { "$($u.userPrincipalName)" } else { "$($u.id)" }
                        $stale.Add($upn)
                    }
                }
                if ($stale.Count -eq 0) {
                    $state = 'OK'
                    $current = if ($Language -eq 'bg') { "0 неактивни (от $($users.Count) активни акаунта)" } else { "0 inactive (out of $($users.Count) enabled accounts)" }
                } else {
                    $state = 'DIFF'
                    $sample = ($stale | Select-Object -First 5) -join ', '
                    $suffix = if ($stale.Count -gt 5) { " (+$($stale.Count - 5) more)" } else { '' }
                    $current = if ($Language -eq 'bg') { "$($stale.Count) неактивни акаунта > $InactivityDays дни" } else { "$($stale.Count) inactive accounts > $InactivityDays days" }
                    $detail = "$sample$suffix"
                }
            }
        }

        'SmartLockoutThreshold' {
            $pwMap = ConvertTo-EntraSettingMap -SettingsObjects $(if ($Snapshot.PSObject.Properties.Name -contains 'DirectorySettings') { $Snapshot.DirectorySettings } else { @() })
            if (-not $pwMap.ContainsKey('LockoutThreshold') -and -not $pwMap.ContainsKey('LockoutDurationInSeconds')) {
                $state = 'DIFF'
                $current = if ($Language -eq 'bg') { 'По подразбиране (10 опита / 60 сек.) — Password Rule Settings липсва' } else { 'Tenant default (10 attempts / 60s) — Password Rule Settings not configured' }
            } else {
                $thresh = 0
                $dur = 0
                $tOk = [int]::TryParse("$($pwMap['LockoutThreshold'])", [ref]$thresh)
                $dOk = [int]::TryParse("$($pwMap['LockoutDurationInSeconds'])", [ref]$dur)
                $current = "LockoutThreshold=$thresh; LockoutDurationInSeconds=$dur"
                if ($tOk -and $dOk -and $thresh -gt 0 -and $thresh -le 3 -and $dur -ge 900) {
                    $state = 'OK'
                } else {
                    $state = 'DIFF'
                }
            }
        }

        'SignInConsentBanner' {
            $branding = if ($Snapshot.PSObject.Properties.Name -contains 'Branding') { $Snapshot.Branding } else { $null }
            $bannerText = if ($null -ne $branding -and $branding.PSObject.Properties.Name -contains 'signInPageText' -and $null -ne $branding.signInPageText) {
                "$($branding.signInPageText)".Trim()
            } else { '' }
            if (-not [string]::IsNullOrWhiteSpace($bannerText)) {
                $state = 'OK'
                $preview = if ($bannerText.Length -gt 80) { $bannerText.Substring(0, 80) + '...' } else { $bannerText }
                $current = "Configured ($($bannerText.Length) chars): $preview"
            } else {
                $state = 'DIFF'
                $current = if ($Language -eq 'bg') { 'Не е конфигуриран (signInPageText е празно)' } else { 'Not configured (signInPageText is empty)' }
            }
        }

        'LogTransferToSiem' {
            $diagReadable = ($Snapshot.PSObject.Properties.Name -contains 'DiagnosticSettingsReadable' -and [bool]$Snapshot.DiagnosticSettingsReadable)
            if (-not $diagReadable) {
                $state = 'MANUAL_REVIEW'
                $current = if ($Language -eq 'bg') { 'Изисква проверка в Azure Monitor / Sentinel (ARM API)' } else { 'Requires Azure Monitor / Sentinel verification (ARM API)' }
                $detail = if ($Language -eq 'bg') {
                    'Проверете Entra admin center -> Monitoring & health -> Diagnostic settings (SignInLogs + AuditLogs към SIEM).'
                } else {
                    'Verify Entra admin center -> Monitoring & health -> Diagnostic settings (SignInLogs + AuditLogs forwarded to SIEM).'
                }
            } else {
                $diags = @(if ($Snapshot.PSObject.Properties.Name -contains 'DiagnosticSettings') { @($Snapshot.DiagnosticSettings) } else { @() })
                $hasSignIn = $false
                $hasAudit = $false
                $names = [System.Collections.Generic.List[string]]::new()
                foreach ($d in $diags) {
                    if ($null -eq $d -or $null -eq $d.properties) { continue }
                    $props = $d.properties
                    $hasDest = (-not [string]::IsNullOrWhiteSpace("$($props.workspaceId)")) -or
                        (-not [string]::IsNullOrWhiteSpace("$($props.storageAccountId)")) -or
                        (-not [string]::IsNullOrWhiteSpace("$($props.eventHubAuthorizationRuleId)")) -or
                        (-not [string]::IsNullOrWhiteSpace("$($props.partnerSolutionId)"))
                    if (-not $hasDest) { continue }
                    foreach ($lg in @($props.logs)) {
                        if ($null -ne $lg -and [bool]$lg.enabled) {
                            if ("$($lg.category)" -ieq 'SignInLogs') { $hasSignIn = $true }
                            if ("$($lg.category)" -ieq 'AuditLogs')  { $hasAudit = $true }
                        }
                    }
                    if (-not [string]::IsNullOrWhiteSpace("$($d.name)")) { $names.Add("$($d.name)") }
                }
                if ($hasSignIn -and $hasAudit) {
                    $state = 'OK'
                    $current = "SignInLogs + AuditLogs forwarded ($($names -join ', '))"
                } else {
                    $state = 'DIFF'
                    $current = "SignInLogs=$hasSignIn; AuditLogs=$hasAudit"
                }
            }
        }

        'MfaEnforced' {
            $secDef = if ($Snapshot.PSObject.Properties.Name -contains 'SecurityDefaultsEnabled') { [bool]$Snapshot.SecurityDefaultsEnabled } else { $false }
            $caPolicies = @(if ($Snapshot.PSObject.Properties.Name -contains 'ConditionalAccessPolicies') { @($Snapshot.ConditionalAccessPolicies) } else { @() })
            $mfaPolicies = [System.Collections.Generic.List[string]]::new()
            foreach ($p in $caPolicies) {
                if ($null -eq $p) { continue }
                if ("$($p.state)" -ine 'enabled') { continue }
                $gc = $p.grantControls
                $requiresMfa = $false
                if ($null -ne $gc) {
                    $builtIn = @(if ($gc.PSObject.Properties.Name -contains 'builtInControls') { @($gc.builtInControls) } else { @() })
                    if ($builtIn -contains 'mfa') { $requiresMfa = $true }
                    if ($gc.PSObject.Properties.Name -contains 'authenticationStrength' -and $null -ne $gc.authenticationStrength) { $requiresMfa = $true }
                }
                if (-not $requiresMfa) { continue }
                $cond = $p.conditions
                $incUsers = @(if ($null -ne $cond -and $null -ne $cond.users) { @($cond.users.includeUsers) } else { @() })
                $incApps  = @(if ($null -ne $cond -and $null -ne $cond.applications) { @($cond.applications.includeApplications) } else { @() })
                if (($incUsers -contains 'All') -and ($incApps -contains 'All')) {
                    $mfaPolicies.Add("$($p.displayName)")
                }
            }
            if ($secDef) {
                $state = 'OK'
                $current = 'Security Defaults = Enabled'
            } elseif ($mfaPolicies.Count -gt 0) {
                $state = 'OK'
                $current = "Conditional Access MFA enabled ($($mfaPolicies.Count): $($mfaPolicies -join ', '))"
            } else {
                $state = 'DIFF'
                $current = if ($Language -eq 'bg') { 'Няма Security Defaults и няма активна CA MFA политика за All Users/All Apps' } else { 'Security Defaults disabled and no enabled All-Users/All-Apps CA MFA policy found' }
            }
        }

        'MaxPasswordLifetime180Days' {
            $domains = @(if ($Snapshot.PSObject.Properties.Name -contains 'Domains') { @($Snapshot.Domains) } else { @() })
            $managed = @($domains | Where-Object {
                $null -ne $_ -and
                [bool]$_.isVerified -and
                "$($_.authenticationType)" -ine 'Federated'
            })
            if ($managed.Count -eq 0) {
                $state = 'MANUAL_REVIEW'
                $current = if ($Language -eq 'bg') { 'Няма верифицирани Managed домейни (федерирани домейни)' } else { 'No verified Managed domains found (federated-only tenant)' }
            } else {
                $bad = [System.Collections.Generic.List[string]]::new()
                $summary = [System.Collections.Generic.List[string]]::new()
                foreach ($d in $managed) {
                    $days = $null
                    if ($d.PSObject.Properties.Name -contains 'passwordValidityPeriodInDays' -and $null -ne $d.passwordValidityPeriodInDays) {
                        $days = [int]$d.passwordValidityPeriodInDays
                    }
                    $label = if ($null -eq $days) { 'Default(unset)' } elseif ($days -eq 2147483647) { 'NeverExpires' } else { "$days" }
                    $summary.Add("$($d.id)=$label")
                    if ($null -eq $days -or $days -le 0 -or $days -gt $MaxPasswordDays -or $days -eq 2147483647) {
                        $bad.Add("$($d.id)=$label")
                    }
                }
                if ($bad.Count -eq 0) {
                    $state = 'OK'
                    $current = $summary -join '; '
                } else {
                    $state = 'DIFF'
                    $current = $bad -join '; '
                }
            }
        }

        'PimActivationNotifications' {
            $pimReadable = ($Snapshot.PSObject.Properties.Name -contains 'PimPoliciesReadable' -and [bool]$Snapshot.PimPoliciesReadable)
            if (-not $pimReadable) {
                $state = 'MANUAL_REVIEW'
                $current = if ($Language -eq 'bg') { 'PIM политиките са недостъпни (изисква Entra ID P2 + RoleManagementPolicy.Read.Directory)' } else { 'PIM policies unavailable (requires Entra ID P2 + RoleManagementPolicy.Read.Directory)' }
            } else {
                $policies = @(if ($Snapshot.PSObject.Properties.Name -contains 'PimRolePolicies') { @($Snapshot.PimRolePolicies) } else { @() })
                $notifyingCount = 0
                foreach ($pol in $policies) {
                    if ($null -eq $pol) { continue }
                    foreach ($r in @($pol.rules)) {
                        if ($null -eq $r) { continue }
                        $odataType = if ($r.PSObject.Properties.Name -contains '@odata.type') { "$($r.'@odata.type')" } else { '' }
                        $isNotif = ($odataType -match 'NotificationRule') -or ($r.PSObject.Properties.Name -contains 'notificationType')
                        if (-not $isNotif) { continue }
                        $recipientType = if ($r.PSObject.Properties.Name -contains 'recipientType') { "$($r.recipientType)" } else { '' }
                        $notifType = if ($r.PSObject.Properties.Name -contains 'notificationType') { "$($r.notificationType)" } else { '' }
                        $target = $r.target
                        $caller = if ($null -ne $target -and $target.PSObject.Properties.Name -contains 'caller') { "$($target.caller)" } else { '' }
                        $level = if ($null -ne $target -and $target.PSObject.Properties.Name -contains 'level') { "$($target.level)" } else { '' }
                        $hasRecip = ($r.PSObject.Properties.Name -contains 'isDefaultRecipientsEnabled' -and [bool]$r.isDefaultRecipientsEnabled) -or
                            ($r.PSObject.Properties.Name -contains 'notificationRecipients' -and @($r.notificationRecipients).Count -gt 0)
                        if ($notifType -ieq 'Email' -and $recipientType -ieq 'Admin' -and $hasRecip -and ($caller -ieq 'EndUser' -or $level -ieq 'Assignment' -or [string]::IsNullOrWhiteSpace($caller))) {
                            $notifyingCount++
                            break
                        }
                    }
                }
                if ($notifyingCount -gt 0) {
                    $state = 'OK'
                    $current = "$notifyingCount PIM role policies have Admin email notifications enabled"
                } else {
                    $state = 'DIFF'
                    $current = if ($Language -eq 'bg') { 'Няма PIM политики с активирани имейл известия до администратор/ISSO' } else { 'No PIM role policies with Admin email notifications enabled' }
                }
            }
        }

        'PimJustInTimeEnabled' {
            $pimReadable = ($Snapshot.PSObject.Properties.Name -contains 'PimSchedulesReadable' -and [bool]$Snapshot.PimSchedulesReadable)
            if (-not $pimReadable) {
                $state = 'MANUAL_REVIEW'
                $current = if ($Language -eq 'bg') { 'PIM графиците са недостъпни (изисква Entra ID P2 + RoleManagement.Read.Directory)' } else { 'PIM schedules unavailable (requires Entra ID P2 + RoleManagement.Read.Directory)' }
            } else {
                $elig = @(if ($Snapshot.PSObject.Properties.Name -contains 'PimEligibilitySchedules') { @($Snapshot.PimEligibilitySchedules) } else { @() })
                if ($elig.Count -gt 0) {
                    $state = 'OK'
                    $current = "$($elig.Count) PIM eligible role assignments configured"
                } else {
                    $state = 'DIFF'
                    $current = if ($Language -eq 'bg') { '0 PIM eligible назначения (няма конфигуриран JIT достъп)' } else { '0 PIM eligible role assignments (JIT access not configured)' }
                }
            }
        }

        'CustomBannedPasswordList' {
            $pwMap = ConvertTo-EntraSettingMap -SettingsObjects $(if ($Snapshot.PSObject.Properties.Name -contains 'DirectorySettings') { $Snapshot.DirectorySettings } else { @() })
            $enabledRaw = if ($pwMap.ContainsKey('EnableBannedPasswordCheck')) { "$($pwMap['EnableBannedPasswordCheck'])" } else { '' }
            $listRaw = if ($pwMap.ContainsKey('BannedPasswordList')) { "$($pwMap['BannedPasswordList'])".Trim() } else { '' }
            $isEnabled = ($enabledRaw -ieq 'True' -or $enabledRaw -eq '1')
            $hasWords = (-not [string]::IsNullOrWhiteSpace($listRaw))
            if ($isEnabled -and $hasWords) {
                $wordCount = @($listRaw -split "[\r\n,;]+" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count
                $state = 'OK'
                $current = "EnableBannedPasswordCheck=True ($wordCount custom banned terms)"
            } else {
                $state = 'DIFF'
                $current = "EnableBannedPasswordCheck=$(if ($enabledRaw) { $enabledRaw } else { 'False' }); CustomListCount=$(if ($hasWords) { @($listRaw -split '[\r\n,;]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count } else { 0 })"
            }
        }
    }

    return [pscustomobject]@{
        Machine        = $tenantName
        Set            = 'EntraID'
        Engine         = 'EntraID'
        Type           = 'EntraGraph'
        Id             = "$($Rule.Id)"
        StigId         = "$($Rule.StigId)"
        Severity       = "$($Rule.Severity)"
        Risk           = "$($Rule.Risk)"
        State          = $state
        Current        = $current
        DisplayCurrent = $current
        Expected       = "$($Rule.Expected)"
        Description    = $desc
        Detail         = $detail
    }
}

function Invoke-EntraStigEvaluation {
    param(
        [Parameter(Mandatory)]$Snapshot,
        [object[]]$Rules = (Get-EntraStigRuleCatalog),
        [int]$InactivityDays = 35,
        [int]$MaxPasswordDays = 180,
        [datetime]$ReferenceDate = ([datetime]::UtcNow),
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($rule in @($Rules)) {
        $results.Add((Test-EntraStigRule -Rule $rule -Snapshot $Snapshot -InactivityDays $InactivityDays -MaxPasswordDays $MaxPasswordDays -ReferenceDate $ReferenceDate -Language $Language))
    }
    return $results.ToArray()
}

function Invoke-EntraGraphGetAll {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [scriptblock]$GraphInvoker
    )
    $items = [System.Collections.Generic.List[object]]::new()
    $nextUri = $Uri
    $pageCount = 0
    while (-not [string]::IsNullOrWhiteSpace($nextUri) -and $pageCount -lt 50) {
        $pageCount++
        $resp = if ($null -ne $GraphInvoker) {
            & $GraphInvoker $nextUri
        } else {
            Invoke-MgGraphRequest -Method GET -Uri $nextUri -OutputType PSObject
        }
        if ($null -eq $resp) { break }
        if ($resp.PSObject.Properties.Name -contains 'value' -and $null -ne $resp.value) {
            foreach ($v in @($resp.value)) { $items.Add($v) }
        }
        $nextUri = if ($resp.PSObject.Properties.Name -contains '@odata.nextLink') { "$($resp.'@odata.nextLink')" } else { '' }
    }
    return $items.ToArray()
}

function Get-EntraTenantSnapshot {
    param(
        [scriptblock]$GraphInvoker
    )

    $invokeSingle = {
        param([string]$u)
        if ($null -ne $GraphInvoker) { return (& $GraphInvoker $u) }
        return (Invoke-MgGraphRequest -Method GET -Uri $u -OutputType PSObject)
    }

    # Organization / Tenant metadata
    $tenantId = ''
    $tenantName = 'EntraID'
    try {
        $orgs = @(Invoke-EntraGraphGetAll -Uri '/v1.0/organization?$select=id,displayName,verifiedDomains' -GraphInvoker $GraphInvoker)
        if ($orgs.Count -gt 0) {
            $tenantId = "$($orgs[0].id)"
            $tenantName = "$($orgs[0].displayName)"
        }
    } catch {
        Write-Verbose "Entra organization lookup failed: $($_.Exception.Message)"
    }

    # Activity-based timeout policies
    $timeoutPolicies = @()
    try {
        $timeoutPolicies = @(Invoke-EntraGraphGetAll -Uri '/v1.0/policies/activityBasedTimeoutPolicies' -GraphInvoker $GraphInvoker)
    } catch {
        Write-Verbose "ActivityBasedTimeoutPolicies lookup failed: $($_.Exception.Message)"
    }

    # Enabled users with signInActivity (requires P1/P2 + AuditLog.Read.All)
    $enabledUsers = @()
    $signInReadable = $false
    $signInError = ''
    try {
        $enabledUsers = @(Invoke-EntraGraphGetAll -Uri '/v1.0/users?$filter=accountEnabled eq true&$select=id,userPrincipalName,accountEnabled,createdDateTime,signInActivity&$top=999' -GraphInvoker $GraphInvoker)
        $signInReadable = $true
    } catch {
        $signInReadable = $false
        $signInError = $_.Exception.Message
    }

    # Directory settings (Password Rule Settings: Smart Lockout + Banned Password List)
    $dirSettings = @()
    try {
        $dirSettings = @(Invoke-EntraGraphGetAll -Uri '/beta/settings' -GraphInvoker $GraphInvoker)
    } catch {
        try {
            $dirSettings = @(Invoke-EntraGraphGetAll -Uri '/v1.0/groupSettings' -GraphInvoker $GraphInvoker)
        } catch {
            Write-Verbose "Directory settings lookup failed: $($_.Exception.Message)"
        }
    }

    # Company branding
    $branding = $null
    if (-not [string]::IsNullOrWhiteSpace($tenantId)) {
        try {
            $branding = & $invokeSingle "/v1.0/organization/$tenantId/branding"
        } catch { $branding = $null }
    }

    # Security Defaults
    $secDefEnabled = $false
    try {
        $sd = & $invokeSingle '/v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
        if ($null -ne $sd -and $sd.PSObject.Properties.Name -contains 'isEnabled') {
            $secDefEnabled = [bool]$sd.isEnabled
        }
    } catch {
        Write-Verbose "Security Defaults lookup failed: $($_.Exception.Message)"
    }

    # Conditional Access policies
    $caPolicies = @()
    try {
        $caPolicies = @(Invoke-EntraGraphGetAll -Uri '/v1.0/identity/conditionalAccess/policies' -GraphInvoker $GraphInvoker)
    } catch {
        Write-Verbose "Conditional Access policies lookup failed: $($_.Exception.Message)"
    }

    # Domains (passwordValidityPeriodInDays)
    $domains = @()
    try {
        $domains = @(Invoke-EntraGraphGetAll -Uri '/v1.0/domains' -GraphInvoker $GraphInvoker)
    } catch {
        Write-Verbose "Domains lookup failed: $($_.Exception.Message)"
    }

    # PIM role management policies (notifications)
    $pimPolicies = @()
    $pimPoliciesReadable = $false
    try {
        $pimPolicies = @(Invoke-EntraGraphGetAll -Uri "/v1.0/policies/roleManagementPolicies?`$filter=scopeId eq '/' and scopeType eq 'Directory'&`$expand=rules" -GraphInvoker $GraphInvoker)
        $pimPoliciesReadable = $true
    } catch {
        $pimPoliciesReadable = $false
    }

    # PIM eligibility schedules (JIT)
    $pimSchedules = @()
    $pimSchedulesReadable = $false
    try {
        $pimSchedules = @(Invoke-EntraGraphGetAll -Uri '/v1.0/roleManagement/directory/roleEligibilitySchedules' -GraphInvoker $GraphInvoker)
        $pimSchedulesReadable = $true
    } catch {
        $pimSchedulesReadable = $false
    }

    return [pscustomobject]@{
        TenantId                   = $tenantId
        TenantName                 = $tenantName
        ActivityTimeoutPolicies    = $timeoutPolicies
        EnabledUsers               = $enabledUsers
        SignInActivityReadable     = $signInReadable
        SignInActivityError        = $signInError
        DirectorySettings          = $dirSettings
        Branding                   = $branding
        DiagnosticSettingsReadable = $false
        DiagnosticSettings         = @()
        SecurityDefaultsEnabled    = $secDefEnabled
        ConditionalAccessPolicies  = $caPolicies
        Domains                    = $domains
        PimPoliciesReadable        = $pimPoliciesReadable
        PimRolePolicies            = $pimPolicies
        PimSchedulesReadable       = $pimSchedulesReadable
        PimEligibilitySchedules    = $pimSchedules
    }
}

# ---------- dot-source guard ----------
if ($MyInvocation.InvocationName -eq '.') { return }

# ---------- main execution ----------
if (-not (Get-Command 'Invoke-MgGraphRequest' -ErrorAction SilentlyContinue)) {
    $msg = if ($Language -eq 'bg') {
        "Модулът Microsoft.Graph.Authentication не е инсталиран. Инсталирайте с: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser"
    } else {
        "Microsoft.Graph.Authentication module is not installed. Install with: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser"
    }
    throw $msg
}

$ctx = Get-MgContext -ErrorAction SilentlyContinue
if ($null -eq $ctx) {
    $connectParams = @{
        Scopes      = $script:EntraRequiredScopes
        Environment = $Environment
        NoWelcome   = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
        $connectParams['TenantId'] = $TenantId
    }
    if ($Language -eq 'bg') {
        Write-Host "Свързване към Microsoft Graph (само за четене, среда: $Environment)..." -ForegroundColor Cyan
    } else {
        Write-Host "Connecting to Microsoft Graph (read-only scopes, environment: $Environment)..." -ForegroundColor Cyan
    }
    Connect-MgGraph @connectParams | Out-Null
}

$snapshot = Get-EntraTenantSnapshot
$results = Invoke-EntraStigEvaluation -Snapshot $snapshot -InactivityDays $InactivityDays -MaxPasswordDays $MaxPasswordDays -Language $Language

$okCount  = @($results | Where-Object State -eq 'OK').Count
$difCount = @($results | Where-Object State -eq 'DIFF').Count
$manCount = @($results | Where-Object State -eq 'MANUAL_REVIEW').Count

Write-Host ''
if ($Language -eq 'bg') {
    Write-Host "=== Одит на Microsoft Entra ID STIG V1R2 | Тенант: $($snapshot.TenantName) ===" -ForegroundColor Cyan
} else {
    Write-Host "=== Microsoft Entra ID STIG V1R2 Audit | Tenant: $($snapshot.TenantName) ===" -ForegroundColor Cyan
}

foreach ($r in $results) {
    $color = switch ($r.State) {
        'OK'            { 'Green' }
        'DIFF'          { 'Yellow' }
        'MANUAL_REVIEW' { 'DarkCyan' }
        default         { 'Gray' }
    }
    Write-Host ("[{0,-13}] {1} ({2}, {3}) | {4}" -f $r.State, $r.StigId, $r.Id, $r.Severity, $r.Description) -ForegroundColor $color
    Write-Host ("                Current: {0} | Expected: {1}" -f $r.Current, $r.Expected) -ForegroundColor DarkGray
}

Write-Host ''
if ($Language -eq 'bg') {
    Write-Host ("Обобщение: OK={0} | DIFF={1} | MANUAL_REVIEW={2} | Общо={3}" -f $okCount, $difCount, $manCount, $results.Count) -ForegroundColor Cyan
} else {
    Write-Host ("Summary: OK={0} | DIFF={1} | MANUAL_REVIEW={2} | Total={3}" -f $okCount, $difCount, $manCount, $results.Count) -ForegroundColor Cyan
}

if (-not [string]::IsNullOrWhiteSpace($ReportDir)) {
    $reportScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'Common\Export-HardeningReport.ps1'
    if (Test-Path -LiteralPath $reportScript) {
        & $reportScript -Rows $results -OutDir $ReportDir -Format $ReportFormat -TargetOS 'Microsoft Entra ID' -ProfileName 'STIG-V1R2' -Mode 'Audit' -HostName $snapshot.TenantName -Language $Language
    }
}

if ($PassThru) {
    $results
}
