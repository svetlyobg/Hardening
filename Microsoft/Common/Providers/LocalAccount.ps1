<#
.SYNOPSIS
  Modular hardening provider for local accounts (BuiltInAdministrator, BuiltInGuest,
  named accounts, inactive accounts). OptInOnly = $true (disabled by default like Right).
  Never disables or renames the account the script is currently running as.
#>

function Get-LocalAccountProviderInfo {
    @{
        Name          = 'LocalAccount'
        SupportsApply = $true
        OptInOnly     = $true
    }
}

# ---------- pure helpers (unit-testable) ----------
function Test-LocalAccountSelfLockout {
    param(
        $Current,
        [string]$CurrentUserName,
        [string]$CurrentUserSid
    )
    if ($null -eq $Current -or -not $Current.Exists) { return $false }
    if ($CurrentUserSid -and $Current.SID -and "$($Current.SID)" -ieq $CurrentUserSid) {
        return $true
    }
    if ($CurrentUserName -and $Current.Name) {
        $shortCur = ($CurrentUserName -split '\\')[-1]
        if ("$($Current.Name)" -ieq $shortCur) { return $true }
    }
    return $false
}

function Test-LastEnabledLocalAdmin {
    param(
        $Current,
        [object[]]$EnabledAdminSids
    )
    if ($null -eq $Current -or -not $Current.Exists -or -not $Current.SID) { return $false }
    $admins = @($EnabledAdminSids | Where-Object { $_ } | Select-Object -Unique)
    if ($admins.Count -eq 0) { return $false }
    $isMember = @($admins | Where-Object { "$_" -ieq "$($Current.SID)" }).Count -gt 0
    return ($isMember -and $admins.Count -le 1)
}

function Test-LocalAccountCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    $prop = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { 'Enabled' }
    $want = "$($Rule.Value)".Trim()

    if ($null -eq $Current -or -not $Current.Exists) {
        if ($prop -eq 'Enabled' -and $want -ieq 'False') { return $true }
        return $false
    }

    switch ($prop) {
        'Enabled' {
            return ("$($Current.Enabled)" -ieq $want)
        }
        'Name' {
            if ($want -ieq 'NotDefault') {
                $defaultName = if ($Rule.Target -ieq 'BuiltInAdministrator') { 'Administrator' }
                               elseif ($Rule.Target -ieq 'BuiltInGuest') { 'Guest' }
                               else { $Rule.Target }
                return ("$($Current.Name)" -ine $defaultName)
            }
            return ("$($Current.Name)" -ieq $want)
        }
        'MaxInactiveDays' {
            if ($null -eq $Current.InactiveCount) { return $false }
            return ([int]$Current.InactiveCount -eq 0)
        }
        default {
            throw "Unknown LocalAccount property '$prop'"
        }
    }
}

# ---------- system access ----------
function Get-EnabledLocalAdminSid {
    param($FallbackTarget)
    try {
        $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
        $enabledSids = @()
        foreach ($m in $members) {
            if ($m.PrincipalSource -eq 'Local' -and $m.ObjectClass -eq 'User') {
                $u = Get-LocalUser -SID $m.SID -ErrorAction SilentlyContinue
                if ($u -and $u.Enabled) {
                    $enabledSids += "$($m.SID.Value)"
                }
            } elseif ($m.SID) {
                # Domain/Entra admin user or group counts as another enabled administrator
                $enabledSids += "$($m.SID.Value)"
            }
        }
        return $enabledSids
    } catch {
        # Fail-safe: if Administrators group enumeration fails (e.g. orphaned SID), treat target as last admin
        if ($FallbackTarget -and $FallbackTarget.SID) { return @("$($FallbackTarget.SID)") }
        return @()
    }
}

function Get-LocalAccountState {
    param([Parameter(Mandatory)]$Rule)
    if (-not (Get-Command 'Get-LocalUser' -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ Exists = $false; Name = $null; SID = $null; Enabled = $null }
    }

    if ($Rule.Property -ieq 'MaxInactiveDays') {
        $maxDays = [int]$Rule.Value
        $cutoff = (Get-Date).AddDays(-$maxDays)
        $inactive = @(Get-LocalUser | Where-Object {
            $_.Enabled -and ($null -eq $_.LastLogon -or $_.LastLogon -lt $cutoff)
        })
        return [pscustomobject]@{
            Exists        = $true
            Name          = 'InactiveAccounts'
            SID           = $null
            Enabled       = $null
            InactiveCount = $inactive.Count
            InactiveNames = @($inactive.Name)
        }
    }

    $user = switch ($Rule.Target) {
        'BuiltInAdministrator' { Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1 }
        'BuiltInGuest'         { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1 }
        default                { Get-LocalUser -Name $Rule.Target -ErrorAction SilentlyContinue }
    }
    if ($null -eq $user) {
        return [pscustomobject]@{ Exists = $false; Name = $null; SID = $null; Enabled = $null }
    }
    [pscustomobject]@{
        Exists  = $true
        Name    = "$($user.Name)"
        SID     = "$($user.SID.Value)"
        Enabled = [bool]$user.Enabled
    }
}

function ConvertTo-LocalAccountBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    [ordered]@{
        Provider      = 'LocalAccount'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = if ($Rule.Property) { $Rule.Property } else { 'Enabled' }
        PreviousState = [ordered]@{
            Exists  = if ($Current) { [bool]$Current.Exists } else { $false }
            Name    = if ($Current) { $Current.Name } else { $null }
            SID     = if ($Current) { $Current.SID } else { $null }
            Enabled = if ($Current) { $Current.Enabled } else { $null }
        }
        AppliedValue  = $Rule.Value
    }
}

function Set-LocalAccountState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        $Context
    )
    $lang = if ($Context -and $Context.Language) { $Context.Language } else { 'en' }
    if ($null -eq $Current -or -not $Current.Exists) {
        return @{ Skipped = $true; Reason = "LocalAccount '$($Rule.Target)' not found" }
    }

    $prop = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { 'Enabled' }
    if ($prop -ieq 'MaxInactiveDays') {
        $reason = if ($lang -eq 'bg') {
            "Пропуснато: MaxInactiveDays е само за одит (деактивирайте неактивните акаунти ръчно след преглед)."
        } else {
            "Skipped: MaxInactiveDays is audit-only (review and disable inactive accounts manually)."
        }
        Write-Warning $reason
        return @{ Skipped = $true; Reason = $reason }
    }

    $curIdent = [Security.Principal.WindowsIdentity]::GetCurrent()
    $curUserName = if ($Context -and $Context.CurrentUserName) { $Context.CurrentUserName } else { $curIdent.Name }
    $curUserSid = if ($Context -and $Context.CurrentUserSid) { $Context.CurrentUserSid } else { $curIdent.User.Value }

    if (Test-LocalAccountSelfLockout -Current $Current -CurrentUserName $curUserName -CurrentUserSid $curUserSid) {
        $reason = if ($lang -eq 'bg') {
            "Пропуснато за безопасност: акаунтът '$($Current.Name)' е текущият потребител, с който работи скриптът — никога не се деактивира или преименува."
        } else {
            "Skipped for safety: account '$($Current.Name)' is the current user running this script - never disabling or renaming it."
        }
        Write-Warning $reason
        return @{ Skipped = $true; Reason = $reason }
    }

    $want = "$($Rule.Value)".Trim()
    $isLockoutRiskOp = (($prop -ieq 'Enabled' -and $want -ieq 'False') -or ($prop -ieq 'Name'))
    if ($isLockoutRiskOp) {
        $enabledAdminSids = if ($Context -and $Context.PSObject.Properties.Name -contains 'EnabledAdminSids') {
            @($Context.EnabledAdminSids)
        } else {
            @(Get-EnabledLocalAdminSid -FallbackTarget $Current)
        }
        if (Test-LastEnabledLocalAdmin -Current $Current -EnabledAdminSids $enabledAdminSids) {
            $reason = if ($lang -eq 'bg') {
                "Пропуснато за безопасност: акаунтът '$($Current.Name)' е последният активен член на локалната група Administrators — никога не се деактивира или преименува."
            } else {
                "Skipped for safety: account '$($Current.Name)' is the last enabled member of the local Administrators group - never disabling or renaming it."
            }
            Write-Warning $reason
            return @{ Skipped = $true; Reason = $reason }
        }
    }

    switch ($prop) {
        'Enabled' {
            if ($want -ieq 'False' -and $PSCmdlet.ShouldProcess($Current.Name, 'Disable-LocalUser')) {
                Disable-LocalUser -SID $Current.SID
            } elseif ($want -ieq 'True' -and $PSCmdlet.ShouldProcess($Current.Name, 'Enable-LocalUser')) {
                Enable-LocalUser -SID $Current.SID
            }
        }
        'Name' {
            if ($want -ieq 'NotDefault') {
                $reason = if ($lang -eq 'bg') {
                    "Пропуснато: за преименуване задайте конкретно ново име вместо 'NotDefault'."
                } else {
                    "Skipped: specify an explicit new account name instead of 'NotDefault' to rename."
                }
                Write-Warning $reason
                return @{ Skipped = $true; Reason = $reason }
            }
            if ($PSCmdlet.ShouldProcess($Current.Name, "Rename-LocalUser to '$want'")) {
                Rename-LocalUser -SID $Current.SID -NewName $want
            }
        }
        default { throw "Unknown LocalAccount property '$prop'" }
    }
    return @{ Skipped = $false }
}

function Restore-LocalAccountState {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Entry)
    $prev = $Entry.PreviousState
    if (-not $prev.Exists -or -not $prev.SID) { return }
    $prop = "$($Entry.Property)".Trim()
    switch ($prop) {
        'Enabled' {
            if ($prev.Enabled -eq $true -and $PSCmdlet.ShouldProcess($prev.Name, 'Restore Enable-LocalUser')) {
                Enable-LocalUser -SID $prev.SID
            } elseif ($prev.Enabled -eq $false -and $PSCmdlet.ShouldProcess($prev.Name, 'Restore Disable-LocalUser')) {
                Disable-LocalUser -SID $prev.SID
            }
        }
        'Name' {
            if ($prev.Name -and $PSCmdlet.ShouldProcess($prev.SID, "Restore Rename-LocalUser to '$($prev.Name)'")) {
                Rename-LocalUser -SID $prev.SID -NewName $prev.Name
            }
        }
    }
}
