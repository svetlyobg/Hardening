<#
.SYNOPSIS
  Modular hardening provider for Windows Defender Firewall profiles (Domain/Private/Public).
  Includes a remote-access safety guard so Apply never blocks active WinRM/RDP sessions.
#>

function Get-FirewallProviderInfo {
    @{
        Name          = 'Firewall'
        SupportsApply = $true
        OptInOnly     = $false
    }
}

# ---------- pure helpers (unit-testable) ----------
function Test-FirewallCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current -or $null -eq $Current.Value -or "$($Current.Value)" -eq '') {
        return $false
    }
    $op = if ($Rule.Op) { "$($Rule.Op)".Trim().ToLowerInvariant() } else { 'eq' }
    $cur = "$($Current.Value)".Trim()
    $want = "$($Rule.Value)".Trim()

    switch ($op) {
        'eq' { return ($cur -ieq $want) }
        'ge' { return ([int64]$cur -ge [int64]$want) }
        'le' { return ([int64]$cur -le [int64]$want) }
        default { throw "Unknown Firewall op '$op'" }
    }
}

function Test-FirewallRemoteAccessRisk {
    param(
        [Parameter(Mandatory)]$Rule,
        [bool]$RemoteAccessInUse,
        $Current
    )
    if (-not $RemoteAccessInUse) { return $false }
    $prop = "$($Rule.Property)".Trim()
    $want = "$($Rule.Value)".Trim()

    # Blocking inbound traffic or disallowing inbound rules while remote session is active risks lockout
    if ($prop -ieq 'DefaultInboundAction' -and $want -ieq 'Block') { return $true }
    if ($prop -ieq 'AllowInboundRules' -and $want -ieq 'False') { return $true }
    # Turning on a previously disabled firewall while connected remotely also risks dropping the session
    if ($prop -ieq 'Enabled' -and $want -ieq 'True' -and $Current -and "$($Current.Value)" -ieq 'False') { return $true }
    return $false
}

# ---------- system access ----------
function Test-RemoteSessionActive {
    if ($env:SESSIONNAME -like 'RDP-*') { return $true }
    if ($Host.Name -eq 'ServerRemoteHost') { return $true }
    if ($env:CLIENTNAME) { return $true }
    return $false
}

function Get-FirewallState {
    param([Parameter(Mandatory)]$Rule)
    $profileObj = Get-NetFirewallProfile -Name $Rule.Target -ErrorAction SilentlyContinue
    if ($null -eq $profileObj) {
        return [pscustomobject]@{ Exists = $false; Value = $null }
    }
    $prop = "$($Rule.Property)".Trim()
    if ($profileObj.PSObject.Properties.Name -notcontains $prop) {
        return [pscustomobject]@{ Exists = $false; Value = $null }
    }
    [pscustomobject]@{
        Exists = $true
        Value  = "$($profileObj.$prop)"
    }
}

function ConvertTo-FirewallBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    [ordered]@{
        Provider      = 'Firewall'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = $Rule.Property
        PreviousState = [ordered]@{
            Exists = if ($Current) { [bool]$Current.Exists } else { $false }
            Value  = if ($Current) { $Current.Value } else { $null }
        }
        AppliedValue  = $Rule.Value
    }
}

function Set-FirewallState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        $Context
    )
    $remoteActive = if ($Context -and $Context.PSObject.Properties.Name -contains 'RemoteAccessInUse') {
        [bool]$Context.RemoteAccessInUse
    } else {
        Test-RemoteSessionActive
    }
    $lang = if ($Context -and $Context.Language) { $Context.Language } else { 'en' }

    if (Test-FirewallRemoteAccessRisk -Rule $Rule -RemoteAccessInUse $remoteActive -Current $Current) {
        $reason = if ($lang -eq 'bg') {
            "Пропуснато за безопасност: активна е отдалечена сесия (RDP/WinRM) и промяната на $($Rule.Target).$($Rule.Property) може да прекъсне достъпа."
        } else {
            "Skipped for safety: active remote session (RDP/WinRM) detected and changing $($Rule.Target).$($Rule.Property) could block remote access."
        }
        Write-Warning $reason
        return @{ Skipped = $true; Reason = $reason }
    }

    $prop = "$($Rule.Property)".Trim()
    $val = $Rule.Value
    if ($val -match '^\d+$') { $val = [int]$val }

    $splat = @{ Name = $Rule.Target; $prop = $val }
    if ($PSCmdlet.ShouldProcess("$($Rule.Target).$prop", "Set-NetFirewallProfile $prop=$val")) {
        Set-NetFirewallProfile @splat
    }
    return @{ Skipped = $false }
}

function Restore-FirewallState {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Entry)
    $prev = $Entry.PreviousState
    if (-not $prev.Exists -or $null -eq $prev.Value) { return }
    $prop = "$($Entry.Property)".Trim()
    $val = $prev.Value
    if ($val -match '^\d+$') { $val = [int]$val }

    $splat = @{ Name = $Entry.Target; $prop = $val }
    if ($PSCmdlet.ShouldProcess("$($Entry.Target).$prop", "Restore $prop=$val")) {
        Set-NetFirewallProfile @splat
    }
}
