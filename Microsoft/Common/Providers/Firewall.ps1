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

function Test-FirewallGpoOverride {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current -or -not $Current.Exists) { return $false }
    if ($Current.PSObject.Properties.Name -notcontains 'LocalValue') { return $false }
    if ($null -eq $Current.LocalValue -or "$($Current.LocalValue)" -eq '' -or "$($Current.LocalValue)" -ieq 'NotConfigured') {
        return $false
    }
    if (Test-FirewallCompliant -Rule $Rule -Current $Current) { return $false }
    $localAsCurrent = [pscustomobject]@{ Exists = $true; Value = $Current.LocalValue }
    return (Test-FirewallCompliant -Rule $Rule -Current $localAsCurrent)
}

function Test-ActiveRdpFromQueryOutput {
    param([string[]]$Lines)
    foreach ($line in @($Lines)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        # Skip the listening socket row ('rdp-tcp ... Listen'); match active/connected RDP sessions ('rdp-tcp#<id>')
        if ($line -match '(?i)rdp-tcp#\d+') { return $true }
        if ($line -match '(?i)\brdp-\S+' -and $line -match '(?i)\b(Active|Актив)') { return $true }
    }
    return $false
}

function Test-ActiveWinRmConnection {
    param([object[]]$Connections)
    foreach ($conn in @($Connections)) {
        if ($null -eq $conn) { continue }
        if ([int]$conn.LocalPort -in 5985, 5986 -and "$($conn.State)" -ieq 'Established') {
            return $true
        }
    }
    return $false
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
    # 1. Current PowerShell session is RDP or WinRM
    if ($env:SESSIONNAME -like 'RDP-*') { return $true }
    if ($Host.Name -eq 'ServerRemoteHost') { return $true }
    if ($env:CLIENTNAME) { return $true }

    # 2. Other active RDP sessions on the host (qwinsta / Win32_LogonSession LogonType 10)
    $rdpChecked = $false
    if (Get-Command 'qwinsta.exe' -ErrorAction SilentlyContinue) {
        try {
            $qwLines = & qwinsta.exe 2>$null
            $rdpChecked = $true
            if (Test-ActiveRdpFromQueryOutput -Lines $qwLines) { return $true }
        } catch {
            $rdpChecked = $false
        }
    }
    try {
        $rdpLogons = @(Get-CimInstance -ClassName Win32_LogonSession -Filter 'LogonType = 10' -ErrorAction Stop)
        $rdpChecked = $true
        if ($rdpLogons.Count -gt 0) { return $true }
    } catch {
        # If neither RDP check succeeded, err on the side of safety ("when in doubt, skip and warn")
        if (-not $rdpChecked) { return $true }
    }

    # 3. Active WinRM listener with established connections (ports 5985 / 5986)
    try {
        $winrmSvc = Get-Service -Name 'WinRM' -ErrorAction SilentlyContinue
        if ($winrmSvc -and $winrmSvc.Status -eq 'Running') {
            if (Get-Command 'Get-NetTCPConnection' -ErrorAction SilentlyContinue) {
                $conns = @(Get-NetTCPConnection -LocalPort 5985, 5986 -State Established -ErrorAction SilentlyContinue)
                if (Test-ActiveWinRmConnection -Connections $conns) { return $true }
            } else {
                # WinRM is running and we cannot inspect TCP connections -> err on the side of safety
                return $true
            }
        }
    } catch {
        return $true
    }

    return $false
}

function Get-FirewallState {
    param([Parameter(Mandatory)]$Rule)
    $prop = "$($Rule.Property)".Trim()
    $activeObj = $null
    try {
        $activeObj = Get-NetFirewallProfile -Name $Rule.Target -PolicyStore ActiveStore -ErrorAction Stop
    } catch {
        $activeObj = $null
    }
    $localObj = Get-NetFirewallProfile -Name $Rule.Target -ErrorAction SilentlyContinue
    $sourceObj = if ($null -ne $activeObj) { $activeObj } else { $localObj }

    if ($null -eq $sourceObj -or $sourceObj.PSObject.Properties.Name -notcontains $prop) {
        return [pscustomobject]@{ Exists = $false; Value = $null; LocalValue = $null }
    }

    $activeVal = "$($sourceObj.$prop)"
    $localVal = if ($null -ne $localObj -and $localObj.PSObject.Properties.Name -contains $prop) { "$($localObj.$prop)" } else { $null }
    [pscustomobject]@{
        Exists     = $true
        Value      = $activeVal
        LocalValue = $localVal
    }
}

function ConvertTo-FirewallBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    $localVal = if ($Current -and $Current.PSObject.Properties.Name -contains 'LocalValue') { $Current.LocalValue } elseif ($Current) { $Current.Value } else { $null }
    [ordered]@{
        Provider      = 'Firewall'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = $Rule.Property
        PreviousState = [ordered]@{
            Exists     = if ($Current) { [bool]$Current.Exists } else { $false }
            Value      = if ($Current) { $Current.Value } else { $null }
            LocalValue = $localVal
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
    $restoreVal = if ($prev.PSObject.Properties.Name -contains 'LocalValue' -and $null -ne $prev.LocalValue -and "$($prev.LocalValue)" -ne '') {
        $prev.LocalValue
    } else {
        $prev.Value
    }
    if (-not $prev.Exists -or $null -eq $restoreVal) { return }
    $prop = "$($Entry.Property)".Trim()
    $val = $restoreVal
    if ($val -match '^\d+$') { $val = [int]$val }

    $splat = @{ Name = $Entry.Target; $prop = $val }
    if ($PSCmdlet.ShouldProcess("$($Entry.Target).$prop", "Restore $prop=$val")) {
        Set-NetFirewallProfile @splat
    }
}
