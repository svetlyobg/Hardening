<#
.SYNOPSIS
  Modular hardening provider for Windows Services (startup type and running state).
#>

function Get-ServiceProviderInfo {
    @{
        Name          = 'Service'
        SupportsApply = $true
        OptInOnly     = $false
    }
}

# ---------- pure helper (unit-testable) ----------
function Test-ServiceCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    $prop = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { 'StartType' }
    $wanted = "$($Rule.Value)".Trim()

    if ($null -eq $Current -or -not $Current.Exists) {
        # A missing service is compliant if the rule wants it Disabled or Stopped
        if ($prop -eq 'StartType' -and $wanted -eq 'Disabled') { return $true }
        if ($prop -eq 'Status' -and $wanted -eq 'Stopped') { return $true }
        if ($prop -eq 'State' -and $wanted -eq 'Disabled:Stopped') { return $true }
        return $false
    }

    switch ($prop) {
        'StartType' { return ("$($Current.StartType)" -eq $wanted) }
        'Status'    { return ("$($Current.Status)" -eq $wanted) }
        'State' {
            $parts = $wanted -split ':'
            if ($parts.Count -ne 2) { throw "Invalid Service State value '$wanted' (expected 'StartType:Status')" }
            return ("$($Current.StartType)" -eq $parts[0] -and "$($Current.Status)" -eq $parts[1])
        }
        default { throw "Unknown Service property '$prop'" }
    }
}

# ---------- system access ----------
function Get-ServiceState {
    param([Parameter(Mandatory)]$Rule)
    $svc = Get-Service -Name $Rule.Target -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        return [pscustomobject]@{ Exists = $false; StartType = $null; Status = $null }
    }
    $startType = $null
    if ($svc.PSObject.Properties.Name -contains 'StartType') {
        $startType = "$($svc.StartType)"
    } else {
        $cim = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f ($Rule.Target -replace "'", "''")) -ErrorAction SilentlyContinue
        if ($cim) {
            $startType = switch ($cim.StartMode) {
                'Auto'     { 'Automatic' }
                'Manual'   { 'Manual' }
                'Disabled' { 'Disabled' }
                default    { "$($cim.StartMode)" }
            }
        }
    }
    [pscustomobject]@{
        Exists    = $true
        StartType = $startType
        Status    = "$($svc.Status)"
    }
}

function ConvertTo-ServiceBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    [ordered]@{
        Provider      = 'Service'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = if ($Rule.Property) { $Rule.Property } else { 'StartType' }
        PreviousState = [ordered]@{
            Exists    = if ($Current) { [bool]$Current.Exists } else { $false }
            StartType = if ($Current) { $Current.StartType } else { $null }
            Status    = if ($Current) { $Current.Status } else { $null }
        }
        AppliedValue  = $Rule.Value
    }
}

function Set-ServiceState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        $Context
    )
    $null = $Context
    if ($null -eq $Current -or -not $Current.Exists) {
        return @{ Skipped = $true; Reason = "Service '$($Rule.Target)' does not exist" }
    }
    $prop = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { 'StartType' }
    $wanted = "$($Rule.Value)".Trim()
    $wantStart = $null; $wantStatus = $null
    switch ($prop) {
        'StartType' { $wantStart = $wanted }
        'Status'    { $wantStatus = $wanted }
        'State'     { $wantStart, $wantStatus = $wanted -split ':', 2 }
        default     { throw "Unknown Service property '$prop'" }
    }

    if ($wantStart -and "$($Current.StartType)" -ne $wantStart) {
        if ($PSCmdlet.ShouldProcess($Rule.Target, "Set-Service StartupType=$wantStart")) {
            Set-Service -Name $Rule.Target -StartupType $wantStart
        }
    }
    if ($wantStatus -and "$($Current.Status)" -ne $wantStatus) {
        if ($wantStatus -eq 'Stopped' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Stop-Service')) {
            Stop-Service -Name $Rule.Target -Force
        } elseif ($wantStatus -eq 'Running' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Start-Service')) {
            Start-Service -Name $Rule.Target
        }
    }
    return @{ Skipped = $false }
}

function Restore-ServiceState {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Entry)
    $prev = $Entry.PreviousState
    if (-not $prev.Exists) { return }
    if ($prev.StartType -and $PSCmdlet.ShouldProcess($Entry.Target, "Restore StartupType=$($prev.StartType)")) {
        Set-Service -Name $Entry.Target -StartupType $prev.StartType
    }
    if ($prev.Status -eq 'Running' -and $PSCmdlet.ShouldProcess($Entry.Target, 'Restore Start-Service')) {
        Start-Service -Name $Entry.Target
    } elseif ($prev.Status -eq 'Stopped' -and $PSCmdlet.ShouldProcess($Entry.Target, 'Restore Stop-Service')) {
        Stop-Service -Name $Entry.Target -Force
    }
}
