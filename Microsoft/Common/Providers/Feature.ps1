<#
.SYNOPSIS
  Modular hardening provider for Windows Optional Features and Server Features.
#>

function Get-FeatureProviderInfo {
    @{
        Name          = 'Feature'
        SupportsApply = $true
        OptInOnly     = $false
    }
}

# ---------- pure helper (unit-testable) ----------
function Test-FeatureCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    $wanted = "$($Rule.Value)".Trim()
    if ($null -eq $Current -or -not $Current.Exists) {
        return ($wanted -eq 'Disabled')
    }
    $state = "$($Current.State)".Trim()
    switch ($wanted) {
        'Disabled' { return ($state -in 'Disabled', 'DisabledWithPayloadRemoved', 'Available', 'Removed') }
        'Enabled'  { return ($state -in 'Enabled', 'Installed') }
        default    { throw "Unknown Feature value '$wanted' (expected Enabled or Disabled)" }
    }
}

function Test-FeaturePendingReboot {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current -or -not $Current.Exists) { return $false }
    if ($Current.PSObject.Properties.Name -contains 'RestartNeeded' -and [bool]$Current.RestartNeeded) {
        return $true
    }
    $state = "$($Current.State)".Trim()
    $wanted = "$($Rule.Value)".Trim()
    if ($wanted -eq 'Disabled' -and $state -eq 'DisablePending') { return $true }
    if ($wanted -eq 'Enabled' -and $state -eq 'EnablePending') { return $true }
    return $false
}

# ---------- system access ----------
function Get-FeatureState {
    param([Parameter(Mandatory)]$Rule)
    if (Get-Command 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue) {
        try {
            $feat = Get-WindowsOptionalFeature -Online -FeatureName $Rule.Target -ErrorAction Stop
            if ($feat) {
                return [pscustomobject]@{
                    Exists        = $true
                    State         = "$($feat.State)"
                    Source        = 'OptionalFeature'
                    RestartNeeded = if ($feat.PSObject.Properties.Name -contains 'RestartNeeded') { [bool]$feat.RestartNeeded } else { $false }
                    NeedsAdmin    = $false
                }
            }
        } catch {
            $ex = $_.Exception
            if ($ex -is [System.UnauthorizedAccessException] -or $ex -is [System.Runtime.InteropServices.COMException] -or $ex.Message -match '(?i)elevation|Access is denied|0x800702E4|740') {
                return [pscustomobject]@{ Exists = $false; State = $null; Source = 'OptionalFeature'; RestartNeeded = $false; NeedsAdmin = $true }
            }
            # Feature name not found on this OS edition -> fall through
        }
    }
    if (Get-Command 'Get-WindowsFeature' -ErrorAction SilentlyContinue) {
        try {
            $sf = Get-WindowsFeature -Name $Rule.Target -ErrorAction Stop
            if ($sf) {
                return [pscustomobject]@{
                    Exists        = $true
                    State         = "$($sf.InstallState)"
                    Source        = 'ServerFeature'
                    RestartNeeded = $false
                    NeedsAdmin    = $false
                }
            }
        } catch {
            $ex = $_.Exception
            if ($ex -is [System.UnauthorizedAccessException] -or $ex.Message -match '(?i)elevation|Access is denied') {
                return [pscustomobject]@{ Exists = $false; State = $null; Source = 'ServerFeature'; RestartNeeded = $false; NeedsAdmin = $true }
            }
        }
    }
    [pscustomobject]@{ Exists = $false; State = $null; Source = $null; RestartNeeded = $false; NeedsAdmin = $false }
}

function ConvertTo-FeatureBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    [ordered]@{
        Provider      = 'Feature'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = 'State'
        PreviousState = [ordered]@{
            Exists = if ($Current) { [bool]$Current.Exists } else { $false }
            State  = if ($Current) { $Current.State } else { $null }
            Source = if ($Current) { $Current.Source } else { $null }
        }
        AppliedValue  = $Rule.Value
    }
}

function Set-FeatureState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        $Context
    )
    $null = $Context
    if ($null -eq $Current -or -not $Current.Exists) {
        return @{ Skipped = $true; Reason = "Feature '$($Rule.Target)' not found" }
    }
    $wanted = "$($Rule.Value)".Trim()
    $restartNeeded = $false
    if ($Current.Source -eq 'ServerFeature') {
        $res = $null
        if ($wanted -eq 'Disabled' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Uninstall-WindowsFeature')) {
            $res = Uninstall-WindowsFeature -Name $Rule.Target
        } elseif ($wanted -eq 'Enabled' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Install-WindowsFeature')) {
            $res = Install-WindowsFeature -Name $Rule.Target
        }
        if ($res -and "$($res.RestartNeeded)" -in 'Yes', 'True') { $restartNeeded = $true }
    } else {
        $res = $null
        if ($wanted -eq 'Disabled' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Disable-WindowsOptionalFeature')) {
            $res = Disable-WindowsOptionalFeature -Online -FeatureName $Rule.Target -NoRestart
        } elseif ($wanted -eq 'Enabled' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Enable-WindowsOptionalFeature')) {
            $res = Enable-WindowsOptionalFeature -Online -FeatureName $Rule.Target -NoRestart
        }
        if ($res -and [bool]$res.RestartNeeded) { $restartNeeded = $true }
    }
    return @{ Skipped = $false; RestartNeeded = $restartNeeded }
}

function Restore-FeatureState {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Entry)
    $prev = $Entry.PreviousState
    if (-not $prev.Exists) { return }
    $wasEnabled = ($prev.State -in 'Enabled', 'Installed')
    if ($prev.Source -eq 'ServerFeature') {
        if ($wasEnabled -and $PSCmdlet.ShouldProcess($Entry.Target, 'Restore Install-WindowsFeature')) {
            Install-WindowsFeature -Name $Entry.Target | Out-Null
        } elseif (-not $wasEnabled -and $PSCmdlet.ShouldProcess($Entry.Target, 'Restore Uninstall-WindowsFeature')) {
            Uninstall-WindowsFeature -Name $Entry.Target | Out-Null
        }
    } else {
        if ($wasEnabled -and $PSCmdlet.ShouldProcess($Entry.Target, 'Restore Enable-WindowsOptionalFeature')) {
            Enable-WindowsOptionalFeature -Online -FeatureName $Entry.Target -NoRestart | Out-Null
        } elseif (-not $wasEnabled -and $PSCmdlet.ShouldProcess($Entry.Target, 'Restore Disable-WindowsOptionalFeature')) {
            Disable-WindowsOptionalFeature -Online -FeatureName $Entry.Target -NoRestart | Out-Null
        }
    }
}
