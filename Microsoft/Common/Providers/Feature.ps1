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

# ---------- system access ----------
function Get-FeatureState {
    param([Parameter(Mandatory)]$Rule)
    if (Get-Command 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue) {
        $feat = Get-WindowsOptionalFeature -Online -FeatureName $Rule.Target -ErrorAction SilentlyContinue
        if ($feat) {
            return [pscustomobject]@{
                Exists = $true
                State  = "$($feat.State)"
                Source = 'OptionalFeature'
            }
        }
    }
    if (Get-Command 'Get-WindowsFeature' -ErrorAction SilentlyContinue) {
        $sf = Get-WindowsFeature -Name $Rule.Target -ErrorAction SilentlyContinue
        if ($sf) {
            return [pscustomobject]@{
                Exists = $true
                State  = "$($sf.InstallState)"
                Source = 'ServerFeature'
            }
        }
    }
    [pscustomobject]@{ Exists = $false; State = $null; Source = $null }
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
    if ($Current.Source -eq 'ServerFeature') {
        if ($wanted -eq 'Disabled' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Uninstall-WindowsFeature')) {
            Uninstall-WindowsFeature -Name $Rule.Target | Out-Null
        } elseif ($wanted -eq 'Enabled' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Install-WindowsFeature')) {
            Install-WindowsFeature -Name $Rule.Target | Out-Null
        }
    } else {
        if ($wanted -eq 'Disabled' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Disable-WindowsOptionalFeature')) {
            Disable-WindowsOptionalFeature -Online -FeatureName $Rule.Target -NoRestart | Out-Null
        } elseif ($wanted -eq 'Enabled' -and $PSCmdlet.ShouldProcess($Rule.Target, 'Enable-WindowsOptionalFeature')) {
            Enable-WindowsOptionalFeature -Online -FeatureName $Rule.Target -NoRestart | Out-Null
        }
    }
    return @{ Skipped = $false }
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
