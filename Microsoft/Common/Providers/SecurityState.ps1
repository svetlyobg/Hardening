<#
.SYNOPSIS
  Audit-only modular provider for platform security state:
  BitLocker, SecureBoot, TPM, VBS, and CredentialGuard.
  SupportsApply = $false (no Set / Restore; always read-only).
#>

function Get-SecurityStateProviderInfo {
    @{
        Name          = 'SecurityState'
        SupportsApply = $false
        OptInOnly     = $false
    }
}

# ---------- pure helper (unit-testable) ----------
function Test-SecurityStateCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current -or -not $Current.Available -or $null -eq $Current.Value) {
        return $false
    }
    $op = if ($Rule.Op) { "$($Rule.Op)".Trim().ToLowerInvariant() } else { 'eq' }
    $cur = "$($Current.Value)".Trim()
    $want = "$($Rule.Value)".Trim()

    switch ($op) {
        'eq' { return ($cur -ieq $want) }
        'ge' { return ([int64]$cur -ge [int64]$want) }
        'le' { return ([int64]$cur -le [int64]$want) }
        default { throw "Unknown SecurityState op '$op'" }
    }
}

# ---------- system access (read-only) ----------
function Get-SecurityStateState {
    param([Parameter(Mandatory)]$Rule)
    switch ("$($Rule.Target)".Trim()) {
        'BitLocker' {
            if (-not (Get-Command 'Get-BitLockerVolume' -ErrorAction SilentlyContinue)) {
                return [pscustomobject]@{ Available = $false; Value = $null }
            }
            $mount = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { $env:SystemDrive }
            $vol = Get-BitLockerVolume -MountPoint $mount -ErrorAction SilentlyContinue
            if ($null -eq $vol) { return [pscustomobject]@{ Available = $false; Value = $null } }
            return [pscustomobject]@{ Available = $true; Value = "$($vol.ProtectionStatus)" }
        }
        'SecureBoot' {
            if (-not (Get-Command 'Confirm-SecureBootUEFI' -ErrorAction SilentlyContinue)) {
                return [pscustomobject]@{ Available = $false; Value = $null }
            }
            try {
                $sb = Confirm-SecureBootUEFI
                return [pscustomobject]@{ Available = $true; Value = "$sb" }
            } catch {
                return [pscustomobject]@{ Available = $false; Value = 'Unsupported' }
            }
        }
        'TPM' {
            if (-not (Get-Command 'Get-Tpm' -ErrorAction SilentlyContinue)) {
                return [pscustomobject]@{ Available = $false; Value = $null }
            }
            $tpm = Get-Tpm -ErrorAction SilentlyContinue
            if ($null -eq $tpm) { return [pscustomobject]@{ Available = $false; Value = $null } }
            $prop = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { 'TpmReady' }
            $val = if ($tpm.PSObject.Properties.Name -contains $prop) { "$($tpm.$prop)" } else { $null }
            return [pscustomobject]@{ Available = ($null -ne $val); Value = $val }
        }
        'VBS' {
            $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
            if ($null -eq $dg) { return [pscustomobject]@{ Available = $false; Value = $null } }
            $status = switch ([int]$dg.VirtualizationBasedSecurityStatus) {
                0 { 'NotEnabled' }
                1 { 'EnabledNotRunning' }
                2 { 'Running' }
                default { "$($dg.VirtualizationBasedSecurityStatus)" }
            }
            return [pscustomobject]@{ Available = $true; Value = $status }
        }
        'CredentialGuard' {
            $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
            if ($null -eq $dg) { return [pscustomobject]@{ Available = $false; Value = $null } }
            $running = @($dg.SecurityServicesRunning) -contains 1
            return [pscustomobject]@{ Available = $true; Value = "$running" }
        }
        default {
            throw "Unknown SecurityState target '$($Rule.Target)'"
        }
    }
}
