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
                return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $false }
            }
            $mount = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { $env:SystemDrive }
            try {
                $vol = Get-BitLockerVolume -MountPoint $mount -ErrorAction Stop
                if ($null -eq $vol) { return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $false } }
                return [pscustomobject]@{ Available = $true; Value = "$($vol.ProtectionStatus)"; NeedsAdmin = $false }
            } catch {
                $ex = $_.Exception
                if ($ex -is [System.UnauthorizedAccessException] -or $ex.Message -match '(?i)Access denied|Access is denied|elevation|Privilege') {
                    return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $true }
                }
                return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $false }
            }
        }
        'SecureBoot' {
            if (-not (Get-Command 'Confirm-SecureBootUEFI' -ErrorAction SilentlyContinue)) {
                return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $false }
            }
            try {
                $sb = Confirm-SecureBootUEFI
                return [pscustomobject]@{ Available = $true; Value = "$sb"; NeedsAdmin = $false }
            } catch [System.UnauthorizedAccessException] {
                return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $true }
            } catch [System.PlatformNotSupportedException] {
                return [pscustomobject]@{ Available = $false; Value = 'Unsupported'; NeedsAdmin = $false }
            } catch {
                if ($_.Exception.Message -match '(?i)Access is denied|Unauthorized|elevation|Privilege') {
                    return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $true }
                }
                return [pscustomobject]@{ Available = $false; Value = 'Unsupported'; NeedsAdmin = $false }
            }
        }
        'TPM' {
            if (-not (Get-Command 'Get-Tpm' -ErrorAction SilentlyContinue)) {
                return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $false }
            }
            try {
                $tpm = Get-Tpm -ErrorAction Stop
                if ($null -eq $tpm) { return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $false } }
                $prop = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { 'TpmReady' }
                $val = if ($tpm.PSObject.Properties.Name -contains $prop) { "$($tpm.$prop)" } else { $null }
                return [pscustomobject]@{ Available = ($null -ne $val); Value = $val; NeedsAdmin = $false }
            } catch {
                $ex = $_.Exception
                if ($ex -is [System.UnauthorizedAccessException] -or $ex.Message -match '(?i)Access denied|Access is denied|elevation|Privilege') {
                    return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $true }
                }
                return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = $false }
            }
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
