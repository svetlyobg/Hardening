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

# ---------- pure helpers (unit-testable) ----------
function Test-SecurityStateElevationError {
    param(
        $Exception,
        [string]$Category,
        [bool]$IsElevated = $false,
        [switch]$IsTpm
    )
    if ($Category -ieq 'PermissionDenied') { return $true }

    $cur = $Exception
    while ($null -ne $cur) {
        if ($cur -is [System.UnauthorizedAccessException]) { return $true }
        $hr = $cur.HResult
        # 0x80070005 (E_ACCESSDENIED), 0x800702E4 (ERROR_ELEVATION_REQUIRED), 0x80041003 (WBEM_E_ACCESS_DENIED)
        if ($hr -in (-2147024891, -2147024156, -2147217405)) { return $true }
        $msg = "$($cur.Message)"
        if ($msg -match '(?i)Access is denied|Access denied|Unauthorized|requires elevation|elevation|elevated|Privilege|Administrator|sufficient permissions|permission denied|0x80070005|0x800702E4|0x80041003|WBEM_E_ACCESS_DENIED') {
            return $true
        }
        if ($IsTpm) {
            # 0x8028400F (TBS_E_TPM_NOT_FOUND): TPM is genuinely absent, not a permissions issue
            if ($hr -eq -2144845809 -or $msg -match '(?i)cannot be found|not found|not present|no compatible|0x8028400F') {
                return $false
            }
        }
        $cur = $cur.InnerException
    }

    if ($IsTpm -and -not $IsElevated -and $null -ne $Exception) {
        return $true
    }
    return $false
}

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
    $isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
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
                if (Test-SecurityStateElevationError -Exception $_.Exception -Category "$($_.CategoryInfo.Category)" -IsElevated $isElevated) {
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
                if (Test-SecurityStateElevationError -Exception $_.Exception -Category "$($_.CategoryInfo.Category)" -IsElevated $isElevated) {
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
                # Non-elevated Get-Tpm does not throw: it returns the string "Administrator privilege is required..." instead of a TPM object
                if ($null -eq $tpm -or $tpm -is [string]) { return [pscustomobject]@{ Available = $false; Value = $null; NeedsAdmin = (-not $isElevated) } }
                $prop = if ($Rule.Property) { "$($Rule.Property)".Trim() } else { 'TpmReady' }
                $val = if ($tpm.PSObject.Properties.Name -contains $prop) { "$($tpm.$prop)" } else { $null }
                return [pscustomobject]@{ Available = ($null -ne $val); Value = $val; NeedsAdmin = $false }
            } catch {
                if (Test-SecurityStateElevationError -Exception $_.Exception -Category "$($_.CategoryInfo.Category)" -IsElevated $isElevated -IsTpm) {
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
