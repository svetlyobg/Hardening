<#
.SYNOPSIS
  Audit-only modular provider for custom read-only PowerShell checks.
  SupportsApply = $false (no Set / Restore, ever).
  OptInOnly = $true because it executes PowerShell expressions from the CSV even in Audit mode.
  SECURITY: Script checks MUST be read-only and the rules CSV MUST come from a trusted source.
#>

function Get-ScriptProviderInfo {
    @{
        Name          = 'Script'
        SupportsApply = $false
        OptInOnly     = $true
    }
}

# ---------- pure helper (unit-testable) ----------
function Test-ScriptCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current -or $null -eq $Current.Output) {
        return $false
    }
    $op = if ($Rule.Op) { "$($Rule.Op)".Trim().ToLowerInvariant() } else { 'eq' }
    $cur = "$($Current.Output)".Trim()
    $want = "$($Rule.Value)".Trim()

    switch ($op) {
        'eq'    { return ($cur -ieq $want) }
        'ne'    { return ($cur -ine $want) }
        'match' { return ($cur -match $want) }
        'ge'    { return ([int64]$cur -ge [int64]$want) }
        'le'    { return ([int64]$cur -le [int64]$want) }
        default { throw "Unknown Script op '$op'" }
    }
}

# ---------- system access (read-only audit check) ----------
function Get-ScriptState {
    param([Parameter(Mandatory)]$Rule)
    if ([string]::IsNullOrWhiteSpace($Rule.Property)) {
        return [pscustomobject]@{ Output = $null; Error = 'Empty script check expression' }
    }
    try {
        $sb = [scriptblock]::Create($Rule.Property)
        $out = & $sb
        $text = if ($null -eq $out) { $null } else { (@($out) -join "`n").Trim() }
        return [pscustomobject]@{ Output = $text; Error = $null }
    } catch {
        return [pscustomobject]@{ Output = $null; Error = $_.Exception.Message }
    }
}
