<#
.SYNOPSIS
  Modular hardening provider for Microsoft Defender Antivirus preferences, ASR rules (by GUID),
  and Tamper Protection (read-only check).
#>

function Get-DefenderProviderInfo {
    @{
        Name          = 'Defender'
        SupportsApply = $true
        OptInOnly     = $false
    }
}

# ---------- pure helpers (unit-testable) ----------
function ConvertTo-AsrActionName {
    param($Action)
    switch ("$Action".Trim()) {
        '0'        { 'Disabled' }
        '1'        { 'Block' }
        '2'        { 'Audit' }
        '6'        { 'Warn' }
        'Disabled' { 'Disabled' }
        'Block'    { 'Block' }
        'Audit'    { 'Audit' }
        'Warn'     { 'Warn' }
        default    { "$Action" }
    }
}

function ConvertFrom-AsrActionName {
    param([string]$Name)
    switch ($Name.Trim().ToLowerInvariant()) {
        'disabled' { 0 }
        '0'        { 0 }
        'block'    { 1 }
        '1'        { 1 }
        'audit'    { 2 }
        '2'        { 2 }
        'warn'     { 6 }
        '6'        { 6 }
        default    { throw "Unknown ASR action '$Name' (expected Disabled, Block, Audit, or Warn)" }
    }
}

function Test-DefenderCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current) { return $false }

    if ($Rule.Target -ieq 'ASR') {
        $wantName = ConvertTo-AsrActionName $Rule.Value
        $curName = if ($Current.Exists) { ConvertTo-AsrActionName $Current.Action } else { 'Disabled' }
        return ($curName -ieq $wantName)
    }

    if (-not $Current.Exists -or $null -eq $Current.Value) { return $false }
    return ("$($Current.Value)".Trim() -ieq "$($Rule.Value)".Trim())
}

# ---------- system access ----------
function Get-DefenderState {
    param([Parameter(Mandatory)]$Rule)
    if ($Rule.Target -ieq 'MpComputerStatus' -or $Rule.Property -ieq 'IsTamperProtected') {
        $status = Get-MpComputerStatus -ErrorAction SilentlyContinue
        if ($null -eq $status) { return [pscustomobject]@{ Exists = $false; Value = $null; ReadOnly = $true } }
        $prop = "$($Rule.Property)".Trim()
        return [pscustomobject]@{
            Exists   = ($status.PSObject.Properties.Name -contains $prop)
            Value    = if ($status.PSObject.Properties.Name -contains $prop) { "$($status.$prop)" } else { $null }
            ReadOnly = $true
        }
    }

    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    if ($null -eq $pref) {
        return [pscustomobject]@{ Exists = $false; Value = $null; Action = 'Disabled' }
    }

    if ($Rule.Target -ieq 'ASR') {
        $guid = "$($Rule.Property)".Trim().ToUpperInvariant()
        $ids = @($pref.AttackSurfaceReductionRules_Ids)
        $actions = @($pref.AttackSurfaceReductionRules_Actions)
        for ($i = 0; $i -lt $ids.Count; $i++) {
            if ("$($ids[$i])".ToUpperInvariant() -eq $guid) {
                $act = if ($i -lt $actions.Count) { ConvertTo-AsrActionName $actions[$i] } else { 'Disabled' }
                return [pscustomobject]@{ Exists = $true; Action = $act }
            }
        }
        return [pscustomobject]@{ Exists = $false; Action = 'Disabled' }
    }

    $prop = "$($Rule.Property)".Trim()
    if ($pref.PSObject.Properties.Name -notcontains $prop) {
        return [pscustomobject]@{ Exists = $false; Value = $null }
    }
    [pscustomobject]@{
        Exists = $true
        Value  = "$($pref.$prop)"
    }
}

function ConvertTo-DefenderBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($Rule.Target -ieq 'ASR') {
        return [ordered]@{
            Provider      = 'Defender'
            Id            = $Rule.Id
            Target        = 'ASR'
            Property      = $Rule.Property
            PreviousState = [ordered]@{
                Exists = if ($Current) { [bool]$Current.Exists } else { $false }
                Action = if ($Current) { $Current.Action } else { 'Disabled' }
            }
            AppliedValue  = $Rule.Value
        }
    }
    [ordered]@{
        Provider      = 'Defender'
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

function Set-DefenderState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        $Context
    )
    $null = $Current
    $lang = if ($Context -and $Context.Language) { $Context.Language } else { 'en' }
    if ($Rule.Target -ieq 'MpComputerStatus' -or $Rule.Property -ieq 'IsTamperProtected') {
        $reason = if ($lang -eq 'bg') {
            "Пропуснато: $($Rule.Property) е само за проверка (Tamper Protection се управлява интерактивно или през Intune/MDE)."
        } else {
            "Skipped: $($Rule.Property) is audit-only (Tamper Protection is managed interactively or via Intune/MDE)."
        }
        Write-Warning $reason
        return @{ Skipped = $true; Reason = $reason }
    }

    if ($Rule.Target -ieq 'ASR') {
        $guid = "$($Rule.Property)".Trim()
        $actionCode = ConvertFrom-AsrActionName $Rule.Value
        if ($PSCmdlet.ShouldProcess("ASR $guid", "Set ASR action=$($Rule.Value) ($actionCode)")) {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $guid -AttackSurfaceReductionRules_Actions $actionCode
        }
        return @{ Skipped = $false }
    }

    $prop = "$($Rule.Property)".Trim()
    $val = $Rule.Value
    if ($val -ieq 'True') { $val = $true }
    elseif ($val -ieq 'False') { $val = $false }
    elseif ($val -match '^\d+$') { $val = [int]$val }

    $splat = @{ $prop = $val }
    if ($PSCmdlet.ShouldProcess("MpPreference.$prop", "Set-MpPreference $prop=$val")) {
        Set-MpPreference @splat
    }
    return @{ Skipped = $false }
}

function Restore-DefenderState {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Entry)
    $prev = $Entry.PreviousState
    if ($Entry.Target -ieq 'ASR') {
        $guid = "$($Entry.Property)".Trim()
        if (-not $prev.Exists) {
            if ($PSCmdlet.ShouldProcess("ASR $guid", 'Remove ASR rule')) {
                Remove-MpPreference -AttackSurfaceReductionRules_Ids $guid
            }
        } else {
            $actionCode = ConvertFrom-AsrActionName $prev.Action
            if ($PSCmdlet.ShouldProcess("ASR $guid", "Restore ASR action=$($prev.Action)")) {
                Add-MpPreference -AttackSurfaceReductionRules_Ids $guid -AttackSurfaceReductionRules_Actions $actionCode
            }
        }
        return
    }
    if (-not $prev.Exists -or $null -eq $prev.Value) { return }
    $prop = "$($Entry.Property)".Trim()
    $val = $prev.Value
    if ($val -ieq 'True') { $val = $true }
    elseif ($val -ieq 'False') { $val = $false }
    elseif ($val -match '^\d+$') { $val = [int]$val }

    $splat = @{ $prop = $val }
    if ($PSCmdlet.ShouldProcess("MpPreference.$prop", "Restore $prop=$val")) {
        Set-MpPreference @splat
    }
}
