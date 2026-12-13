<#
.SYNOPSIS
  Modular hardening provider for Microsoft Exchange Server (2019 / SE — Mailbox & Edge STIGs).
  Uses the Exchange Management Shell PowerShell snap-in when available, evaluates both
  server-level and per-object (MailboxDatabase, RemoteDomain, OwaVirtualDirectory) settings,
  and supports atomic backup & verified Rollback.
#>

function Get-ExchangeProviderInfo {
    @{
        Name          = 'Exchange'
        SupportsApply = $true
        OptInOnly     = $false
    }
}

# ---------- pure helpers (unit-testable) ----------
function Resolve-ExchangeRuleTarget {
    param([Parameter(Mandatory)][string]$Target)
    $t = $Target.Trim()
    if ($t -imatch '^([A-Za-z0-9]+):(.+)$') {
        return [pscustomobject]@{
            Kind   = $Matches[1].Trim()
            Filter = $Matches[2].Trim()
            IsCollection = $true
        }
    }
    return [pscustomobject]@{
        Kind         = $t
        Filter       = $null
        IsCollection = $false
    }
}

function Test-ExchangeSingleValueCompliant {
    param(
        $ActualValue,
        [bool]$ActualExists,
        [Parameter(Mandatory)][string]$Op,
        [Parameter(Mandatory)][string]$WantedValue
    )
    if (-not $ActualExists -or $null -eq $ActualValue) { return $false }
    $act = "$ActualValue".Trim()
    $want = $WantedValue.Trim()
    switch ($Op.Trim().ToLowerInvariant()) {
        'eq' { return ($act -ieq $want) }
        'ne' { return ($act -ine $want) }
        'contains' {
            $wantTokens = @($want -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $actTokens  = @($act -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            foreach ($wt in $wantTokens) {
                $found = $false
                foreach ($at in $actTokens) { if ($at -ieq $wt) { $found = $true; break } }
                if (-not $found) { return $false }
            }
            return ($wantTokens.Count -gt 0)
        }
        default { throw "Unknown Exchange operator '$Op'" }
    }
}

function Test-ExchangeCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current) { return $false }
    if ($Current.PSObject.Properties.Name -contains 'NeedsAdmin' -and [bool]$Current.NeedsAdmin) { return $false }
    if ($Current.PSObject.Properties.Name -contains 'ShellAvailable' -and -not [bool]$Current.ShellAvailable) { return $false }

    $op = if ($Rule.PSObject.Properties.Name -contains 'Op' -and -not [string]::IsNullOrWhiteSpace("$($Rule.Op)")) {
        "$($Rule.Op)".Trim()
    } else { 'eq' }
    $want = "$($Rule.Value)".Trim()

    if ($Current.PSObject.Properties.Name -contains 'Items' -and $null -ne $Current.Items) {
        $items = @($Current.Items)
        if ($items.Count -eq 0) { return $true }
        foreach ($it in $items) {
            if (-not (Test-ExchangeSingleValueCompliant -ActualValue $it.Value -ActualExists ([bool]$it.Exists) -Op $op -WantedValue $want)) {
                return $false
            }
        }
        return $true
    }

    return (Test-ExchangeSingleValueCompliant -ActualValue $Current.Value -ActualExists ([bool]$Current.Exists) -Op $op -WantedValue $want)
}

function Format-ExchangeCurrentValue {
    param($Current)
    if ($null -eq $Current) { return '' }
    if ($Current.PSObject.Properties.Name -contains 'NeedsAdmin' -and [bool]$Current.NeedsAdmin) { return '' }
    if ($Current.PSObject.Properties.Name -contains 'ShellAvailable' -and -not [bool]$Current.ShellAvailable) { return 'ExchangeShellUnavailable' }

    if ($Current.PSObject.Properties.Name -contains 'Items' -and $null -ne $Current.Items) {
        $items = @($Current.Items | Sort-Object Name)
        if ($items.Count -eq 0) { return 'None' }
        $parts = @(foreach ($it in $items) {
            $v = if (-not $it.Exists -or $null -eq $it.Value -or "$($it.Value)" -eq '') { '<Absent>' } else { "$($it.Value)" }
            "$($it.Name)=$v"
        })
        return ($parts -join '; ')
    }

    if (-not $Current.Exists -or $null -eq $Current.Value -or "$($Current.Value)" -eq '') { return '<Absent>' }
    return "$($Current.Value)"
}

function ConvertTo-ExchangeTypedValue {
    param([string]$Value)
    $s = "$Value".Trim()
    if ($s -ieq 'True')  { return $true }
    if ($s -ieq 'False') { return $false }
    $i = 0
    if ([int]::TryParse($s, [ref]$i)) { return $i }
    return $s
}

# ---------- system access ----------
function Import-ExchangeManagementSnapin {
    if (Get-Command 'Get-ExchangeServer' -ErrorAction SilentlyContinue) { return $true }
    if (Get-Command 'Add-PSSnapin' -ErrorAction SilentlyContinue) {
        foreach ($snap in @('Microsoft.Exchange.Management.PowerShell.SnapIn', 'Microsoft.Exchange.Management.PowerShell.E2010')) {
            try {
                if (Get-PSSnapin -Registered -Name $snap -ErrorAction SilentlyContinue) {
                    Add-PSSnapin -Name $snap -ErrorAction Stop
                    return $true
                }
            } catch {
                continue
            }
        }
    }
    return $false
}

function Get-ExchangeState {
    param([Parameter(Mandatory)]$Rule)
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        return [pscustomobject]@{ Exists = $false; ShellAvailable = $true; Value = $null; NeedsAdmin = $true }
    }
    if (-not (Import-ExchangeManagementSnapin)) {
        return [pscustomobject]@{ Exists = $false; ShellAvailable = $false; Value = $null; NeedsAdmin = $false }
    }

    $parsed = Resolve-ExchangeRuleTarget -Target $Rule.Target
    $prop = $Rule.Property.Trim()
    $serverName = $env:COMPUTERNAME

    try {
        switch ($parsed.Kind) {
            'AdminAuditLogConfig' {
                $obj = Get-AdminAuditLogConfig -ErrorAction Stop
                $val = $obj.$prop
                if ($val -is [System.Collections.IEnumerable] -and -not ($val -is [string])) { $val = (@($val) -join ',') }
                return [pscustomobject]@{ Exists = ($null -ne $val); ShellAvailable = $true; Value = if ($null -ne $val) { "$val" } else { $null }; NeedsAdmin = $false }
            }
            'OrganizationConfig' {
                $obj = Get-OrganizationConfig -ErrorAction Stop
                $val = $obj.$prop
                return [pscustomobject]@{ Exists = ($null -ne $val); ShellAvailable = $true; Value = if ($null -ne $val) { "$val" } else { $null }; NeedsAdmin = $false }
            }
            'ExchangeServer' {
                $obj = Get-ExchangeServer -Identity $serverName -ErrorAction Stop
                $val = $obj.$prop
                return [pscustomobject]@{ Exists = ($null -ne $val); ShellAvailable = $true; Value = if ($null -ne $val) { "$val" } else { $null }; NeedsAdmin = $false }
            }
            'TransportService' {
                $obj = Get-TransportService -Identity $serverName -ErrorAction Stop
                $val = $obj.$prop
                return [pscustomobject]@{ Exists = ($null -ne $val); ShellAvailable = $true; Value = if ($null -ne $val) { "$val" } else { $null }; NeedsAdmin = $false }
            }
            'RpcClientAccess' {
                $obj = Get-RpcClientAccess -Server $serverName -ErrorAction Stop
                $val = $obj.$prop
                return [pscustomobject]@{ Exists = ($null -ne $val); ShellAvailable = $true; Value = if ($null -ne $val) { "$val" } else { $null }; NeedsAdmin = $false }
            }
            'RemoteDomain' {
                $all = @(Get-RemoteDomain -ErrorAction Stop)
                $list = @(foreach ($d in ($all | Sort-Object Name)) {
                    $v = $d.$prop
                    [pscustomobject]@{ Name = "$($d.Name)"; Identity = "$($d.Identity)"; Exists = ($null -ne $v); Value = if ($null -ne $v) { "$v" } else { $null } }
                })
                return [pscustomobject]@{ Exists = ($list.Count -gt 0); ShellAvailable = $true; Items = $list; NeedsAdmin = $false }
            }
            'MailboxDatabase' {
                $all = @(Get-MailboxDatabase -Server $serverName -ErrorAction Stop)
                $list = @(foreach ($db in ($all | Sort-Object Name)) {
                    $v = $db.$prop
                    [pscustomobject]@{ Name = "$($db.Name)"; Identity = "$($db.Identity)"; Exists = ($null -ne $v); Value = if ($null -ne $v) { "$v" } else { $null } }
                })
                return [pscustomobject]@{ Exists = ($list.Count -gt 0); ShellAvailable = $true; Items = $list; NeedsAdmin = $false }
            }
            'OwaVirtualDirectory' {
                $all = @(Get-OwaVirtualDirectory -Server $serverName -ErrorAction Stop)
                $list = @(foreach ($vd in ($all | Sort-Object Name)) {
                    $v = $vd.$prop
                    [pscustomobject]@{ Name = "$($vd.Name)"; Identity = "$($vd.Identity)"; Exists = ($null -ne $v); Value = if ($null -ne $v) { "$v" } else { $null } }
                })
                return [pscustomobject]@{ Exists = ($list.Count -gt 0); ShellAvailable = $true; Items = $list; NeedsAdmin = $false }
            }
            default {
                throw "Unsupported Exchange target '$($Rule.Target)'"
            }
        }
    } catch {
        if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.Message -match '(?i)Access is denied|Unauthorized|elevation') {
            return [pscustomobject]@{ Exists = $false; ShellAvailable = $true; Value = $null; NeedsAdmin = $true }
        }
        throw
    }
}

function ConvertTo-ExchangeBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    $prev = [ordered]@{
        Exists         = if ($Current) { [bool]$Current.Exists } else { $false }
        FormattedValue = Format-ExchangeCurrentValue -Current $Current
    }
    if ($Current -and $Current.PSObject.Properties.Name -contains 'Items' -and $null -ne $Current.Items) {
        $prev.Items = @($Current.Items | ForEach-Object { [ordered]@{ Name = $_.Name; Identity = $_.Identity; Exists = [bool]$_.Exists; Value = $_.Value } })
    } else {
        $prev.Value = if ($Current) { $Current.Value } else { $null }
    }

    [ordered]@{
        Provider      = 'Exchange'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = $Rule.Property
        PreviousState = $prev
        AppliedValue  = $Rule.Value
    }
}

function Set-ExchangeState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        $Context
    )
    $lang = if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('Language')) { "$($Context['Language'])" }
        elseif ($Context.PSObject.Properties.Name -contains 'Language') { "$($Context.Language)" }
        else { 'en' }
    } else { 'en' }

    if ($Current -and $Current.PSObject.Properties.Name -contains 'ShellAvailable' -and -not [bool]$Current.ShellAvailable) {
        $reason = if ($lang -eq 'bg') {
            'Exchange Management Shell snap-in не е наличен в тази PowerShell сесия.'
        } else {
            'Exchange Management Shell snap-in is not available in this PowerShell session.'
        }
        return @{ Skipped = $true; Reason = $reason }
    }

    if (-not $PSCmdlet.ShouldProcess("$($Rule.Target).$($Rule.Property)", "Set Exchange $($Rule.Property) = $($Rule.Value)")) {
        return @{ Skipped = $false }
    }
    if (-not (Import-ExchangeManagementSnapin)) {
        throw 'Exchange Management Shell snap-in is not available.'
    }

    $parsed = Resolve-ExchangeRuleTarget -Target $Rule.Target
    $prop = $Rule.Property.Trim()
    $typedVal = ConvertTo-ExchangeTypedValue -Value $Rule.Value
    $op = if ($Rule.PSObject.Properties.Name -contains 'Op' -and $Rule.Op) { "$($Rule.Op)".Trim() } else { 'eq' }
    $serverName = $env:COMPUTERNAME
    $params = @{ $prop = $typedVal; ErrorAction = 'Stop' }

    switch ($parsed.Kind) {
        'AdminAuditLogConfig' { Set-AdminAuditLogConfig @params }
        'OrganizationConfig'  { Set-OrganizationConfig @params }
        'ExchangeServer'      { Set-ExchangeServer -Identity $serverName @params }
        'TransportService'    { Set-TransportService -Identity $serverName @params }
        'RpcClientAccess'     { Set-RpcClientAccess -Server $serverName @params }
        'RemoteDomain' {
            foreach ($it in @($Current.Items)) {
                if (-not (Test-ExchangeSingleValueCompliant -ActualValue $it.Value -ActualExists ([bool]$it.Exists) -Op $op -WantedValue $Rule.Value)) {
                    Set-RemoteDomain -Identity $it.Identity @params
                }
            }
        }
        'MailboxDatabase' {
            foreach ($it in @($Current.Items)) {
                if (-not (Test-ExchangeSingleValueCompliant -ActualValue $it.Value -ActualExists ([bool]$it.Exists) -Op $op -WantedValue $Rule.Value)) {
                    Set-MailboxDatabase -Identity $it.Identity @params
                }
            }
        }
        'OwaVirtualDirectory' {
            foreach ($it in @($Current.Items)) {
                if (-not (Test-ExchangeSingleValueCompliant -ActualValue $it.Value -ActualExists ([bool]$it.Exists) -Op $op -WantedValue $Rule.Value)) {
                    Set-OwaVirtualDirectory -Identity $it.Identity @params
                }
            }
        }
        default { throw "Unsupported Exchange target '$($Rule.Target)'" }
    }
    return @{ Skipped = $false }
}

function Restore-ExchangeState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Entry,
        $Context
    )
    $null = $Context
    $prev = $Entry.PreviousState
    if ($null -eq $prev) { return }
    if (-not $PSCmdlet.ShouldProcess("$($Entry.Target).$($Entry.Property)", "Restore Exchange previous state ($($prev.FormattedValue))")) {
        return
    }
    if (-not (Import-ExchangeManagementSnapin)) {
        throw 'Exchange Management Shell snap-in is not available.'
    }

    $parsed = Resolve-ExchangeRuleTarget -Target $Entry.Target
    $prop = $Entry.Property.Trim()
    $serverName = $env:COMPUTERNAME

    if ($prev.PSObject.Properties.Name -contains 'Items' -and $null -ne $prev.Items) {
        foreach ($it in @($prev.Items)) {
            if (-not $it.Exists -or $null -eq $it.Value) { continue }
            $p = @{ $prop = (ConvertTo-ExchangeTypedValue -Value "$($it.Value)"); ErrorAction = 'Stop' }
            switch ($parsed.Kind) {
                'RemoteDomain'        { Set-RemoteDomain -Identity $it.Identity @p }
                'MailboxDatabase'     { Set-MailboxDatabase -Identity $it.Identity @p }
                'OwaVirtualDirectory' { Set-OwaVirtualDirectory -Identity $it.Identity @p }
            }
        }
        return
    }

    if (-not $prev.Exists -or $null -eq $prev.Value) { return }
    $params = @{ $prop = (ConvertTo-ExchangeTypedValue -Value "$($prev.Value)"); ErrorAction = 'Stop' }
    switch ($parsed.Kind) {
        'AdminAuditLogConfig' { Set-AdminAuditLogConfig @params }
        'OrganizationConfig'  { Set-OrganizationConfig @params }
        'ExchangeServer'      { Set-ExchangeServer -Identity $serverName @params }
        'TransportService'    { Set-TransportService -Identity $serverName @params }
        'RpcClientAccess'     { Set-RpcClientAccess -Server $serverName @params }
    }
}
