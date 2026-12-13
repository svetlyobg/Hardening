<#
.SYNOPSIS
  Modular hardening provider for Oracle MySQL Server 8.0+ on Windows (DISA MySQL 8.0 STIG).
  Reads and updates [mysqld] (and other sections) in my.ini discovered from the MySQL
  Windows service ImagePath (--defaults-file=...) or standard ProgramData/ProgramFiles
  locations, creates an atomic backup before editing, and supports verified Rollback.
  Also supports audit-only ACL checks (PathAcl:Config, PathAcl:DataDir).
#>

function Get-MySQLProviderInfo {
    @{
        Name          = 'MySQL'
        SupportsApply = $true
        OptInOnly     = $false
    }
}

# ---------- pure helpers (unit-testable) ----------
function ConvertTo-MySqlCanonicalKey {
    param([Parameter(Mandatory)][string]$Key)
    return ($Key.Trim() -replace '-', '_').ToLowerInvariant()
}

function Resolve-MySqlConfigPathFromImagePath {
    param([string]$ImagePath)
    if ([string]::IsNullOrWhiteSpace($ImagePath)) { return $null }
    if ($ImagePath -match '--defaults-file="([^"]+)"') {
        return $Matches[1].Trim()
    }
    if ($ImagePath -match "--defaults-file='([^']+)'") {
        return $Matches[1].Trim()
    }
    if ($ImagePath -match '--defaults-file=([^\s"]+)') {
        return $Matches[1].Trim()
    }
    return $null
}

function Get-MySqlIniSectionValue {
    param(
        [string[]]$Lines = @(),
        [string]$Section = 'mysqld',
        [Parameter(Mandatory)][string]$Key
    )
    $targetSection = $Section.Trim().ToLowerInvariant()
    $targetKey = ConvertTo-MySqlCanonicalKey -Key $Key
    $inSection = $false
    $found = $false
    $foundValue = $null
    $foundRawKey = $null
    $foundLine = -1

    for ($i = 0; $i -lt $Lines.Count; $i++) {
        $line = $Lines[$i]
        if ($null -eq $line) { continue }
        $trimmed = $line.Trim()
        if ($trimmed -eq '' -or $trimmed.StartsWith('#') -or $trimmed.StartsWith(';')) {
            continue
        }
        if ($trimmed -match '^\[([^\]]+)\]\s*(?:[#;].*)?$') {
            $secName = $Matches[1].Trim().ToLowerInvariant()
            $inSection = ($secName -eq $targetSection)
            continue
        }
        if (-not $inSection) { continue }

        if ($trimmed -match '^([^=\s#;]+)\s*=\s*(.*)$') {
            $rawKey = $Matches[1].Trim()
            $rawVal = $Matches[2].Trim()
            # Strip inline comments only if unquoted
            if ($rawVal -match '^"([^"]*)"(?:\s*[#;].*)?$') {
                $rawVal = $Matches[1]
            } elseif ($rawVal -match "^'([^']*)'(?:\s*[#;].*)?$") {
                $rawVal = $Matches[1]
            } else {
                $rawVal = ($rawVal -replace '\s+[#;].*$', '').Trim()
            }
            if ((ConvertTo-MySqlCanonicalKey -Key $rawKey) -eq $targetKey) {
                $found = $true
                $foundValue = $rawVal
                $foundRawKey = $rawKey
                $foundLine = $i
            }
        } elseif ($trimmed -match '^([^=\s#;]+)\s*(?:[#;].*)?$') {
            # Bare flag option (e.g. skip-symbolic-links or loose-...)
            $rawKey = $Matches[1].Trim()
            if ((ConvertTo-MySqlCanonicalKey -Key $rawKey) -eq $targetKey) {
                $found = $true
                $foundValue = 'ON'
                $foundRawKey = $rawKey
                $foundLine = $i
            }
        }
    }

    return [pscustomobject]@{
        Exists    = $found
        Value     = $foundValue
        RawKey    = $foundRawKey
        LineIndex = $foundLine
    }
}

function ConvertTo-UpdatedMySqlIniContent {
    param(
        [string[]]$Lines = @(),
        [string]$Section = 'mysqld',
        [Parameter(Mandatory)][string]$Key,
        [string]$Value,
        [switch]$Remove
    )
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($l in @($Lines)) { $list.Add($l) }

    $targetSection = $Section.Trim().ToLowerInvariant()
    $targetKey = ConvertTo-MySqlCanonicalKey -Key $Key
    $sectionHeaderIdx = -1
    $sectionEndIdx = -1
    $inSection = $false
    $matchingIndices = [System.Collections.Generic.List[int]]::new()

    for ($i = 0; $i -lt $list.Count; $i++) {
        $trimmed = if ($null -ne $list[$i]) { $list[$i].Trim() } else { '' }
        if ($trimmed -match '^\[([^\]]+)\]\s*(?:[#;].*)?$') {
            if ($inSection -and $sectionEndIdx -lt 0) {
                $sectionEndIdx = $i
            }
            $secName = $Matches[1].Trim().ToLowerInvariant()
            $inSection = ($secName -eq $targetSection)
            if ($inSection -and $sectionHeaderIdx -lt 0) {
                $sectionHeaderIdx = $i
            }
            continue
        }
        if (-not $inSection) { continue }
        if ($trimmed -eq '' -or $trimmed.StartsWith('#') -or $trimmed.StartsWith(';')) { continue }

        $rawKey = $null
        if ($trimmed -match '^([^=\s#;]+)\s*=') {
            $rawKey = $Matches[1].Trim()
        } elseif ($trimmed -match '^([^=\s#;]+)\s*(?:[#;].*)?$') {
            $rawKey = $Matches[1].Trim()
        }
        if ($null -ne $rawKey -and (ConvertTo-MySqlCanonicalKey -Key $rawKey) -eq $targetKey) {
            $matchingIndices.Add($i)
        }
    }

    if ($Remove) {
        for ($j = $matchingIndices.Count - 1; $j -ge 0; $j--) {
            $list.RemoveAt($matchingIndices[$j])
        }
        return $list.ToArray()
    }

    $formattedLine = "$Key=$Value"
    if ($matchingIndices.Count -gt 0) {
        # Replace the last occurrence (which MySQL honors) and remove any earlier duplicates
        $lastIdx = $matchingIndices[$matchingIndices.Count - 1]
        $list[$lastIdx] = $formattedLine
        for ($j = $matchingIndices.Count - 2; $j -ge 0; $j--) {
            $list.RemoveAt($matchingIndices[$j])
        }
        return $list.ToArray()
    }

    if ($sectionHeaderIdx -ge 0) {
        $insertAt = if ($sectionEndIdx -ge 0) { $sectionEndIdx } else { $list.Count }
        # Insert before trailing blank lines of the section for cleanliness
        while ($insertAt -gt ($sectionHeaderIdx + 1) -and [string]::IsNullOrWhiteSpace($list[$insertAt - 1])) {
            $insertAt--
        }
        $list.Insert($insertAt, $formattedLine)
        return $list.ToArray()
    }

    if ($list.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($list[$list.Count - 1])) {
        $list.Add('')
    }
    $list.Add("[$Section]")
    $list.Add($formattedLine)
    return $list.ToArray()
}

function Resolve-MySqlApplyValue {
    param(
        [Parameter(Mandatory)][string]$Op,
        [Parameter(Mandatory)][string]$WantedValue
    )
    $w = $WantedValue.Trim()
    switch ($Op.Trim().ToLowerInvariant()) {
        'in' {
            $tokens = @($w -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            if ($tokens.Count -gt 0) { return $tokens[0] }
            return $w
        }
        'between' {
            if ($w -match '^(-?\d+)\.\.(-?\d+)$') {
                return $Matches[2]
            }
            return $w
        }
        default { return $w }
    }
}

function Test-MySqlValueCompliant {
    param(
        $ActualValue,
        [bool]$ActualExists,
        [Parameter(Mandatory)][string]$Op,
        [Parameter(Mandatory)][string]$WantedValue
    )
    $opNorm = $Op.Trim().ToLowerInvariant()
    if ($opNorm -eq 'absent') {
        return (-not $ActualExists)
    }
    if (-not $ActualExists -or $null -eq $ActualValue) { return $false }

    $act = "$ActualValue".Trim()
    $want = $WantedValue.Trim()

    switch ($opNorm) {
        'eq' { return ($act -ieq $want) }
        'ne' { return ($act -ine $want) }
        'notempty' { return (-not [string]::IsNullOrWhiteSpace($act)) }
        'in' {
            $allowed = @($want -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            foreach ($a in $allowed) {
                if ($act -ieq $a) { return $true }
            }
            return $false
        }
        'contains' {
            $wantTokens = @($want -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            foreach ($wt in $wantTokens) {
                if ($act -notmatch [regex]::Escape($wt)) { return $false }
            }
            return ($wantTokens.Count -gt 0)
        }
        'ge' {
            $aNum = 0.0; $wNum = 0.0
            if ([double]::TryParse($act, [ref]$aNum) -and [double]::TryParse($want, [ref]$wNum)) {
                return ($aNum -ge $wNum)
            }
            return $false
        }
        'le' {
            $aNum = 0.0; $wNum = 0.0
            if ([double]::TryParse($act, [ref]$aNum) -and [double]::TryParse($want, [ref]$wNum)) {
                return ($aNum -le $wNum)
            }
            return $false
        }
        'between' {
            if ($want -match '^(-?\d+(?:\.\d+)?)\.\.(-?\d+(?:\.\d+)?)$') {
                $min = [double]$Matches[1]
                $max = [double]$Matches[2]
                $aNum = 0.0
                if ([double]::TryParse($act, [ref]$aNum)) {
                    return ($aNum -ge $min -and $aNum -le $max)
                }
            }
            return $false
        }
        default { throw "Unknown MySQL operator '$Op'" }
    }
}

function Test-MySQLCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current) { return $false }
    if ($Current.PSObject.Properties.Name -contains 'NeedsAdmin' -and [bool]$Current.NeedsAdmin) { return $false }
    if ($Current.PSObject.Properties.Name -contains 'ConfigFound' -and -not [bool]$Current.ConfigFound) { return $false }

    $op = if ($Rule.PSObject.Properties.Name -contains 'Op' -and -not [string]::IsNullOrWhiteSpace("$($Rule.Op)")) {
        "$($Rule.Op)".Trim()
    } else { 'eq' }
    $want = "$($Rule.Value)".Trim()

    return (Test-MySqlValueCompliant -ActualValue $Current.Value -ActualExists ([bool]$Current.Exists) -Op $op -WantedValue $want)
}

function Format-MySQLCurrentValue {
    param($Current)
    if ($null -eq $Current) { return '' }
    if ($Current.PSObject.Properties.Name -contains 'NeedsAdmin' -and [bool]$Current.NeedsAdmin) { return '' }
    if ($Current.PSObject.Properties.Name -contains 'ConfigFound' -and -not [bool]$Current.ConfigFound) { return 'MySqlConfigNotFound' }
    if (-not $Current.Exists -or $null -eq $Current.Value -or "$($Current.Value)" -eq '') { return '<Absent>' }
    return "$($Current.Value)"
}

# ---------- system access ----------
function Find-MySqlConfigPath {
    param([string]$OverridePath)
    if (-not [string]::IsNullOrWhiteSpace($OverridePath)) {
        if (Test-Path -LiteralPath $OverridePath) { return $OverridePath }
        return $null
    }

    # 1. Inspect MySQL Windows service ImagePath for --defaults-file=...
    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    if (Test-Path -LiteralPath $svcRoot -ErrorAction SilentlyContinue) {
        foreach ($svcName in @('MySQL', 'MySQL80', 'MySQL84', 'MySQL90', 'MySQL57')) {
            $svcKey = Join-Path $svcRoot $svcName
            if (Test-Path -LiteralPath $svcKey -ErrorAction SilentlyContinue) {
                $props = Get-ItemProperty -LiteralPath $svcKey -Name 'ImagePath' -ErrorAction SilentlyContinue
                if ($null -ne $props -and -not [string]::IsNullOrWhiteSpace([string]$props.ImagePath)) {
                    $cfg = Resolve-MySqlConfigPathFromImagePath -ImagePath ([string]$props.ImagePath)
                    if (-not [string]::IsNullOrWhiteSpace($cfg) -and (Test-Path -LiteralPath $cfg -ErrorAction SilentlyContinue)) {
                        return $cfg
                    }
                }
            }
        }
    }

    # 2. Fallback to standard Windows MySQL config locations
    $progData = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
    $progFiles = if ($env:ProgramFiles) { $env:ProgramFiles } else { 'C:\Program Files' }
    $candidates = @(
        (Join-Path $progData 'MySQL\MySQL Server 8.0\my.ini'),
        (Join-Path $progData 'MySQL\MySQL Server 8.4\my.ini'),
        (Join-Path $progData 'MySQL\MySQL Server 9.0\my.ini'),
        (Join-Path $progFiles 'MySQL\MySQL Server 8.0\my.ini'),
        (Join-Path $progFiles 'MySQL\MySQL Server 8.4\my.ini')
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -ErrorAction SilentlyContinue) { return $c }
    }
    return $null
}

function Test-MySqlPathAclRestricted {
    param([Parameter(Mandatory)][string]$LiteralPath)
    if (-not (Test-Path -LiteralPath $LiteralPath)) {
        return [pscustomobject]@{ Exists = $false; Value = 'PathNotFound' }
    }
    $acl = Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop
    $untrusted = @('BUILTIN\Users', 'Users', 'Everyone', 'NT AUTHORITY\Authenticated Users', 'Authenticated Users')
    foreach ($ace in @($acl.Access)) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        $id = $ace.IdentityReference.Value
        foreach ($u in $untrusted) {
            if ($id -ieq $u) {
                return [pscustomobject]@{ Exists = $true; Value = "Unrestricted ($id)" }
            }
        }
    }
    return [pscustomobject]@{ Exists = $true; Value = 'Restricted' }
}

function Get-MySQLState {
    param(
        [Parameter(Mandatory)]$Rule,
        [string]$ConfigPathOverride
    )
    $cfgPath = Find-MySqlConfigPath -OverridePath $ConfigPathOverride
    if ([string]::IsNullOrWhiteSpace($cfgPath)) {
        return [pscustomobject]@{
            Exists      = $false
            ConfigFound = $false
            ConfigPath  = $null
            Value       = $null
            RawKey      = $null
            NeedsAdmin  = $false
        }
    }

    $target = "$($Rule.Target)".Trim()
    try {
        if ($target -ieq 'PathAcl:Config') {
            $aclRes = Test-MySqlPathAclRestricted -LiteralPath $cfgPath
            return [pscustomobject]@{
                Exists      = $aclRes.Exists
                ConfigFound = $true
                ConfigPath  = $cfgPath
                Value       = $aclRes.Value
                RawKey      = $null
                NeedsAdmin  = $false
            }
        }
        if ($target -ieq 'PathAcl:DataDir') {
            $lines = @(Get-Content -LiteralPath $cfgPath -ErrorAction Stop)
            $dd = Get-MySqlIniSectionValue -Lines $lines -Section 'mysqld' -Key 'datadir'
            if (-not $dd.Exists -or [string]::IsNullOrWhiteSpace($dd.Value)) {
                return [pscustomobject]@{ Exists = $false; ConfigFound = $true; ConfigPath = $cfgPath; Value = 'DataDirNotConfigured'; RawKey = $null; NeedsAdmin = $false }
            }
            $aclRes = Test-MySqlPathAclRestricted -LiteralPath $dd.Value
            return [pscustomobject]@{
                Exists      = $aclRes.Exists
                ConfigFound = $true
                ConfigPath  = $cfgPath
                Value       = $aclRes.Value
                RawKey      = $null
                NeedsAdmin  = $false
            }
        }

        $lines = @(Get-Content -LiteralPath $cfgPath -ErrorAction Stop)
        $res = Get-MySqlIniSectionValue -Lines $lines -Section $target -Key $Rule.Property
        return [pscustomobject]@{
            Exists      = $res.Exists
            ConfigFound = $true
            ConfigPath  = $cfgPath
            Value       = $res.Value
            RawKey      = $res.RawKey
            NeedsAdmin  = $false
        }
    } catch {
        if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.Message -match '(?i)Access.*denied|Unauthorized') {
            return [pscustomobject]@{
                Exists      = $false
                ConfigFound = $true
                ConfigPath  = $cfgPath
                Value       = $null
                RawKey      = $null
                NeedsAdmin  = $true
            }
        }
        throw
    }
}

function ConvertTo-MySQLBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    $prev = [ordered]@{
        Exists         = if ($Current) { [bool]$Current.Exists } else { $false }
        ConfigPath     = if ($Current) { $Current.ConfigPath } else { $null }
        RawKey         = if ($Current) { $Current.RawKey } else { $null }
        Value          = if ($Current) { $Current.Value } else { $null }
        FormattedValue = Format-MySQLCurrentValue -Current $Current
    }

    [ordered]@{
        Provider      = 'MySQL'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = $Rule.Property
        PreviousState = $prev
        AppliedValue  = $Rule.Value
    }
}

function Set-MySQLState {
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

    $target = "$($Rule.Target)".Trim()
    if ($target -imatch '^PathAcl:') {
        $reason = if ($lang -eq 'bg') {
            'Проверката за права на файловата система (PathAcl) е само за одит (не променя ACL автоматично).'
        } else {
            'Filesystem ACL check (PathAcl) is audit-only (does not auto-modify ACLs).'
        }
        return @{ Skipped = $true; Reason = $reason }
    }

    if ($Current -and $Current.PSObject.Properties.Name -contains 'ConfigFound' -and -not [bool]$Current.ConfigFound) {
        $reason = if ($lang -eq 'bg') {
            'Конфигурационният файл my.ini на MySQL не е намерен на тази машина.'
        } else {
            'MySQL configuration file (my.ini) was not found on this machine.'
        }
        return @{ Skipped = $true; Reason = $reason }
    }

    $cfgPath = if ($Current -and -not [string]::IsNullOrWhiteSpace($Current.ConfigPath)) {
        $Current.ConfigPath
    } else {
        Find-MySqlConfigPath
    }
    if ([string]::IsNullOrWhiteSpace($cfgPath) -or -not (Test-Path -LiteralPath $cfgPath)) {
        $reason = if ($lang -eq 'bg') {
            'Конфигурационният файл my.ini на MySQL не е намерен.'
        } else {
            'MySQL configuration file (my.ini) was not found.'
        }
        return @{ Skipped = $true; Reason = $reason }
    }

    $op = if ($Rule.PSObject.Properties.Name -contains 'Op' -and -not [string]::IsNullOrWhiteSpace("$($Rule.Op)")) {
        "$($Rule.Op)".Trim()
    } else { 'eq' }
    $applyVal = Resolve-MySqlApplyValue -Op $op -WantedValue "$($Rule.Value)"
    $removeKey = ($op -ieq 'absent')
    $actionDesc = if ($removeKey) {
        "Remove [$target] $($Rule.Property) from $cfgPath"
    } else {
        "Set [$target] $($Rule.Property)=$applyVal in $cfgPath"
    }

    if (-not $PSCmdlet.ShouldProcess($cfgPath, $actionDesc)) {
        return @{ Skipped = $false }
    }

    # Create a one-time atomic backup of my.ini in BackupDir (if provided in Context) or alongside my.ini
    $backupDir = if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('BackupDir')) { $Context['BackupDir'] }
        elseif ($Context.PSObject.Properties.Name -contains 'BackupDir') { $Context.BackupDir }
        else { $null }
    } else { $null }

    if (-not [string]::IsNullOrWhiteSpace($backupDir) -and (Test-Path -LiteralPath $backupDir)) {
        $bakFile = Join-Path $backupDir 'my.ini.bak'
        if (-not (Test-Path -LiteralPath $bakFile)) {
            Copy-Item -LiteralPath $cfgPath -Destination $bakFile -Force -ErrorAction Stop
        }
    }

    $lines = @(Get-Content -LiteralPath $cfgPath -ErrorAction Stop)
    $updated = if ($removeKey) {
        ConvertTo-UpdatedMySqlIniContent -Lines $lines -Section $target -Key $Rule.Property -Remove
    } else {
        ConvertTo-UpdatedMySqlIniContent -Lines $lines -Section $target -Key $Rule.Property -Value $applyVal
    }
    $tmpPath = "$cfgPath.hardening.tmp"
    [IO.File]::WriteAllLines($tmpPath, $updated, [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmpPath -Destination $cfgPath -Force -ErrorAction Stop

    return @{ Skipped = $false }
}

function Restore-MySQLState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Entry,
        $Context
    )
    $null = $Context
    $prev = $Entry.PreviousState
    if ($null -eq $prev) { return }
    $target = "$($Entry.Target)".Trim()
    if ($target -imatch '^PathAcl:') { return }

    $cfgPath = $prev.ConfigPath
    if ([string]::IsNullOrWhiteSpace($cfgPath)) { $cfgPath = Find-MySqlConfigPath }
    if ([string]::IsNullOrWhiteSpace($cfgPath) -or -not (Test-Path -LiteralPath $cfgPath)) { return }

    if (-not $PSCmdlet.ShouldProcess($cfgPath, "Restore MySQL [$target] $($Entry.Property) ($($prev.FormattedValue))")) {
        return
    }

    $lines = @(Get-Content -LiteralPath $cfgPath -ErrorAction Stop)
    $restoreKey = if (-not [string]::IsNullOrWhiteSpace($prev.RawKey)) { $prev.RawKey } else { $Entry.Property }
    $updated = if (-not [bool]$prev.Exists -or $null -eq $prev.Value) {
        ConvertTo-UpdatedMySqlIniContent -Lines $lines -Section $target -Key $restoreKey -Remove
    } else {
        ConvertTo-UpdatedMySqlIniContent -Lines $lines -Section $target -Key $restoreKey -Value "$($prev.Value)"
    }
    $tmpPath = "$cfgPath.hardening.tmp"
    [IO.File]::WriteAllLines($tmpPath, $updated, [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmpPath -Destination $cfgPath -Force -ErrorAction Stop
}
