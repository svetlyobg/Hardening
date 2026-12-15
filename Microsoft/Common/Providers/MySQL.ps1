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

function ConvertFrom-MySqlIniByteArray {
    # Decodes my.ini bytes and remembers how they were encoded, so a write can reproduce the
    # file byte for byte. MySQL Configurator writes UTF-8 without a BOM; Get-Content in Windows
    # PowerShell 5.1 would read that as ANSI and every rewrite would grow each non-ASCII char.
    param([byte[]]$Bytes = @())
    if ($null -eq $Bytes) { $Bytes = [byte[]]@() }
    $encoding = $null
    $skip = 0
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
        $encoding = [System.Text.UTF8Encoding]::new($true); $skip = 3
    } elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
        $encoding = [System.Text.UnicodeEncoding]::new($false, $true); $skip = 2
    } elseif ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) {
        $encoding = [System.Text.UnicodeEncoding]::new($true, $true); $skip = 2
    } else {
        try {
            $null = [System.Text.UTF8Encoding]::new($false, $true).GetString($Bytes)
            $encoding = [System.Text.UTF8Encoding]::new($false)
        } catch {
            # Not valid UTF-8: a legacy ANSI file. Latin-1 maps every byte to one char and back.
            try {
                $encoding = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage)
            } catch {
                $encoding = [System.Text.Encoding]::GetEncoding(28591)
            }
        }
    }
    $text = $encoding.GetString($Bytes, $skip, $Bytes.Length - $skip)
    $newLine = if ($text.Contains("`r`n")) { "`r`n" } elseif ($text.Contains("`n")) { "`n" } else { "`r`n" }
    $trailing = ($text.Length -gt 0 -and ($text.EndsWith("`n") -or $text.EndsWith("`r")))
    $lines = @()
    if ($text.Length -gt 0) {
        $lines = @($text -split "`r`n|`n|`r")
        if ($trailing) { $lines = @($lines[0..($lines.Count - 2)]) }
    }
    return [pscustomobject]@{
        Lines           = [string[]]$lines
        Encoding        = $encoding
        HasBom          = ($skip -gt 0)
        NewLine         = $newLine
        TrailingNewLine = $trailing
    }
}

function ConvertTo-MySqlIniByteArray {
    param(
        [string[]]$Lines = @(),
        [Parameter(Mandatory)]$Format
    )
    $text = (@($Lines) -join $Format.NewLine)
    if (@($Lines).Count -gt 0 -and ($Format.TrailingNewLine -or $null -eq $Format.TrailingNewLine)) {
        $text += $Format.NewLine
    }
    $body = $Format.Encoding.GetBytes($text)
    if (-not $Format.HasBom) { return [byte[]]$body }
    $pre = $Format.Encoding.GetPreamble()
    $out = New-Object byte[] ($pre.Length + $body.Length)
    [Array]::Copy($pre, 0, $out, 0, $pre.Length)
    [Array]::Copy($body, 0, $out, $pre.Length, $body.Length)
    return [byte[]]$out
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

function ConvertFrom-MySqlVersionOutput {
    # Parses `mysqld --version`, e.g.
    #   ...\mysqld.exe  Ver 8.4.9 for Win64 on x86_64 (MySQL Community Server - GPL)
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text) -or $Text -notmatch '\bVer\s+(\d+\.\d+(?:\.\d+)?)') { return $null }
    $ver = [version]$Matches[1]
    $edition = if ($Text -match '(?i)\bEnterprise\b') { 'Enterprise' }
               elseif ($Text -match '(?i)\bCommunity\b|\bGPL\b') { 'Community' }
               else { 'Unknown' }
    return [pscustomobject]@{ Version = $ver; Edition = $edition }
}

function Test-MySqlKeyringConfigured {
    # A keyring is needed at startup for binlog/redo/undo/table encryption. MySQL 8.4 loads keyring
    # components from a mysqld.my manifest next to mysqld.exe (or, when that says so, in the data
    # directory); keyring plugins (Enterprise) come from early-plugin-load.
    param(
        [string]$BinDir,
        [string]$DataDir,
        [string[]]$IniLines = @()
    )
    foreach ($d in @($BinDir, $DataDir)) {
        if (-not [string]::IsNullOrWhiteSpace($d) -and (Test-Path -LiteralPath (Join-Path $d 'mysqld.my') -PathType Leaf)) {
            return $true
        }
    }
    $epl = Get-MySqlIniSectionValue -Lines $IniLines -Section 'mysqld' -Key 'early-plugin-load'
    return ([bool]$epl.Exists -and "$($epl.Value)" -imatch 'keyring')
}

function Get-MySqlApplyBlockReason {
    <#
      Returns the bilingual reason Apply must not write a rule's option to my.ini on this server,
      else $null. mysqld refuses to start with an option it does not know (removed in 8.4,
      MySQL Enterprise only) or with encryption turned on and no keyring. $Server = $null
      (version unknown) blocks nothing: the --validate-config check is the second guard.
    #>
    param(
        [Parameter(Mandatory)][string]$Property,
        $Server,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($null -eq $Server -or $null -eq $Server.Version) { return $null }
    $key = ConvertTo-MySqlCanonicalKey -Key $Property
    $ver = [version]$Server.Version
    $verText = "$($ver.Major).$($ver.Minor)"
    $is84 = ($ver -ge [version]'8.4')
    $bg = ($Language -eq 'bg')

    if ($is84 -and $key -eq 'ssl_fips_mode') {
        if ($bg) { return "Само проверка: ssl_fips_mode е премахната в MySQL 8.4 (сървърът е $verText) и mysqld не стартира с нея. FIPS режимът се задава в конфигурацията на OpenSSL." }
        return "Audit-only: ssl_fips_mode was removed in MySQL 8.4 (server is $verText) and mysqld does not start with it. FIPS mode is set in the OpenSSL configuration."
    }
    if ($is84 -and $key -eq 'default_authentication_plugin') {
        if ($bg) { return "Само проверка: default_authentication_plugin е премахната в MySQL 8.4 (сървърът е $verText) и mysqld не стартира с нея. Използвайте authentication_policy (по подразбиране caching_sha2_password)." }
        return "Audit-only: default_authentication_plugin was removed in MySQL 8.4 (server is $verText) and mysqld does not start with it. Use authentication_policy (caching_sha2_password by default)."
    }
    if ($key -in @('audit_log', 'audit_log_format', 'audit_log_encryption') -and "$($Server.Edition)" -ne 'Enterprise') {
        if ($bg) { return "Само проверка: $key е от MySQL Enterprise Audit; този сървър ($($Server.Edition) $verText) не я познава и mysqld не стартира с нея. Нужни са MySQL Enterprise или друг одит плъгин." }
        return "Audit-only: $key belongs to MySQL Enterprise Audit; this server ($($Server.Edition) $verText) does not know it and mysqld does not start with it. Needs MySQL Enterprise or another audit plugin."
    }
    if ($key -in @('binlog_encryption', 'innodb_redo_log_encrypt', 'innodb_undo_log_encrypt', 'default_table_encryption') -and -not [bool]$Server.KeyringConfigured) {
        if ($bg) { return "Пропуснато: $key изисква keyring компонент (mysqld.my до mysqld.exe), а такъв не е настроен; без него mysqld не стартира. Настройте keyring и пуснете Apply отново." }
        return "Skipped: $key needs a keyring component (mysqld.my next to mysqld.exe) and none is configured; without it mysqld does not start. Set up a keyring and run Apply again."
    }
    return $null
}

function Get-MySqlRestartReason {
    param(
        [string]$ServiceName,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $svc = if ([string]::IsNullOrWhiteSpace($ServiceName)) { 'MySQL' } else { $ServiceName }
    if ($Language -eq 'bg') { return "Зададено в my.ini; влиза в сила след рестарт на услугата на MySQL ($svc)." }
    return "Set in my.ini; takes effect after restarting the MySQL service ($svc)."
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

function Read-MySqlIniFile {
    param([Parameter(Mandatory)][string]$LiteralPath)
    return (ConvertFrom-MySqlIniByteArray -Bytes ([System.IO.File]::ReadAllBytes($LiteralPath)))
}

function Write-MySqlIniFile {
    # Atomic write (temp file + rename) in the encoding, BOM and line endings the file had.
    param(
        [Parameter(Mandatory)][string]$LiteralPath,
        [string[]]$Lines = @(),
        [Parameter(Mandatory)]$Format
    )
    $tmpPath = "$LiteralPath.hardening.tmp"
    [System.IO.File]::WriteAllBytes($tmpPath, (ConvertTo-MySqlIniByteArray -Lines $Lines -Format $Format))
    Move-Item -LiteralPath $tmpPath -Destination $LiteralPath -Force -ErrorAction Stop
}

function Resolve-MySqlExePathFromImagePath {
    param([string]$ImagePath)
    if ([string]::IsNullOrWhiteSpace($ImagePath)) { return $null }
    $t = $ImagePath.Trim()
    if ($t -match '^"([^"]+)"') { return $Matches[1] }
    if ($t -match '^(\S+)') { return $Matches[1] }
    return $null
}

function Invoke-MySqlNativeCommand {
    # Runs mysqld without PowerShell's stderr handling (5.1 turns stderr into a terminating
    # NativeCommandError under ErrorActionPreference=Stop). Returns ExitCode and combined output.
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$Arguments,
        [int]$TimeoutSeconds = 60
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $out = $p.StandardOutput.ReadToEnd()
    if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch { $null = $_ }
        return [pscustomobject]@{ ExitCode = -1; Output = "$out$($errTask.Result)`ntimeout" }
    }
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Output = "$out$($errTask.Result)" }
}

$script:MySqlServerInfoCache = @{}

function Get-MySqlServerInfo {
    <#
      Service, mysqld.exe, version, edition and keyring state of the MySQL service whose
      --defaults-file is ConfigPath; $null when no service uses that file. Cached per path.
    #>
    param([Parameter(Mandatory)][string]$ConfigPath)
    $full = try { [System.IO.Path]::GetFullPath($ConfigPath) } catch { $ConfigPath }
    $cacheKey = $full.ToLowerInvariant()
    if ($script:MySqlServerInfoCache.ContainsKey($cacheKey)) { return $script:MySqlServerInfoCache[$cacheKey] }

    $info = $null
    $services = @(Get-CimInstance -ClassName Win32_Service -Filter "PathName LIKE '%mysqld%'" -ErrorAction SilentlyContinue)
    foreach ($svc in $services) {
        $cfg = Resolve-MySqlConfigPathFromImagePath -ImagePath "$($svc.PathName)"
        if ([string]::IsNullOrWhiteSpace($cfg)) { continue }
        $cfgFull = try { [System.IO.Path]::GetFullPath($cfg) } catch { $cfg }
        if ($cfgFull.ToLowerInvariant() -ne $cacheKey) { continue }
        $exe = Resolve-MySqlExePathFromImagePath -ImagePath "$($svc.PathName)"
        if ([string]::IsNullOrWhiteSpace($exe) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
        $parsed = ConvertFrom-MySqlVersionOutput -Text (Invoke-MySqlNativeCommand -FilePath $exe -Arguments '--version').Output
        $lines = @((Read-MySqlIniFile -LiteralPath $ConfigPath).Lines)
        $dd = Get-MySqlIniSectionValue -Lines $lines -Section 'mysqld' -Key 'datadir'
        $info = [pscustomobject]@{
            ServiceName       = "$($svc.Name)"
            ExePath           = $exe
            Version           = if ($parsed) { $parsed.Version } else { $null }
            Edition           = if ($parsed) { $parsed.Edition } else { 'Unknown' }
            KeyringConfigured = (Test-MySqlKeyringConfigured -BinDir (Split-Path -Parent $exe) -DataDir $(if ($dd.Exists) { "$($dd.Value)" } else { $null }) -IniLines $lines)
        }
        break
    }
    $script:MySqlServerInfoCache[$cacheKey] = $info
    return $info
}

function Test-MySqlConfigCandidate {
    <#
      Writes the changed my.ini to a temporary file next to it and runs
      mysqld --defaults-file=<that file> --validate-config. Returns $null when mysqld accepts it,
      else the first [ERROR] line (mysqld would not start with this my.ini).
    #>
    param(
        [Parameter(Mandatory)][string]$ExePath,
        [Parameter(Mandatory)][string]$ConfigPath,
        [string[]]$Lines = @(),
        [Parameter(Mandatory)]$Format
    )
    $candidate = "$ConfigPath.hardening-validate.ini"
    try {
        [System.IO.File]::WriteAllBytes($candidate, (ConvertTo-MySqlIniByteArray -Lines $Lines -Format $Format))
        $res = Invoke-MySqlNativeCommand -FilePath $ExePath -Arguments ('--defaults-file="{0}" --validate-config' -f $candidate)
        if ($res.ExitCode -eq 0) { return $null }
        $errLine = @("$($res.Output)" -split "`r?`n" | Where-Object { $_ -match '\[ERROR\]' } | Select-Object -First 1)
        $text = if ($errLine.Count -gt 0) { ($errLine[0] -replace '^\S+\s+\d+\s+', '').Trim() } else { "$($res.Output)".Trim() }
        if ([string]::IsNullOrWhiteSpace($text)) { $text = "exit code $($res.ExitCode)" }
        return $text
    } finally {
        Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
    }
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
            $lines = @((Read-MySqlIniFile -LiteralPath $cfgPath).Lines)
            $dd =Get-MySqlIniSectionValue -Lines $lines -Section 'mysqld' -Key 'datadir'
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

        $lines = @((Read-MySqlIniFile -LiteralPath $cfgPath).Lines)
        $res =Get-MySqlIniSectionValue -Lines $lines -Section $target -Key $Rule.Property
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

    # Never write an option mysqld would refuse at startup: removed in 8.4, Enterprise only,
    # or encryption without a keyring. Checked before any backup or change.
    $server = Get-MySqlServerInfo -ConfigPath $cfgPath
    $uiLang = if ($lang -eq 'bg') { 'bg' } else { 'en' }
    if (-not $removeKey) {
        $block = Get-MySqlApplyBlockReason -Property "$($Rule.Property)" -Server $server -Language $uiLang
        if ($block) { return @{ Skipped = $true; Reason = $block } }
    }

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

    $ini = Read-MySqlIniFile -LiteralPath $cfgPath
    $lines = @($ini.Lines)
    $updated = if ($removeKey) {
        ConvertTo-UpdatedMySqlIniContent -Lines $lines -Section $target -Key $Rule.Property -Remove
    } else {
        ConvertTo-UpdatedMySqlIniContent -Lines $lines -Section $target -Key $Rule.Property -Value $applyVal
    }

    if ($null -ne $server -and -not [string]::IsNullOrWhiteSpace($server.ExePath)) {
        $invalid = Test-MySqlConfigCandidate -ExePath $server.ExePath -ConfigPath $cfgPath -Lines @($updated) -Format $ini
        if ($invalid) {
            $reason = if ($uiLang -eq 'bg') {
                "Пропуснато: mysqld --validate-config отхвърля промяната, така че MySQL не би стартирал: $invalid"
            } else {
                "Skipped: mysqld --validate-config rejects the change, so MySQL would not start: $invalid"
            }
            return @{ Skipped = $true; Reason = $reason }
        }
    }

    Write-MySqlIniFile -LiteralPath $cfgPath -Lines @($updated) -Format $ini

    # mysqld reads my.ini only at startup.
    $svcName = if ($null -ne $server) { "$($server.ServiceName)" } else { '' }
    return @{
        Skipped       = $false
        RestartNeeded = $true
        RestartReason = (Get-MySqlRestartReason -ServiceName $svcName -Language $uiLang)
    }
}

function Restore-MySQLState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Entry,
        $Context
    )
    $lang = 'en'
    if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('Language')) { $lang = "$($Context['Language'])" }
        elseif ($Context.PSObject.Properties.Name -contains 'Language') { $lang = "$($Context.Language)" }
    }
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

    $ini = Read-MySqlIniFile -LiteralPath $cfgPath
    $lines = @($ini.Lines)
    $restoreKey = if (-not [string]::IsNullOrWhiteSpace($prev.RawKey)) { $prev.RawKey } else { $Entry.Property }
    $updated = if (-not [bool]$prev.Exists -or $null -eq $prev.Value) {
        ConvertTo-UpdatedMySqlIniContent -Lines $lines -Section $target -Key $restoreKey -Remove
    } else {
        ConvertTo-UpdatedMySqlIniContent -Lines $lines -Section $target -Key $restoreKey -Value "$($prev.Value)"
    }
    Write-MySqlIniFile -LiteralPath $cfgPath -Lines @($updated) -Format $ini

    $server = Get-MySqlServerInfo -ConfigPath $cfgPath
    $svcName = if ($null -ne $server) { "$($server.ServiceName)" } else { '' }
    return @{
        RestartNeeded = $true
        RestartReason = (Get-MySqlRestartReason -ServiceName $svcName -Language $(if ($lang -eq 'bg') { 'bg' } else { 'en' }))
    }
}
