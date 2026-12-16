<#
.SYNOPSIS
  Shared backup discovery, integrity validation, latest selection, retention cleanup,
  and wrapper mode validation helpers for Hardening engines.
.DESCRIPTION
  Pure, testable functions with no side effects when dot-sourced.
  Supports Registry (backup-yyyyMMdd-HHmmss.json), Policy (policy-backup-yyyyMMdd-HHmmss/),
  and Modular (modular-backup-yyyyMMdd-HHmmss/) backups.
#>

$script:HardeningBackupNamePattern = '^(backup-\d{8}-\d{6}\.json|policy-backup-\d{8}-\d{6}|modular-backup-\d{8}-\d{6})$'
$script:ValidRegistryBackupTypes = @('DWord', 'QWord', 'String', 'ExpandString', 'MultiString', 'Binary', 'None')
$script:ValidRegistryBackupScopes = @('Machine', 'User', 'UserProfile', 'CurrentUser', 'DefaultUser')

function Resolve-HardeningBackupFullPath {
    <#
      Full path for a backup root or artifact. Relative paths resolve against the current PowerShell
      location (Set-Location / cd), not the process working directory that [IO.Path]::GetFullPath uses.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $psPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    return [IO.Path]::GetFullPath($psPath)
}

function Test-HardeningBackupArtifactName {
    param([string]$Name)
    return ("$Name" -match $script:HardeningBackupNamePattern)
}

function Get-KnownModularProviderName {
    param([string]$ProvidersDir)
    if ([string]::IsNullOrWhiteSpace($ProvidersDir)) {
        $ProvidersDir = Join-Path $PSScriptRoot 'Providers'
    }
    if (-not (Test-Path -LiteralPath $ProvidersDir -PathType Container)) {
        return @()
    }
    return @(Get-ChildItem -LiteralPath $ProvidersDir -Filter '*.ps1' -File -ErrorAction SilentlyContinue |
        ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_.Name) } |
        Sort-Object -Unique)
}

function Get-HardeningBackupDefaultRoot {
    param(
        [string]$CommonDir,
        [string]$ProgramDataDir
    )
    $roots = [System.Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrWhiteSpace($CommonDir)) {
        $CommonDir = $PSScriptRoot
    }
    if (-not [string]::IsNullOrWhiteSpace($CommonDir)) {
        $roots.Add($CommonDir)
    }
    $pd = if (-not [string]::IsNullOrWhiteSpace($ProgramDataDir)) { $ProgramDataDir } else { $env:ProgramData }
    if (-not [string]::IsNullOrWhiteSpace($pd)) {
        $remoteDir = Join-Path $pd 'Hardening\Backups'
        if (Test-Path -LiteralPath $remoteDir -PathType Container) {
            $roots.Add($remoteDir)
        }
    }
    return @($roots)
}

function ConvertFrom-HardeningBackupName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    $engine = $null
    $stamp = $null
    $isDir = $false
    if ($Name -match '^backup-(\d{8}-\d{6})\.json$') {
        $engine = 'Registry'
        $stamp = $Matches[1]
        $isDir = $false
    } elseif ($Name -match '^policy-backup-(\d{8}-\d{6})$') {
        $engine = 'Policy'
        $stamp = $Matches[1]
        $isDir = $true
    } elseif ($Name -match '^modular-backup-(\d{8}-\d{6})$') {
        $engine = 'Modular'
        $stamp = $Matches[1]
        $isDir = $true
    } else {
        return $null
    }

    $ts = [datetime]::MinValue
    $ok = [datetime]::TryParseExact(
        $stamp,
        'yyyyMMdd-HHmmss',
        [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::None,
        [ref]$ts
    )
    if (-not $ok) { return $null }

    return [pscustomobject]@{
        Engine      = $engine
        Name        = $Name
        Timestamp   = $ts
        IsDirectory = $isDir
    }
}

function Get-HardeningBackupEntryCount {
    param(
        [Parameter(Mandatory)][ValidateSet('Registry', 'Policy', 'Modular')][string]$Engine,
        [Parameter(Mandatory)][string]$Path
    )
    try {
        switch ($Engine) {
            'Registry' {
                if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
                $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
                if ([string]::IsNullOrWhiteSpace($raw)) { return 0 }
                $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
                if ($null -eq $parsed) { return 0 }
                return @($parsed).Count
            }
            'Modular' {
                $manifestPath = Join-Path $Path 'manifest.json'
                if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { return $null }
                $raw = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 -ErrorAction Stop
                if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
                $manifest = $raw | ConvertFrom-Json -ErrorAction Stop
                if ($null -eq $manifest -or -not ($manifest.PSObject.Properties.Name -contains 'Entries')) { return $null }
                return @($manifest.Entries).Count
            }
            'Policy' {
                $auditFile = Join-Path $Path 'audit.csv'
                $secFile = Join-Path $Path 'secpol.inf'
                if (-not (Test-Path -LiteralPath $auditFile -PathType Leaf) -or -not (Test-Path -LiteralPath $secFile -PathType Leaf)) {
                    return $null
                }
                $auditLines = @(Get-Content -LiteralPath $auditFile -ErrorAction Stop | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $auditCount = if ($auditLines.Count -gt 1) {
                    @($auditLines | Select-Object -Skip 1 | Where-Object { ($_ -split ',').Count -ge 3 }).Count
                } else { 0 }
                $secLines = @(Get-Content -LiteralPath $secFile -ErrorAction Stop)
                $secCount = @($secLines | Where-Object { $_ -match '^\s*[^\[;\s][^=]*=' }).Count
                return ($auditCount + $secCount)
            }
        }
    } catch {
        return $null
    }
    return $null
}

function Get-HardeningBackupSizeByte {
    param([Parameter(Mandatory)][string]$Path)
    try {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            return [long](Get-Item -LiteralPath $Path -Force -ErrorAction Stop).Length
        }
        if (Test-Path -LiteralPath $Path -PathType Container) {
            $sum = [long]0
            foreach ($f in @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                $sum += [long]$f.Length
            }
            return $sum
        }
    } catch {
        return [long]0
    }
    return [long]0
}

function Test-HardeningBackupIntegrity {
    <#
      Validates a backup artifact without modifying anything.
      Accepts an object from Get-HardeningBackup (or any object with Engine and Path).
      Returns [pscustomobject]@{ IsValid = [bool]; Problems = @(<bilingual strings>) }.
    #>
    param(
        [Parameter(Mandatory)]$Backup,
        [string[]]$KnownProviders,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    $problems = [System.Collections.Generic.List[string]]::new()

    $path = if ($Backup.PSObject.Properties.Name -contains 'Path') { "$($Backup.Path)" } else { '' }
    $engine = if ($Backup.PSObject.Properties.Name -contains 'Engine') { "$($Backup.Engine)" } else { '' }
    $leaf = if (-not [string]::IsNullOrWhiteSpace($path)) { Split-Path -Leaf $path } else { '' }

    if ([string]::IsNullOrWhiteSpace($path)) {
        $problems.Add($(if ($bg) { 'Липсва път до архива.' } else { 'Backup path is empty.' }))
        return [pscustomobject]@{ IsValid = $false; Problems = @($problems) }
    }

    $parsedName = ConvertFrom-HardeningBackupName -Name $leaf
    if ($null -eq $parsedName) {
        $problems.Add($(if ($bg) {
            "Името на архива '$leaf' не съответства на очаквания формат (backup-*, policy-backup-* или modular-backup-*)."
        } else {
            "Backup name '$leaf' does not match the expected naming pattern (backup-*, policy-backup-*, or modular-backup-*)."
        }))
    } elseif (-not [string]::IsNullOrWhiteSpace($engine) -and $parsedName.Engine -ine $engine) {
        $problems.Add($(if ($bg) {
            "Архивът '$leaf' е за модул '$($parsedName.Engine)', а не за '$engine'."
        } else {
            "Backup '$leaf' belongs to engine '$($parsedName.Engine)', not '$engine'."
        }))
    }

    if ([string]::IsNullOrWhiteSpace($engine) -and $null -ne $parsedName) {
        $engine = $parsedName.Engine
    }

    if (-not (Test-Path -LiteralPath $path)) {
        $problems.Add($(if ($bg) {
            "Архивът не съществува: $path"
        } else {
            "Backup path does not exist: $path"
        }))
        return [pscustomobject]@{ IsValid = $false; Problems = @($problems) }
    }

    switch ($engine) {
        'Registry' {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
                $problems.Add($(if ($bg) {
                    "Очаква се файл за регистров архив, но е намерена папка: $path"
                } else {
                    "Expected a file for Registry backup, but found a directory: $path"
                }))
                break
            }

            $tmpFile = "$path.tmp"
            if (Test-Path -LiteralPath $tmpFile) {
                $problems.Add($(if ($bg) {
                    "Открит е остатъчен временен файл '$leaf.tmp' (възможен прекъснат запис)."
                } else {
                    "Leftover temporary file '$leaf.tmp' found (possible interrupted write)."
                }))
            }

            $raw = $null
            try {
                $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop
            } catch {
                $problems.Add($(if ($bg) {
                    "Не може да се прочете архивният файл: $($_.Exception.Message)"
                } else {
                    "Cannot read backup file: $($_.Exception.Message)"
                }))
                break
            }

            if ([string]::IsNullOrWhiteSpace($raw)) {
                $problems.Add($(if ($bg) { 'Архивният JSON файл е празен.' } else { 'Backup JSON file is empty.' }))
                break
            }

            $parsed = $null
            try {
                $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
            } catch {
                $problems.Add($(if ($bg) {
                    "Невалиден JSON формат в архива: $($_.Exception.Message)"
                } else {
                    "Invalid JSON in backup file: $($_.Exception.Message)"
                }))
                break
            }

            $entries = @($parsed | Where-Object { $null -ne $_ })
            if ($entries.Count -eq 0) {
                $problems.Add($(if ($bg) {
                    'Регистровият архив не съдържа нито един запис.'
                } else {
                    'Registry backup contains no entries.'
                }))
                break
            }

            $idx = 0
            foreach ($e in $entries) {
                $idx++
                $propNames = @($e.PSObject.Properties.Name)
                $ePath = if ($propNames -contains 'Path') { "$($e.Path)" } else { '' }
                $eName = if ($propNames -contains 'Name') { "$($e.Name)" } else { '' }
                $eType = if ($propNames -contains 'Type') { "$($e.Type)" } else { '' }
                $hasOld = ($propNames -contains 'Old')

                if ([string]::IsNullOrWhiteSpace($ePath) -or $ePath -notmatch '^(?i)(HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_USERS)\\') {
                    $problems.Add($(if ($bg) {
                        "Запис #$idx има липсващ или невалиден Path ('$ePath'; очаква се HKLM\ или HKCU\)."
                    } else {
                        "Entry #$idx has missing or invalid Path ('$ePath'; expected HKLM\ or HKCU\)."
                    }))
                }
                if ([string]::IsNullOrWhiteSpace($eName)) {
                    $problems.Add($(if ($bg) {
                        "Запис #$idx има празно поле Name."
                    } else {
                        "Entry #$idx has an empty Name."
                    }))
                }
                if (-not $hasOld) {
                    $problems.Add($(if ($bg) {
                        "Запис #$idx не съдържа поле Old."
                    } else {
                        "Entry #$idx is missing the Old property."
                    }))
                }
                if ([string]::IsNullOrWhiteSpace($eType) -or ($script:ValidRegistryBackupTypes -notcontains $eType)) {
                    $problems.Add($(if ($bg) {
                        "Запис #$idx има неподдържан регистров тип '$eType'."
                    } else {
                        "Entry #$idx has unsupported registry Type '$eType'."
                    }))
                }
                if ($propNames -contains 'Scope' -and -not [string]::IsNullOrWhiteSpace("$($e.Scope)")) {
                    $eScope = "$($e.Scope)"
                    if ($script:ValidRegistryBackupScopes -notcontains $eScope) {
                        $problems.Add($(if ($bg) {
                            "Запис #$idx има невалиден Scope '$eScope'."
                        } else {
                            "Entry #$idx has invalid Scope '$eScope'."
                        }))
                    }
                }
            }
        }

        'Policy' {
            if (-not (Test-Path -LiteralPath $path -PathType Container)) {
                $problems.Add($(if ($bg) {
                    "Очаква се папка за Policy архив, но е намерен файл: $path"
                } else {
                    "Expected a directory for Policy backup, but found a file: $path"
                }))
                break
            }

            $tmpFiles = @(Get-ChildItem -LiteralPath $path -Filter '*.tmp' -File -Force -ErrorAction SilentlyContinue)
            foreach ($tf in $tmpFiles) {
                $problems.Add($(if ($bg) {
                    "Открит е остатъчен временен файл '$($tf.Name)' в папката на архива (възможен прекъснат запис)."
                } else {
                    "Leftover temporary file '$($tf.Name)' found in backup directory (possible interrupted write)."
                }))
            }

            $auditFile = Join-Path $path 'audit.csv'
            $secFile = Join-Path $path 'secpol.inf'

            if (-not (Test-Path -LiteralPath $auditFile -PathType Leaf)) {
                $problems.Add($(if ($bg) {
                    'Липсва файл audit.csv в Policy архива.'
                } else {
                    'Missing audit.csv in Policy backup.'
                }))
            } else {
                $auditLines = @(Get-Content -LiteralPath $auditFile -ErrorAction SilentlyContinue | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                if ($auditLines.Count -eq 0) {
                    $problems.Add($(if ($bg) {
                        'Файлът audit.csv е празен.'
                    } else {
                        'audit.csv is empty.'
                    }))
                } else {
                    $header = "$($auditLines[0])"
                    if ($header -notmatch '(?i)Machine\s+Name' -or $header -notmatch '(?i)Subcategory') {
                        $problems.Add($(if ($bg) {
                            'Файлът audit.csv няма валиден заглавен ред от auditpol.'
                        } else {
                            'audit.csv does not have a valid auditpol header.'
                        }))
                    }
                }
            }

            if (-not (Test-Path -LiteralPath $secFile -PathType Leaf)) {
                $problems.Add($(if ($bg) {
                    'Липсва файл secpol.inf в Policy архива.'
                } else {
                    'Missing secpol.inf in Policy backup.'
                }))
            } else {
                $secLines = @(Get-Content -LiteralPath $secFile -ErrorAction SilentlyContinue)
                $nonEmptySec = @($secLines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                if ($nonEmptySec.Count -eq 0) {
                    $problems.Add($(if ($bg) {
                        'Файлът secpol.inf е празен.'
                    } else {
                        'secpol.inf is empty.'
                    }))
                } elseif (@($secLines | Where-Object { $_ -match '^\s*\[[^\]]+\]\s*$' }).Count -eq 0) {
                    $problems.Add($(if ($bg) {
                        'Файлът secpol.inf не съдържа нито една [Section] секция.'
                    } else {
                        'secpol.inf does not contain any [Section] header.'
                    }))
                }
            }
        }

        'Modular' {
            if (-not (Test-Path -LiteralPath $path -PathType Container)) {
                $problems.Add($(if ($bg) {
                    "Очаква се папка за Modular архив, но е намерен файл: $path"
                } else {
                    "Expected a directory for Modular backup, but found a file: $path"
                }))
                break
            }

            $tmpFiles = @(Get-ChildItem -LiteralPath $path -Recurse -Filter '*.tmp' -File -Force -ErrorAction SilentlyContinue)
            foreach ($tf in $tmpFiles) {
                $relTmp = $tf.FullName.Substring($path.Length).TrimStart('\', '/')
                $problems.Add($(if ($bg) {
                    "Открит е остатъчен временен файл '$relTmp' в папката на архива (възможен прекъснат запис)."
                } else {
                    "Leftover temporary file '$relTmp' found in backup directory (possible interrupted write)."
                }))
            }

            $manifestPath = Join-Path $path 'manifest.json'
            if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
                $problems.Add($(if ($bg) {
                    'Липсва файл manifest.json в Modular архива.'
                } else {
                    'Missing manifest.json in Modular backup.'
                }))
                break
            }

            $raw = $null
            try {
                $raw = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 -ErrorAction Stop
            } catch {
                $problems.Add($(if ($bg) {
                    "Не може да се прочете manifest.json: $($_.Exception.Message)"
                } else {
                    "Cannot read manifest.json: $($_.Exception.Message)"
                }))
                break
            }

            if ([string]::IsNullOrWhiteSpace($raw)) {
                $problems.Add($(if ($bg) { 'Файлът manifest.json е празен.' } else { 'manifest.json is empty.' }))
                break
            }

            $manifest = $null
            try {
                $manifest = $raw | ConvertFrom-Json -ErrorAction Stop
            } catch {
                $problems.Add($(if ($bg) {
                    "Невалиден JSON формат в manifest.json: $($_.Exception.Message)"
                } else {
                    "Invalid JSON in manifest.json: $($_.Exception.Message)"
                }))
                break
            }

            if ($null -eq $manifest -or -not ($manifest.PSObject.Properties.Name -contains 'Entries')) {
                $problems.Add($(if ($bg) {
                    'manifest.json не съдържа поле Entries.'
                } else {
                    'manifest.json is missing the Entries property.'
                }))
                break
            }

            $entries = @($manifest.Entries | Where-Object { $null -ne $_ })
            if ($entries.Count -eq 0) {
                $problems.Add($(if ($bg) {
                    'manifest.json има празен списък Entries.'
                } else {
                    'manifest.json has an empty Entries list.'
                }))
            }

            $providers = if ($KnownProviders -and $KnownProviders.Count -gt 0) {
                @($KnownProviders)
            } else {
                @(Get-KnownModularProviderName)
            }

            $fullBackupDir = (Resolve-HardeningBackupFullPath -Path $path).TrimEnd('\')
            $idx = 0
            foreach ($e in $entries) {
                $idx++
                $propNames = @($e.PSObject.Properties.Name)
                $prov = if ($propNames -contains 'Provider') {
                    "$($e.Provider)"
                } elseif ($propNames -contains 'Type') {
                    "$($e.Type)"
                } else { '' }

                if ([string]::IsNullOrWhiteSpace($prov) -or ($providers.Count -gt 0 -and ($providers -notcontains $prov))) {
                    $problems.Add($(if ($bg) {
                        "Запис #$idx в manifest.json има непознат доставчик (Provider) '$prov'."
                    } else {
                        "Entry #$idx in manifest.json has unknown provider '$prov'."
                    }))
                }

                # Check any explicit config-file snapshot reference stored on the entry
                foreach ($snapProp in @('SnapshotFile', 'BackupFile', 'ConfigSnapshot')) {
                    if ($propNames -contains $snapProp -and -not [string]::IsNullOrWhiteSpace("$($e.$snapProp)")) {
                        $snapRef = "$($e.$snapProp)"
                        $snapFull = (Resolve-HardeningBackupFullPath -Path (Join-Path $path $snapRef))
                        $insideDir = $snapFull.StartsWith("$fullBackupDir\", [System.StringComparison]::OrdinalIgnoreCase)
                        if (-not $insideDir -or -not (Test-Path -LiteralPath $snapFull -PathType Leaf)) {
                            $problems.Add($(if ($bg) {
                                "Запис #$idx сочи към липсващ или невалиден конфигурационен архив '$snapRef'."
                            } else {
                                "Entry #$idx references missing or invalid snapshot file '$snapRef'."
                            }))
                        }
                    }
                }
            }

            # Check IIS config-file snapshot directory if present
            $iisDir = Join-Path $path 'iis-config'
            if (Test-Path -LiteralPath $iisDir -PathType Container) {
                $iisIndexPath = Join-Path $iisDir 'index.json'
                if (-not (Test-Path -LiteralPath $iisIndexPath -PathType Leaf)) {
                    $problems.Add($(if ($bg) {
                        'Папката iis-config не съдържа index.json.'
                    } else {
                        'iis-config directory is missing index.json.'
                    }))
                } else {
                    try {
                        $iisIdx = Get-Content -LiteralPath $iisIndexPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                        $fullIisDir = (Resolve-HardeningBackupFullPath -Path $iisDir).TrimEnd('\')
                        foreach ($f in @($iisIdx.Files)) {
                            if ($null -eq $f -or -not [bool]$f.Existed) { continue }
                            $copyName = "$($f.Copy)"
                            if ([string]::IsNullOrWhiteSpace($copyName)) {
                                $problems.Add($(if ($bg) {
                                    "Запис в iis-config\index.json за '$($f.Path)' няма име на копиран файл."
                                } else {
                                    "Entry in iis-config\index.json for '$($f.Path)' is missing a snapshot copy name."
                                }))
                                continue
                            }
                            $copyFull = (Resolve-HardeningBackupFullPath -Path (Join-Path $iisDir $copyName))
                            $insideIis = $copyFull.StartsWith("$fullIisDir\", [System.StringComparison]::OrdinalIgnoreCase)
                            if (-not $insideIis -or -not (Test-Path -LiteralPath $copyFull -PathType Leaf)) {
                                $problems.Add($(if ($bg) {
                                    "Липсващ IIS конфигурационен файл в архива: iis-config\$copyName"
                                } else {
                                    "Missing IIS config snapshot file in backup: iis-config\$copyName"
                                }))
                            }
                        }
                    } catch {
                        $problems.Add($(if ($bg) {
                            "Невалиден JSON в iis-config\index.json: $($_.Exception.Message)"
                        } else {
                            "Invalid JSON in iis-config\index.json: $($_.Exception.Message)"
                        }))
                    }
                }
            }
        }

        default {
            $problems.Add($(if ($bg) {
                "Непознат тип архивен модул: '$engine'."
            } else {
                "Unknown backup engine: '$engine'."
            }))
        }
    }

    return [pscustomobject]@{
        IsValid  = ($problems.Count -eq 0)
        Problems = @($problems)
    }
}

function Get-HardeningBackup {
    <#
      Scans one or more roots (non-recursively) for Hardening backup artifacts.
      Returns an array of descriptors sorted newest first.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$Root,
        [ValidateSet('Registry', 'Policy', 'Modular')][string]$Engine,
        [string[]]$KnownProviders,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    $seenRoots = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($r in @($Root)) {
        if ([string]::IsNullOrWhiteSpace($r)) { continue }
        $normRoot = try { (Resolve-HardeningBackupFullPath -Path $r).TrimEnd('\') } catch { $r.TrimEnd('\') }
        if (-not $seenRoots.Add($normRoot)) { continue }

        if (-not (Test-Path -LiteralPath $normRoot -PathType Container)) {
            $warnMsg = if ($bg) {
                "Папката за архиви не съществува: $normRoot"
            } else {
                "Backup root does not exist: $normRoot"
            }
            Write-Warning $warnMsg
            continue
        }

        $items = $null
        try {
            $items = @(Get-ChildItem -LiteralPath $normRoot -Force -ErrorAction Stop)
        } catch {
            $warnMsg = if ($bg) {
                "Няма достъп до папката за архиви '$normRoot': $($_.Exception.Message)"
            } else {
                "Cannot read backup root '$normRoot': $($_.Exception.Message)"
            }
            Write-Warning $warnMsg
            continue
        }

        foreach ($item in $items) {
            $meta = ConvertFrom-HardeningBackupName -Name $item.Name
            if ($null -eq $meta) { continue }
            if ($meta.IsDirectory -and -not $item.PSIsContainer) { continue }
            if (-not $meta.IsDirectory -and $item.PSIsContainer) { continue }
            if (-not [string]::IsNullOrWhiteSpace($Engine) -and $meta.Engine -ine $Engine) { continue }

            $stub = [pscustomobject]@{
                Engine    = $meta.Engine
                Name      = $item.Name
                Path      = $item.FullName
                Timestamp = $meta.Timestamp
                Root      = $normRoot
            }
            $check = Test-HardeningBackupIntegrity -Backup $stub -KnownProviders $KnownProviders -Language $Language
            $entryCount = Get-HardeningBackupEntryCount -Engine $meta.Engine -Path $item.FullName
            $sizeBytes = Get-HardeningBackupSizeByte -Path $item.FullName

            $results.Add([pscustomobject]@{
                Engine     = $meta.Engine
                Name       = $item.Name
                Path       = $item.FullName
                Timestamp  = $meta.Timestamp
                Root       = $normRoot
                EntryCount = $entryCount
                SizeBytes  = $sizeBytes
                IsValid    = [bool]$check.IsValid
                Problems   = @($check.Problems)
            })
        }
    }

    $sorted = @($results | Sort-Object -Property @{ Expression = { $_.Timestamp }; Descending = $true }, @{ Expression = { $_.Name }; Descending = $true })
    return @($sorted)
}

function Select-LatestHardeningBackup {
    param(
        [object[]]$Backups,
        [Parameter(Mandatory)][ValidateSet('Registry', 'Policy', 'Modular')][string]$Engine
    )
    $candidates = @($Backups | Where-Object {
        $null -ne $_ -and "$($_.Engine)" -ieq $Engine -and [bool]$_.IsValid
    } | Sort-Object -Property @{ Expression = { $_.Timestamp }; Descending = $true }, @{ Expression = { $_.Name }; Descending = $true })

    if ($candidates.Count -eq 0) { return $null }
    return $candidates[0]
}

function Remove-HardeningBackup {
    <#
      Deletes backups older than OlderThanDays through ShouldProcess (supports -WhatIf and -Confirm).
      Always keeps the newest backup per engine, even when all backups are old.
      Refuses any path whose leaf name does not match the backup pattern or whose parent is not its scanned root.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [object[]]$Backups,
        [Parameter(Mandatory)][int]$OlderThanDays,
        [string[]]$AllowedRoots,
        [datetime]$Now = (Get-Date),
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    if ($OlderThanDays -lt 1) {
        $errMsg = if ($bg) {
            '-OlderThanDays трябва да бъде поне 1.'
        } else {
            '-OlderThanDays must be at least 1.'
        }
        throw $errMsg
    }

    $list = @($Backups | Where-Object { $null -ne $_ })
    $cutoff = $Now.AddDays(-$OlderThanDays)

    $normAllowed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ar in @($AllowedRoots)) {
        if (-not [string]::IsNullOrWhiteSpace($ar)) {
            $normAllowed.Add(((Resolve-HardeningBackupFullPath -Path $ar).TrimEnd('\'))) | Out-Null
        }
    }

    # Determine the protected newest backup per engine (prefer newest valid; fall back to newest overall)
    $protectedPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($eng in @('Registry', 'Policy', 'Modular')) {
        $engItems = @($list | Where-Object { "$($_.Engine)" -ieq $eng } |
            Sort-Object -Property @{ Expression = { $_.Timestamp }; Descending = $true }, @{ Expression = { $_.Name }; Descending = $true })
        if ($engItems.Count -eq 0) { continue }
        $newestValid = @($engItems | Where-Object { $null -ne $_.IsValid -and [bool]$_.IsValid })
        $keepOne = if ($newestValid.Count -gt 0) { $newestValid[0] } else { $engItems[0] }
        if ($keepOne.PSObject.Properties.Name -contains 'Path' -and -not [string]::IsNullOrWhiteSpace("$($keepOne.Path)")) {
            $protectedPaths.Add(((Resolve-HardeningBackupFullPath -Path "$($keepOne.Path)").TrimEnd('\'))) | Out-Null
        }
    }

    $deleted = [System.Collections.Generic.List[object]]::new()
    $kept = [System.Collections.Generic.List[object]]::new()

    foreach ($b in $list) {
        $rawPath = if ($b.PSObject.Properties.Name -contains 'Path') { "$($b.Path)" } else { '' }
        $rawRoot = if ($b.PSObject.Properties.Name -contains 'Root') { "$($b.Root)" } else { '' }
        if ([string]::IsNullOrWhiteSpace($rawPath)) {
            $errMsg = if ($bg) { 'Отказ за изтриване: празен път до архив.' } else { 'Refused to delete: empty backup path.' }
            throw $errMsg
        }

        $fullPath = (Resolve-HardeningBackupFullPath -Path $rawPath).TrimEnd('\')
        $leaf = Split-Path -Leaf $fullPath
        $parent = (Split-Path -Parent $fullPath).TrimEnd('\')

        if (-not (Test-HardeningBackupArtifactName -Name $leaf)) {
            $errMsg = if ($bg) {
                "Отказ за изтриване: '$leaf' не съответства на шаблона за архивни имена."
            } else {
                "Refused to delete: '$leaf' does not match the backup name pattern."
            }
            throw $errMsg
        }

        $rootOk = $false
        if ($normAllowed.Count -gt 0) {
            $rootOk = $normAllowed.Contains($parent)
        } elseif (-not [string]::IsNullOrWhiteSpace($rawRoot)) {
            $normRoot = (Resolve-HardeningBackupFullPath -Path $rawRoot).TrimEnd('\')
            $rootOk = ($parent -ieq $normRoot)
        }

        if (-not $rootOk) {
            $errMsg = if ($bg) {
                "Отказ за изтриване: '$fullPath' е извън разрешените папки за архиви."
            } else {
                "Refused to delete: '$fullPath' is outside the scanned backup roots."
            }
            throw $errMsg
        }

        if ($protectedPaths.Contains($fullPath)) {
            $reason = if ($bg) {
                "Най-нов архив за $($b.Engine) (винаги се запазва)"
            } else {
                "Newest backup for $($b.Engine) (always kept)"
            }
            $kept.Add([pscustomobject]@{ Backup = $b; Reason = $reason })
            continue
        }

        if ($b.Timestamp -ge $cutoff) {
            $reason = if ($bg) {
                "В периода на съхранение ($OlderThanDays дни)"
            } else {
                "Within retention window ($OlderThanDays days)"
            }
            $kept.Add([pscustomobject]@{ Backup = $b; Reason = $reason })
            continue
        }

        $actionText = if ($bg) {
            "Изтриване на стар архив ($($b.Engine), $($b.Timestamp.ToString('yyyy-MM-dd HH:mm:ss')))"
        } else {
            "Delete old backup ($($b.Engine), $($b.Timestamp.ToString('yyyy-MM-dd HH:mm:ss')))"
        }
        if ($PSCmdlet.ShouldProcess($fullPath, $actionText)) {
            if (Test-Path -LiteralPath $fullPath) {
                Remove-Item -LiteralPath $fullPath -Recurse -Force -Confirm:$false -ErrorAction Stop
            }
            $deleted.Add($b)
        } else {
            $reason = if ($bg) { 'Пропуснато (WhatIf / Confirm)' } else { 'Skipped (WhatIf / Confirm)' }
            $kept.Add([pscustomobject]@{ Backup = $b; Reason = $reason })
        }
    }

    return [pscustomobject]@{
        Deleted = @($deleted)
        Kept    = @($kept)
    }
}

function Format-HardeningBackupSize {
    param([long]$Bytes)
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return "$Bytes B"
}

function Write-HardeningBackupTable {
    param(
        [object[]]$Backups,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    $list = @($Backups | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) {
        $msg = if ($bg) { 'Не са намерени архиви.' } else { 'No backups found.' }
        Write-Host $msg -ForegroundColor Yellow
        return
    }

    $rows = @(foreach ($b in $list) {
        $tsStr = $b.Timestamp.ToString('yyyy-MM-dd HH:mm:ss')
        $entStr = if ($null -eq $b.EntryCount) { '-' } else { "$($b.EntryCount)" }
        $szStr = Format-HardeningBackupSize -Bytes ([long]$b.SizeBytes)
        $statusStr = if ([bool]$b.IsValid) {
            if ($bg) { 'Валиден' } else { 'Valid' }
        } else {
            $pText = (@($b.Problems) -join '; ')
            if ($bg) { "НЕВАЛИДЕН: $pText" } else { "INVALID: $pText" }
        }
        if ($bg) {
            [pscustomobject]@{
                'Модул'            = $b.Engine
                'Дата и час'       = $tsStr
                'Име'              = $b.Name
                'Записи'           = $entStr
                'Размер'           = $szStr
                'Валидност/Проблеми' = $statusStr
                'Местоположение'   = $b.Root
            }
        } else {
            [pscustomobject]@{
                Engine           = $b.Engine
                Timestamp        = $tsStr
                Name             = $b.Name
                Entries          = $entStr
                Size             = $szStr
                'Valid/Problems' = $statusStr
                Location         = $b.Root
            }
        }
    })

    $tableText = ($rows | Format-Table -AutoSize | Out-String).TrimEnd()
    Write-Host $tableText
}

function Get-WrapperModeError {
    <#
      Pure validation for OS wrapper parameter combinations.
      Returns a bilingual error string when invalid, or $null when valid.
    #>
    param(
        [string]$Mode = 'Audit',
        [bool]$Review = $false,
        [string]$ApplyPlan,
        [string]$ExportGpo,
        [bool]$ExportIntune = $false,
        [bool]$ListBackups = $false,
        [bool]$HasRemoveBackupsOlderThan = $false,
        [int]$RemoveBackupsOlderThan = 0,
        [bool]$Latest = $false,
        [string]$BackupFile,
        [string]$BackupDir,
        [bool]$SavePlan = $false,
        [bool]$NoPrompt = $false,
        [bool]$Policy = $false,
        [bool]$Modular = $false,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')

    $exclusiveFlags = @(
        $Review,
        (-not [string]::IsNullOrWhiteSpace($ApplyPlan)),
        ($Mode -eq 'Rollback'),
        (-not [string]::IsNullOrWhiteSpace($ExportGpo)),
        $ExportIntune,
        $ListBackups,
        $HasRemoveBackupsOlderThan
    )
    $exclusiveCount = @($exclusiveFlags | Where-Object { $_ }).Count

    if ($exclusiveCount -gt 1) {
        if ($bg) {
            return '-Review, -ApplyPlan, -Mode Rollback, -ExportGpo, -ExportIntune, -ListBackups и -RemoveBackupsOlderThan са взаимно изключващи се — изберете само едно.'
        }
        return '-Review, -ApplyPlan, -Mode Rollback, -ExportGpo, -ExportIntune, -ListBackups, and -RemoveBackupsOlderThan are mutually exclusive - choose only one.'
    }

    if ($HasRemoveBackupsOlderThan -and $RemoveBackupsOlderThan -lt 1) {
        if ($bg) { return '-RemoveBackupsOlderThan трябва да бъде поне 1.' }
        return '-RemoveBackupsOlderThan must be at least 1.'
    }

    if ($Latest -and $Mode -ne 'Rollback') {
        if ($bg) { return '-Latest може да се използва само заедно с -Mode Rollback.' }
        return '-Latest can only be used together with -Mode Rollback.'
    }

    if ($Latest -and (-not [string]::IsNullOrWhiteSpace($BackupFile) -or -not [string]::IsNullOrWhiteSpace($BackupDir))) {
        if ($bg) { return '-Latest не може да се комбинира с -BackupFile или -BackupDir.' }
        return '-Latest cannot be combined with -BackupFile or -BackupDir.'
    }

    if (($SavePlan -or $NoPrompt) -and -not $Review) {
        if ($bg) { return '-SavePlan и -NoPrompt могат да се използват само заедно с -Review.' }
        return '-SavePlan and -NoPrompt can only be used together with -Review.'
    }

    if ($Mode -eq 'Apply' -and ($Review -or -not [string]::IsNullOrWhiteSpace($ApplyPlan) -or $ListBackups -or $HasRemoveBackupsOlderThan)) {
        if ($bg) {
            return '-Review / -ApplyPlan / -ListBackups / -RemoveBackupsOlderThan — не ги комбинирайте с -Mode Apply.'
        }
        return '-Review / -ApplyPlan / -ListBackups / -RemoveBackupsOlderThan: do not combine them with -Mode Apply.'
    }

    if ($Policy -and $Modular -and -not $Review -and [string]::IsNullOrWhiteSpace($ApplyPlan)) {
        if ($bg) { return 'Изберете -Policy или -Modular поотделно, или използвайте -Review за комбиниран преглед.' }
        return 'Choose -Policy or -Modular separately, or use -Review for a combined run.'
    }

    return $null
}

function Confirm-HardeningRollbackBackup {
    <#
      Runs Test-HardeningBackupIntegrity before any Rollback touches the system.
      Throws a clear bilingual error listing every problem if invalid.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('Registry', 'Policy', 'Modular')][string]$Engine,
        [string[]]$KnownProviders,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    $stub = [pscustomobject]@{
        Engine = $Engine
        Path   = $Path
        Name   = (Split-Path -Leaf $Path)
    }
    $check = Test-HardeningBackupIntegrity -Backup $stub -KnownProviders $KnownProviders -Language $Language
    if (-not $check.IsValid) {
        $listText = (@($check.Problems) -join "`n - ")
        $errMsg = if ($bg) {
            "Проверката за цялост на архива '$Path' се провали — Rollback е прекратен без промени:`n - $listText"
        } else {
            "Backup integrity check failed for '$Path' - Rollback aborted with no changes:`n - $listText"
        }
        throw $errMsg
    }
    return $check
}
