<#
.SYNOPSIS
  Shared backup discovery, integrity validation, latest selection, retention cleanup,
  and wrapper mode validation helpers for Hardening engines.
.DESCRIPTION
  Pure, testable functions with no side effects when dot-sourced.
  Supports Registry (backup-yyyyMMdd-HHmmss.json), Policy (policy-backup-yyyyMMdd-HHmmss/),
  and Modular (modular-backup-yyyyMMdd-HHmmss/) backups.
#>

. (Join-Path $PSScriptRoot 'Get-HardeningString.ps1')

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
    $text = Get-HardeningStringTable -Name 'Backup' -Language $Language
    $problems = [System.Collections.Generic.List[string]]::new()

    $path = if ($Backup.PSObject.Properties.Name -contains 'Path') { "$($Backup.Path)" } else { '' }
    $engine = if ($Backup.PSObject.Properties.Name -contains 'Engine') { "$($Backup.Engine)" } else { '' }
    $leaf = if (-not [string]::IsNullOrWhiteSpace($path)) { Split-Path -Leaf $path } else { '' }

    if ([string]::IsNullOrWhiteSpace($path)) {
        $problems.Add($text.PathEmpty)
        return [pscustomobject]@{ IsValid = $false; Problems = @($problems) }
    }

    $parsedName = ConvertFrom-HardeningBackupName -Name $leaf
    if ($null -eq $parsedName) {
        $problems.Add(($text.BadName -f $leaf))
    } elseif (-not [string]::IsNullOrWhiteSpace($engine) -and $parsedName.Engine -ine $engine) {
        $problems.Add(($text.EngineMismatch -f $leaf, $parsedName.Engine, $engine))
    }

    if ([string]::IsNullOrWhiteSpace($engine) -and $null -ne $parsedName) {
        $engine = $parsedName.Engine
    }

    if (-not (Test-Path -LiteralPath $path)) {
        $problems.Add(($text.PathMissing -f $path))
        return [pscustomobject]@{ IsValid = $false; Problems = @($problems) }
    }

    switch ($engine) {
        'Registry' {
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
                $problems.Add(($text.RegistryNotFile -f $path))
                break
            }

            $tmpFile = "$path.tmp"
            if (Test-Path -LiteralPath $tmpFile) {
                $problems.Add(($text.RegistryTmpFile -f $leaf))
            }

            $raw = $null
            try {
                $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop
            } catch {
                $problems.Add(($text.RegistryUnreadable -f $_.Exception.Message))
                break
            }

            if ([string]::IsNullOrWhiteSpace($raw)) {
                $problems.Add($text.RegistryEmpty)
                break
            }

            $parsed = $null
            try {
                $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
            } catch {
                $problems.Add(($text.RegistryBadJson -f $_.Exception.Message))
                break
            }

            $entries = @($parsed | Where-Object { $null -ne $_ })
            if ($entries.Count -eq 0) {
                $problems.Add($text.RegistryNoEntries)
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
                    $problems.Add(($text.EntryBadPath -f $idx, $ePath))
                }
                if ([string]::IsNullOrWhiteSpace($eName)) {
                    $problems.Add(($text.EntryNoName -f $idx))
                }
                if (-not $hasOld) {
                    $problems.Add(($text.EntryNoOld -f $idx))
                }
                if ([string]::IsNullOrWhiteSpace($eType) -or ($script:ValidRegistryBackupTypes -notcontains $eType)) {
                    $problems.Add(($text.EntryBadType -f $idx, $eType))
                }
                if ($propNames -contains 'Scope' -and -not [string]::IsNullOrWhiteSpace("$($e.Scope)")) {
                    $eScope = "$($e.Scope)"
                    if ($script:ValidRegistryBackupScopes -notcontains $eScope) {
                        $problems.Add(($text.EntryBadScope -f $idx, $eScope))
                    }
                }
            }
        }

        'Policy' {
            if (-not (Test-Path -LiteralPath $path -PathType Container)) {
                $problems.Add(($text.PolicyNotDirectory -f $path))
                break
            }

            $tmpFiles = @(Get-ChildItem -LiteralPath $path -Filter '*.tmp' -File -Force -ErrorAction SilentlyContinue)
            foreach ($tf in $tmpFiles) {
                $problems.Add(($text.PolicyTmpFile -f $tf.Name))
            }

            $auditFile = Join-Path $path 'audit.csv'
            $secFile = Join-Path $path 'secpol.inf'

            if (-not (Test-Path -LiteralPath $auditFile -PathType Leaf)) {
                $problems.Add($text.AuditCsvMissing)
            } else {
                $auditLines = @(Get-Content -LiteralPath $auditFile -ErrorAction SilentlyContinue | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                if ($auditLines.Count -eq 0) {
                    $problems.Add($text.AuditCsvEmpty)
                } else {
                    $header = "$($auditLines[0])"
                    if ($header -notmatch '(?i)Machine\s+Name' -or $header -notmatch '(?i)Subcategory') {
                        $problems.Add($text.AuditCsvBadHeader)
                    }
                }
            }

            if (-not (Test-Path -LiteralPath $secFile -PathType Leaf)) {
                $problems.Add($text.SecPolMissing)
            } else {
                $secLines = @(Get-Content -LiteralPath $secFile -ErrorAction SilentlyContinue)
                $nonEmptySec = @($secLines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                if ($nonEmptySec.Count -eq 0) {
                    $problems.Add($text.SecPolEmpty)
                } elseif (@($secLines | Where-Object { $_ -match '^\s*\[[^\]]+\]\s*$' }).Count -eq 0) {
                    $problems.Add($text.SecPolNoSection)
                }
            }
        }

        'Modular' {
            if (-not (Test-Path -LiteralPath $path -PathType Container)) {
                $problems.Add(($text.ModularNotDirectory -f $path))
                break
            }

            $tmpFiles = @(Get-ChildItem -LiteralPath $path -Recurse -Filter '*.tmp' -File -Force -ErrorAction SilentlyContinue)
            foreach ($tf in $tmpFiles) {
                $relTmp = $tf.FullName.Substring($path.Length).TrimStart('\', '/')
                $problems.Add(($text.ModularTmpFile -f $relTmp))
            }

            $manifestPath = Join-Path $path 'manifest.json'
            if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
                $problems.Add($text.ManifestMissing)
                break
            }

            $raw = $null
            try {
                $raw = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 -ErrorAction Stop
            } catch {
                $problems.Add(($text.ManifestUnreadable -f $_.Exception.Message))
                break
            }

            if ([string]::IsNullOrWhiteSpace($raw)) {
                $problems.Add($text.ManifestEmpty)
                break
            }

            $manifest = $null
            try {
                $manifest = $raw | ConvertFrom-Json -ErrorAction Stop
            } catch {
                $problems.Add(($text.ManifestBadJson -f $_.Exception.Message))
                break
            }

            if ($null -eq $manifest -or -not ($manifest.PSObject.Properties.Name -contains 'Entries')) {
                $problems.Add($text.ManifestNoEntries)
                break
            }

            $entries = @($manifest.Entries | Where-Object { $null -ne $_ })
            if ($entries.Count -eq 0) {
                $problems.Add($text.ManifestEmptyEntries)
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
                    $problems.Add(($text.EntryUnknownProvider -f $idx, $prov))
                }

                # Check any explicit config-file snapshot reference stored on the entry
                foreach ($snapProp in @('SnapshotFile', 'BackupFile', 'ConfigSnapshot')) {
                    if ($propNames -contains $snapProp -and -not [string]::IsNullOrWhiteSpace("$($e.$snapProp)")) {
                        $snapRef = "$($e.$snapProp)"
                        $snapFull = (Resolve-HardeningBackupFullPath -Path (Join-Path $path $snapRef))
                        $insideDir = $snapFull.StartsWith("$fullBackupDir\", [System.StringComparison]::OrdinalIgnoreCase)
                        if (-not $insideDir -or -not (Test-Path -LiteralPath $snapFull -PathType Leaf)) {
                            $problems.Add(($text.EntryBadSnapshot -f $idx, $snapRef))
                        }
                    }
                }
            }

            # Check IIS config-file snapshot directory if present
            $iisDir = Join-Path $path 'iis-config'
            if (Test-Path -LiteralPath $iisDir -PathType Container) {
                $iisIndexPath = Join-Path $iisDir 'index.json'
                if (-not (Test-Path -LiteralPath $iisIndexPath -PathType Leaf)) {
                    $problems.Add($text.IisIndexMissing)
                } else {
                    try {
                        $iisIdx = Get-Content -LiteralPath $iisIndexPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                        $fullIisDir = (Resolve-HardeningBackupFullPath -Path $iisDir).TrimEnd('\')
                        foreach ($f in @($iisIdx.Files)) {
                            if ($null -eq $f -or -not [bool]$f.Existed) { continue }
                            $copyName = "$($f.Copy)"
                            if ([string]::IsNullOrWhiteSpace($copyName)) {
                                $problems.Add(($text.IisNoCopyName -f $f.Path))
                                continue
                            }
                            $copyFull = (Resolve-HardeningBackupFullPath -Path (Join-Path $iisDir $copyName))
                            $insideIis = $copyFull.StartsWith("$fullIisDir\", [System.StringComparison]::OrdinalIgnoreCase)
                            if (-not $insideIis -or -not (Test-Path -LiteralPath $copyFull -PathType Leaf)) {
                                $problems.Add(($text.IisCopyMissing -f $copyName))
                            }
                        }
                    } catch {
                        $problems.Add(($text.IisIndexBadJson -f $_.Exception.Message))
                    }
                }
            }
        }

        default {
            $problems.Add(($text.UnknownEngine -f $engine))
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
    $text = Get-HardeningStringTable -Name 'Backup' -Language $Language
    $seenRoots = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($r in @($Root)) {
        if ([string]::IsNullOrWhiteSpace($r)) { continue }
        $normRoot = try { (Resolve-HardeningBackupFullPath -Path $r).TrimEnd('\') } catch { $r.TrimEnd('\') }
        if (-not $seenRoots.Add($normRoot)) { continue }

        if (-not (Test-Path -LiteralPath $normRoot -PathType Container)) {
            $warnMsg = $text.RootMissing -f $normRoot
            Write-Warning $warnMsg
            continue
        }

        $items = $null
        try {
            $items = @(Get-ChildItem -LiteralPath $normRoot -Force -ErrorAction Stop)
        } catch {
            $warnMsg = $text.RootUnreadable -f $normRoot, $_.Exception.Message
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
    $text = Get-HardeningStringTable -Name 'Backup' -Language $Language
    if ($OlderThanDays -lt 1) {
        $errMsg = $text.RetentionTooSmall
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
            $errMsg = $text.DeleteEmptyPath
            throw $errMsg
        }

        $fullPath = (Resolve-HardeningBackupFullPath -Path $rawPath).TrimEnd('\')
        $leaf = Split-Path -Leaf $fullPath
        $parent = (Split-Path -Parent $fullPath).TrimEnd('\')

        if (-not (Test-HardeningBackupArtifactName -Name $leaf)) {
            $errMsg = $text.DeleteBadName -f $leaf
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
            $errMsg = $text.DeleteOutsideRoot -f $fullPath
            throw $errMsg
        }

        if ($protectedPaths.Contains($fullPath)) {
            $reason = $text.KeptNewest -f $b.Engine
            $kept.Add([pscustomobject]@{ Backup = $b; Reason = $reason })
            continue
        }

        if ($b.Timestamp -ge $cutoff) {
            $reason = $text.KeptInRetention -f $OlderThanDays
            $kept.Add([pscustomobject]@{ Backup = $b; Reason = $reason })
            continue
        }

        $actionText = $text.DeleteAction -f $b.Engine, $b.Timestamp.ToString('yyyy-MM-dd HH:mm:ss')
        if ($PSCmdlet.ShouldProcess($fullPath, $actionText)) {
            if (Test-Path -LiteralPath $fullPath) {
                Remove-Item -LiteralPath $fullPath -Recurse -Force -Confirm:$false -ErrorAction Stop
            }
            $deleted.Add($b)
        } else {
            $reason = $text.KeptSkipped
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
    $text = Get-HardeningStringTable -Name 'Backup' -Language $Language
    $list = @($Backups | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) {
        $msg = $text.NoBackups
        Write-Host $msg -ForegroundColor Yellow
        return
    }

    $rows = @(foreach ($b in $list) {
        $tsStr = $b.Timestamp.ToString('yyyy-MM-dd HH:mm:ss')
        $entStr = if ($null -eq $b.EntryCount) { '-' } else { "$($b.EntryCount)" }
        $szStr = Format-HardeningBackupSize -Bytes ([long]$b.SizeBytes)
        $statusStr = if ([bool]$b.IsValid) {
            $text.StatusValid
        } else {
            $pText = (@($b.Problems) -join '; ')
            $text.StatusInvalid -f $pText
        }
        $row = [ordered]@{}
        $row[$text.ColumnEngine] = $b.Engine
        $row[$text.ColumnTimestamp] = $tsStr
        $row[$text.ColumnName] = $b.Name
        $row[$text.ColumnEntries] = $entStr
        $row[$text.ColumnSize] = $szStr
        $row[$text.ColumnStatus] = $statusStr
        $row[$text.ColumnLocation] = $b.Root
        [pscustomobject]$row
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
    $text = Get-HardeningStringTable -Name 'Backup' -Language $Language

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
        return $text.ModeExclusive
    }

    if ($HasRemoveBackupsOlderThan -and $RemoveBackupsOlderThan -lt 1) {
        return $text.ModeRetentionTooSmall
    }

    if ($Latest -and $Mode -ne 'Rollback') {
        return $text.ModeLatestNeedsRollback
    }

    if ($Latest -and (-not [string]::IsNullOrWhiteSpace($BackupFile) -or -not [string]::IsNullOrWhiteSpace($BackupDir))) {
        return $text.ModeLatestWithBackup
    }

    if (($SavePlan -or $NoPrompt) -and -not $Review) {
        return $text.ModeReviewOnlyFlags
    }

    if ($Mode -eq 'Apply' -and ($Review -or -not [string]::IsNullOrWhiteSpace($ApplyPlan) -or $ListBackups -or $HasRemoveBackupsOlderThan)) {
        return $text.ModeApplyConflict
    }

    if ($Policy -and $Modular -and -not $Review -and [string]::IsNullOrWhiteSpace($ApplyPlan)) {
        return $text.ModePolicyAndModular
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
    $text = Get-HardeningStringTable -Name 'Backup' -Language $Language
    $stub = [pscustomobject]@{
        Engine = $Engine
        Path   = $Path
        Name   = (Split-Path -Leaf $Path)
    }
    $check = Test-HardeningBackupIntegrity -Backup $stub -KnownProviders $KnownProviders -Language $Language
    if (-not $check.IsValid) {
        $listText = (@($check.Problems) -join "`n - ")
        $errMsg = $text.RollbackCheckFailed -f $Path, "`n - $listText"
        throw $errMsg
    }
    return $check
}
