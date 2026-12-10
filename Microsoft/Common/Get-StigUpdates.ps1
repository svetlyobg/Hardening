<#
.SYNOPSIS
  Checks the public DoD Cyber Exchange STIG library (cyber.mil) for new and updated STIGs.
  Read-only by default: it only queries the catalog and writes reports to -OutDir.

.DESCRIPTION
  1. Downloads the current STIG catalog from the same public (guest) API that
     https://www.cyber.mil/stigs/downloads uses.
  2. Compares the STIG zips in the repo's files/ folder (e.g. U_MS_Windows_11_V2R11_STIG.zip)
     with the latest version in the catalog and shows which ones have a newer release.
  3. Compares the catalog with the previous run (stigs_baseline.json) and lists NEW / UPDATED entries.
  4. Optionally (-Download) saves the new/updated files to -OutDir\downloads (only from
     dl.dod.cyber.mil / dl.cyber.mil). Downloaded zips are never extracted or run.

  The baseline is updated only after everything else succeeded, so a failed run reports the
  same changes again next time.

.EXAMPLE
  .\Get-StigUpdates.ps1                       # relevant Windows/Microsoft STIGs, English
  .\Get-StigUpdates.ps1 -Language bg          # Bulgarian output
  .\Get-StigUpdates.ps1 -All                  # every entry in the STIG library
  .\Get-StigUpdates.ps1 -Keyword 'vmware','server 2025'
  .\Get-StigUpdates.ps1 -Download -WhatIf     # show what would be downloaded
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$Keyword = @(
        'Windows', 'Defender', 'Edge', 'Chrome', 'Firefox', 'IIS', 'Office', 'Microsoft 365',
        'Active Directory', 'SQL Server', '.NET'
    ),
    [switch]$All,
    [switch]$Download,
    [string]$OutDir,
    [string]$RepoStigDir,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)

$script:StigCatalogUri = 'https://www.cyber.mil/webruntime/api/apex/execute?language=en-US&asGuest=true&htmlEncode=false'
$script:StigUserAgent = 'Hardening-StigUpdateCheck/1.0 (PowerShell)'
$script:AllowedDownloadHosts = @('dl.dod.cyber.mil', 'dl.cyber.mil')
$script:StigChangeColumns = @('Status', 'Name', 'FileName', 'DownloadType', 'OldDate', 'UploadDate', 'DownloadLink')

# ---------- pure helpers (unit-tested; keep them above the dot-source guard) ----------

function ConvertTo-StigCleanText {
    param($Text)
    if ($null -eq $Text) { return '' }
    return ("$Text".Replace([string][char]0x200B, '').Replace([string][char]0xFEFF, '')).Trim()
}

function ConvertTo-StigCatalogEntry {
    param([Parameter(Mandatory)]$Item)
    [pscustomobject]@{
        Name         = ConvertTo-StigCleanText $Item.Name
        FileName     = ConvertTo-StigCleanText $Item.FileName
        DownloadType = ConvertTo-StigCleanText $Item.DownloadType
        UploadDate   = ConvertTo-StigCleanText $Item.UploadDate
        DownloadLink = ConvertTo-StigCleanText $Item.DownloadLink
    }
}

function ConvertFrom-StigBaselineJson {
    # Accepts the raw API response ({ returnValue: [...] }, as written by the old check_stigs scripts)
    # or a plain array of entries, and returns cleaned entries.
    param([string]$Json)
    if ([string]::IsNullOrWhiteSpace($Json)) { return @() }
    $raw = $Json | ConvertFrom-Json
    $list = if ($null -ne $raw.PSObject.Properties['returnValue']) { $raw.returnValue } else { $raw }
    return @(@($list) | Where-Object { $_ -and $_.Name } | ForEach-Object { ConvertTo-StigCatalogEntry $_ })
}

function Test-StigKeywordMatch {
    param(
        [Parameter(Mandatory)]$Entry,
        [string[]]$Keyword
    )
    $words = @($Keyword | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($words.Count -eq 0) { return $true }
    $text = "$($Entry.FileName) $($Entry.DownloadType)"
    foreach ($k in $words) {
        if ($text.IndexOf($k.Trim(), [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

function Compare-StigCatalog {
    # NEW = Name not in the old catalog; UPDATED = FileName, UploadDate or DownloadLink changed.
    param(
        [object[]]$Old,
        [object[]]$New
    )
    $oldMap = @{}
    foreach ($o in @($Old)) { if ($o -and $o.Name) { $oldMap["$($o.Name)"] = $o } }

    foreach ($n in @($New)) {
        if (-not $n -or -not $n.Name) { continue }
        if (-not $oldMap.ContainsKey("$($n.Name)")) {
            [pscustomobject]@{
                Status = 'NEW'; Name = $n.Name; FileName = $n.FileName; DownloadType = $n.DownloadType
                OldDate = ''; UploadDate = $n.UploadDate; DownloadLink = $n.DownloadLink
            }
            continue
        }
        $o = $oldMap["$($n.Name)"]
        if ($n.FileName -ne $o.FileName -or $n.UploadDate -ne $o.UploadDate -or $n.DownloadLink -ne $o.DownloadLink) {
            [pscustomobject]@{
                Status = 'UPDATED'; Name = $n.Name; FileName = $n.FileName; DownloadType = $n.DownloadType
                OldDate = $o.UploadDate; UploadDate = $n.UploadDate; DownloadLink = $n.DownloadLink
            }
        }
    }
}

function Get-StigFileLeaf {
    param([string]$FileOrUrl)
    if ([string]::IsNullOrWhiteSpace($FileOrUrl)) { return '' }
    $path = $FileOrUrl
    $uri = $null
    if ([Uri]::TryCreate($FileOrUrl, [UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -like 'http*') {
        $path = $uri.AbsolutePath
    }
    return [Uri]::UnescapeDataString(($path -split '[\\/]')[-1])
}

function Get-StigPackageVersion {
    # "U_MS_Windows_11_V2R11_STIG.zip" -> Major 2, Release 11, Text V2R11. $null when there is no VxRy.
    param([string]$FileOrUrl)
    $leaf = Get-StigFileLeaf $FileOrUrl
    if ($leaf -match '(?i)_V(\d+)R(\d+)(?=[_.])') {
        return [pscustomobject]@{ Major = [int]$Matches[1]; Release = [int]$Matches[2]; Text = "V$([int]$Matches[1])R$([int]$Matches[2])" }
    }
    return $null
}

function Get-StigPackageKey {
    # Version-free identity of a package: "U_MS_Windows_11_V2R11_STIG.zip" -> "u_ms_windows_11_stig.zip".
    param([string]$FileOrUrl)
    $leaf = Get-StigFileLeaf $FileOrUrl
    if ($leaf -notmatch '(?i)_V\d+R\d+(?=[_.])') { return $null }
    return ($leaf -replace '(?i)_V\d+R\d+(?=[_.])', '').ToLowerInvariant()
}

function Compare-StigVersion {
    # -1 = A older, 0 = same, 1 = A newer
    param([Parameter(Mandatory)]$A, [Parameter(Mandatory)]$B)
    if ($A.Major -ne $B.Major) { return [Math]::Sign($A.Major - $B.Major) }
    return [Math]::Sign($A.Release - $B.Release)
}

function Compare-RepoStigVersion {
    # For every versioned STIG zip in the repo, find the same package in the catalog and compare versions.
    param(
        [string[]]$RepoFile,
        [object[]]$Catalog
    )
    $latest = @{}
    foreach ($e in @($Catalog)) {
        $key = Get-StigPackageKey $e.DownloadLink
        $ver = Get-StigPackageVersion $e.DownloadLink
        if (-not $key -or -not $ver) { continue }
        if (-not $latest.ContainsKey($key) -or (Compare-StigVersion $ver $latest[$key].Version) -gt 0) {
            $latest[$key] = [pscustomobject]@{ Version = $ver; Entry = $e }
        }
    }

    foreach ($f in @($RepoFile)) {
        $key = Get-StigPackageKey $f
        $ver = Get-StigPackageVersion $f
        if (-not $key -or -not $ver) { continue }
        if (-not $latest.ContainsKey($key)) {
            [pscustomobject]@{ Package = (Get-StigFileLeaf $f); RepoVersion = $ver.Text; LatestVersion = ''; Status = 'NotInCatalog'; UploadDate = ''; DownloadLink = '' }
            continue
        }
        $cat = $latest[$key]
        $cmp = Compare-StigVersion $ver $cat.Version
        $status = if ($cmp -lt 0) { 'UpdateAvailable' } elseif ($cmp -gt 0) { 'RepoNewer' } else { 'UpToDate' }
        [pscustomobject]@{
            Package       = (Get-StigFileLeaf $f)
            RepoVersion   = $ver.Text
            LatestVersion = $cat.Version.Text
            Status        = $status
            UploadDate    = $cat.Entry.UploadDate
            DownloadLink  = $cat.Entry.DownloadLink
        }
    }
}

function Test-StigDownloadHost {
    param(
        [string]$Url,
        [string[]]$AllowedHost = $script:AllowedDownloadHosts
    )
    $uri = $null
    if (-not [Uri]::TryCreate(($Url -replace ' ', '%20'), [UriKind]::Absolute, [ref]$uri)) { return $false }
    if ($uri.Scheme -ne 'https') { return $false }
    return ($uri.Host.ToLowerInvariant() -in @($AllowedHost | ForEach-Object { $_.ToLowerInvariant() }))
}

if ($MyInvocation.InvocationName -eq '.') { return }

# ---------- main ----------
# Windows PowerShell 5.1 does not set $PSScriptRoot inside parameter defaults, so resolve the defaults here
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $OutDir) { $OutDir = Join-Path $here 'stig-updates' }
if (-not $RepoStigDir) { $RepoStigDir = Join-Path $here '..\..\files' }
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest in PowerShell 5.1 is much faster without the progress bar
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$msg = if ($Language -eq 'bg') {
    @{
        Fetching       = 'Изтегляне на каталога със STIG от cyber.mil...'
        NoData         = 'cyber.mil не върна данни (returnValue е празен). Базата не е променена. Ако проблемът продължава, вижте README, „Обновяване до по-нов STIG“.'
        Total          = 'Записи в каталога: {0} | след филтъра: {1}'
        RepoHeader     = 'STIG пакети в files/ спрямо най-новата версия в cyber.mil:'
        RepoNone       = 'В {0} няма STIG zip файлове с версия (VxRy).'
        ChangesHeader  = 'Нови / обновени записи спрямо предишната проверка: {0}'
        FirstRun       = 'Първа проверка: създадена е база с {0} записа. Отсега нататък ще се показват само промените.'
        NoChanges      = 'Няма нови или обновени записи от предишната проверка.'
        Reports        = 'Отчети: {0}'
        Downloading    = 'Теглене: {0}'
        DownloadAction = 'Изтегляне на STIG файл'
        SkipHost       = 'Пропуснат (домейнът не е разрешен за сваляне): {0}'
        SkipName       = 'Пропуснат (няма име на файл в линка): {0}'
        Downloaded     = 'Свалени файлове ({0}): {1}'
        NextStep       = 'Има по-нова версия. Сложете новия zip в files/ и прегенерирайте CSV файловете (вижте README, „Обновяване до по-нов STIG“).'
        Status         = @{ UpToDate = 'Актуален'; UpdateAvailable = 'Има нова версия'; RepoNewer = 'В репото е по-нов'; NotInCatalog = 'Няма го в каталога'; NEW = 'НОВ'; UPDATED = 'ОБНОВЕН' }
        RepoCols       = @('Пакет', 'В репото', 'В cyber.mil', 'Статус', 'Дата')
        ChangeCols     = @('Статус', 'Документ', 'Стара дата', 'Нова дата')
    }
} else {
    @{
        Fetching       = 'Downloading the STIG catalog from cyber.mil...'
        NoData         = 'cyber.mil returned no data (returnValue is empty). The baseline was not changed. If this keeps happening, see README, "Updating to a newer STIG".'
        Total          = 'Catalog entries: {0} | after filter: {1}'
        RepoHeader     = 'STIG packages in files/ compared with the latest version on cyber.mil:'
        RepoNone       = 'No versioned (VxRy) STIG zips found in {0}.'
        ChangesHeader  = 'New / updated entries since the previous check: {0}'
        FirstRun       = 'First check: created a baseline with {0} entries. From now on only changes are shown.'
        NoChanges      = 'No new or updated entries since the previous check.'
        Reports        = 'Reports: {0}'
        Downloading    = 'Downloading: {0}'
        DownloadAction = 'Download STIG file'
        SkipHost       = 'Skipped (host is not allowed for downloads): {0}'
        SkipName       = 'Skipped (no file name in the link): {0}'
        Downloaded     = 'Downloaded files ({0}): {1}'
        NextStep       = 'A newer release exists. Put the new zip in files/ and regenerate the CSVs (see README, "Updating to a newer STIG").'
        Status         = @{ UpToDate = 'Up to date'; UpdateAvailable = 'Update available'; RepoNewer = 'Repo is newer'; NotInCatalog = 'Not in catalog'; NEW = 'NEW'; UPDATED = 'UPDATED' }
        RepoCols       = @('Package', 'Repo', 'cyber.mil', 'Status', 'Date')
        ChangeCols     = @('Status', 'Document', 'Old date', 'New date')
    }
}
$statusColor = @{ UpToDate = 'Green'; UpdateAvailable = 'Yellow'; RepoNewer = 'Cyan'; NotInCatalog = 'DarkGray'; NEW = 'Green'; UPDATED = 'Yellow' }

function Write-StigTable {
    param([object[]]$Rows, [string[]]$Header, [string[]]$Property, [string]$StatusProperty)
    $widths = for ($i = 0; $i -lt $Property.Count; $i++) {
        $p = $Property[$i]
        (@($Header[$i].Length) + @($Rows | ForEach-Object { "$($_.$p)".Length }) | Measure-Object -Maximum).Maximum
    }
    Write-Host (($(for ($i = 0; $i -lt $Property.Count; $i++) { $Header[$i].PadRight($widths[$i]) }) -join '  '))
    Write-Host (($(for ($i = 0; $i -lt $Property.Count; $i++) { '-' * $widths[$i] }) -join '  '))
    foreach ($r in $Rows) {
        for ($i = 0; $i -lt $Property.Count; $i++) {
            $p = $Property[$i]
            $cell = "$($r.$p)".PadRight($widths[$i])
            $sep = if ($i -lt $Property.Count - 1) { '  ' } else { '' }
            if ($p -eq $StatusProperty -and $statusColor.ContainsKey("$($r.RawStatus)")) {
                Write-Host ($cell + $sep) -NoNewline -ForegroundColor $statusColor["$($r.RawStatus)"]
            } else {
                Write-Host ($cell + $sep) -NoNewline
            }
        }
        Write-Host ''
    }
}

# 1. Previous baseline
$baselineFile = Join-Path $OutDir 'stigs_baseline.json'
$firstRun = -not (Test-Path -LiteralPath $baselineFile)
$oldEntries = if ($firstRun) { @() } else { ConvertFrom-StigBaselineJson (Get-Content -LiteralPath $baselineFile -Raw -Encoding UTF8) }

# 2. Current catalog
Write-Host $msg.Fetching -ForegroundColor Cyan
$body = @{
    namespace      = ''
    classname      = '@udd/01pRw0000002mOj'
    method         = 'getCyberDocumentCatalogByDocumentLibrary'
    params         = @{ documentLibrary = 'STIGs' }
    cacheable      = $false
    isContinuation = $false
} | ConvertTo-Json -Depth 5 -Compress
$response = Invoke-RestMethod -Uri $script:StigCatalogUri -Method Post -Body $body `
    -ContentType 'application/json; charset=utf-8' -Headers @{ Origin = 'https://www.cyber.mil' } `
    -UserAgent $script:StigUserAgent -UseBasicParsing -TimeoutSec 120
$catalog = @(@($response.returnValue) | Where-Object { $_ -and $_.Name } | ForEach-Object { ConvertTo-StigCatalogEntry $_ })
if ($catalog.Count -eq 0) { throw $msg.NoData }

$filterWords = if ($All) { @() } else { $Keyword }
$filtered = @($catalog | Where-Object { Test-StigKeywordMatch -Entry $_ -Keyword $filterWords })
$oldFiltered = @($oldEntries | Where-Object { Test-StigKeywordMatch -Entry $_ -Keyword $filterWords })
$changes = @(Compare-StigCatalog -Old $oldFiltered -New $filtered)
Write-Host ($msg.Total -f $catalog.Count, $filtered.Count)

# 3. Repo STIG zips vs latest catalog versions (always against the full catalog)
Write-Host ''
$repoFiles = if (Test-Path -LiteralPath $RepoStigDir) { @(Get-ChildItem -LiteralPath $RepoStigDir -Filter '*.zip' -File | Select-Object -ExpandProperty Name) } else { @() }
$repoRows = @(Compare-RepoStigVersion -RepoFile $repoFiles -Catalog $catalog | Sort-Object Package)
if ($repoRows.Count -gt 0) {
    Write-Host $msg.RepoHeader -ForegroundColor Cyan
    $shown = $repoRows | ForEach-Object {
        [pscustomobject]@{ Package = $_.Package; RepoVersion = $_.RepoVersion; LatestVersion = $_.LatestVersion; Status = $msg.Status[$_.Status]; UploadDate = $_.UploadDate; RawStatus = $_.Status }
    }
    Write-StigTable -Rows $shown -Header $msg.RepoCols -Property 'Package', 'RepoVersion', 'LatestVersion', 'Status', 'UploadDate' -StatusProperty 'Status'
    if (@($repoRows | Where-Object Status -eq 'UpdateAvailable').Count -gt 0) {
        Write-Host $msg.NextStep -ForegroundColor Yellow
    }
} else {
    Write-Host ($msg.RepoNone -f $RepoStigDir) -ForegroundColor DarkGray
}

# 4. Reports
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force -WhatIf:$false -Confirm:$false | Out-Null }
$allCsv = Join-Path $OutDir 'stigs_all.csv'
$changesCsv = Join-Path $OutDir 'stigs_new_and_updated.csv'
$linksTxt = Join-Path $OutDir 'stigs_new_links.txt'
$repoCsv = Join-Path $OutDir 'stigs_repo_versions.csv'
$filtered | Select-Object Name, FileName, DownloadType, UploadDate, DownloadLink |
    Export-Csv -LiteralPath $allCsv -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
if ($changes.Count -gt 0) {
    $changes | Select-Object $script:StigChangeColumns | Export-Csv -LiteralPath $changesCsv -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
} else {
    ('"' + ($script:StigChangeColumns -join '","') + '"') | Set-Content -LiteralPath $changesCsv -Encoding UTF8 -WhatIf:$false -Confirm:$false
}
Set-Content -LiteralPath $linksTxt -Value @($changes | ForEach-Object { $_.DownloadLink }) -Encoding UTF8 -WhatIf:$false -Confirm:$false
$repoRows | Export-Csv -LiteralPath $repoCsv -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false

Write-Host ''
if ($firstRun) {
    Write-Host ($msg.FirstRun -f $catalog.Count) -ForegroundColor Cyan
} elseif ($changes.Count -eq 0) {
    Write-Host $msg.NoChanges -ForegroundColor Green
} else {
    Write-Host ($msg.ChangesHeader -f $changes.Count) -ForegroundColor Cyan
    $shown = $changes | ForEach-Object {
        [pscustomobject]@{ Status = $msg.Status[$_.Status]; FileName = $_.FileName; OldDate = $_.OldDate; UploadDate = $_.UploadDate; RawStatus = $_.Status }
    }
    Write-StigTable -Rows $shown -Header $msg.ChangeCols -Property 'Status', 'FileName', 'OldDate', 'UploadDate' -StatusProperty 'Status'
}

# 5. Optional download (stops on the first error, so the baseline below is not updated)
if ($Download -and $changes.Count -gt 0) {
    $downloadDir = Join-Path $OutDir 'downloads'
    $saved = @()
    foreach ($c in $changes) {
        if (-not (Test-StigDownloadHost $c.DownloadLink)) { Write-Warning ($msg.SkipHost -f $c.DownloadLink); continue }
        $uri = [Uri]($c.DownloadLink -replace ' ', '%20')
        $name = [IO.Path]::GetFileName([Uri]::UnescapeDataString($uri.AbsolutePath))
        if ([string]::IsNullOrWhiteSpace($name)) { Write-Warning ($msg.SkipName -f $c.DownloadLink); continue }
        $dest = Join-Path $downloadDir $name
        if ($PSCmdlet.ShouldProcess($c.DownloadLink, $msg.DownloadAction)) {
            if (-not (Test-Path -LiteralPath $downloadDir)) { New-Item -ItemType Directory -Path $downloadDir -Force | Out-Null }
            Write-Host ($msg.Downloading -f $name)
            Invoke-WebRequest -Uri $uri -UserAgent $script:StigUserAgent -OutFile "$dest.part" -UseBasicParsing -TimeoutSec 600
            Move-Item -LiteralPath "$dest.part" -Destination $dest -Force
            $saved += $dest
        }
    }
    if ($saved.Count -gt 0) { Write-Host ($msg.Downloaded -f $saved.Count, $downloadDir) -ForegroundColor Green }
}

# 6. Update the baseline last, atomically (the whole catalog, so a later keyword change still compares correctly).
#    With -WhatIf nothing was downloaded, so keep the old baseline and report the same changes next time.
if (-not $WhatIfPreference) {
    ConvertTo-Json -InputObject @($catalog) -Depth 3 | Set-Content -LiteralPath "$baselineFile.tmp" -Encoding UTF8 -Confirm:$false
    Move-Item -LiteralPath "$baselineFile.tmp" -Destination $baselineFile -Force -Confirm:$false
}
Write-Host ($msg.Reports -f $OutDir) -ForegroundColor DarkGray
