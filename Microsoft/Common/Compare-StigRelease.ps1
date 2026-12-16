<#
.SYNOPSIS
  Compares two DISA STIG releases (XCCDF XML / zip) and/or generated settings CSVs.
  Read-only: never modifies the system or the repository's CSVs.

.DESCRIPTION
  Reads two STIG releases (.zip containing *-xccdf.xml, or a standalone .xml) and/or two
  generated settings CSVs (stig-settings.csv / policy-settings.csv) and reports:
    - Rules added and removed (matched by VulnId)
    - Rules whose severity changed (CAT1/CAT2/CAT3), listed first
    - Rules whose StigId, Title, CheckText, or FixText changed (after whitespace normalisation)
    - Rules whose only change is the RuleId revision (counted by default; listed with -IncludeRevisionOnly)
    - Expected-value, severity, and renumbering changes in generated settings CSVs

  Typical new-release workflow:
    1. .\Get-StigUpdates.ps1 -Download
    2. .\Compare-StigRelease.ps1 -Old .\files\Old.zip -New .\files\New.zip -MarkdownPath .\stig-diff.md
    3. .\Convert-StigToCsv.ps1 -XccdfFile <new-xccdf.xml> -OutDir <temp> -Prefix stig
    4. .\Compare-StigRelease.ps1 -OldSettings '..\Windows 11\stig-settings.csv' -NewSettings <temp>\stig-settings.csv
    5. Copy the regenerated CSVs and review git diff.

.EXAMPLE
  .\Compare-StigRelease.ps1 -Old ..\..\files\U_MS_Windows_10_V2R2_STIG.zip -New ..\..\files\U_MS_Windows_10_V3R6_STIG.zip

.EXAMPLE
  .\Compare-StigRelease.ps1 -Old .\old.zip -New .\new.zip -Benchmark Site -MarkdownPath .\iis-diff.md

.EXAMPLE
  .\Compare-StigRelease.ps1 -OldSettings '..\Windows 10\stig-settings.csv' -NewSettings "$env:TEMP\stig-settings.csv"
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Old,
    [string]$New,
    [string]$Benchmark,
    [string]$OldSettings,
    [string]$NewSettings,
    [string]$MarkdownPath,
    [switch]$IncludeRevisionOnly,
    [ValidateSet('en', 'bg')][string]$Language = 'en',
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

# ---------- pure helpers (unit-tested; keep them above the dot-source guard) ----------

$script:StigSeverityMap = @{
    high   = 'CAT1'
    medium = 'CAT2'
    low    = 'CAT3'
}

$script:StigSeverityRank = @{
    CAT1 = 3
    CAT2 = 2
    CAT3 = 1
}

function Resolve-StigReleasePath {
    param([Parameter(Mandatory)][string]$Path)
    $psPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    return [IO.Path]::GetFullPath($psPath)
}

function Get-StigReleaseParameterError {
    param(
        [string]$Old,
        [string]$New,
        [string]$OldSettings,
        [string]$NewSettings,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $hasOld = -not [string]::IsNullOrWhiteSpace($Old)
    $hasNew = -not [string]::IsNullOrWhiteSpace($New)
    $hasOldSettings = -not [string]::IsNullOrWhiteSpace($OldSettings)
    $hasNewSettings = -not [string]::IsNullOrWhiteSpace($NewSettings)

    if ($hasOld -xor $hasNew) {
        if ($Language -eq 'bg') {
            return 'Параметрите -Old и -New трябва да се подават заедно.'
        }
        return 'Both -Old and -New must be provided together.'
    }

    if ($hasOldSettings -xor $hasNewSettings) {
        if ($Language -eq 'bg') {
            return 'Параметрите -OldSettings и -NewSettings трябва да се подават заедно.'
        }
        return 'Both -OldSettings and -NewSettings must be provided together.'
    }

    if (-not $hasOld -and -not $hasOldSettings) {
        if ($Language -eq 'bg') {
            return 'Подайте -Old и -New (STIG .zip/.xml или .csv) и/или -OldSettings и -NewSettings.'
        }
        return 'Provide -Old and -New (STIG .zip/.xml or .csv) and/or -OldSettings and -NewSettings.'
    }

    if ($hasOld -and $hasNew) {
        $oldIsCsv = $Old.Trim().EndsWith('.csv', [StringComparison]::OrdinalIgnoreCase)
        $newIsCsv = $New.Trim().EndsWith('.csv', [StringComparison]::OrdinalIgnoreCase)
        if ($oldIsCsv -xor $newIsCsv) {
            if ($Language -eq 'bg') {
                return 'И двата файла -Old и -New трябва да са от един и същи вид (STIG .zip/.xml или .csv).'
            }
            return 'Both -Old and -New must be the same kind of input (STIG .zip/.xml or .csv).'
        }
        if ($oldIsCsv -and $hasOldSettings) {
            if ($Language -eq 'bg') {
                return 'Когато -Old и -New са .csv файлове, не подавайте отделно -OldSettings и -NewSettings.'
            }
            return 'Do not also specify -OldSettings/-NewSettings when -Old and -New are .csv files.'
        }
    }

    return $null
}

function Get-StigReleaseXccdfEntry {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$EntryNames,
        [string]$Benchmark,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $candidates = @(
        foreach ($name in @($EntryNames)) {
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            if ($name.EndsWith('/') -or $name.EndsWith('\')) { continue }
            if ($name -match '(?i)(^|[/\\])[^/\\]*Supporting_Documents([/\\]|$)') { continue }
            if ($name.EndsWith('-xccdf.xml', [StringComparison]::OrdinalIgnoreCase)) {
                $name
            }
        }
    )

    if ($candidates.Count -eq 0) {
        if ($Language -eq 'bg') {
            throw 'В архива не е намерен *-xccdf.xml файл.'
        }
        throw 'No *-xccdf.xml entry found in the archive.'
    }

    if (-not [string]::IsNullOrWhiteSpace($Benchmark)) {
        $needle = $Benchmark.Trim()
        $matched = @($candidates | Where-Object { $_.IndexOf($needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
        if ($matched.Count -eq 0) {
            $listed = $candidates -join ', '
            if ($Language -eq 'bg') {
                throw "Нито един XCCDF файл не съвпада с -Benchmark '$needle'. Налични: $listed"
            }
            throw "No XCCDF entry matched -Benchmark '$needle'. Available: $listed"
        }
        if ($matched.Count -gt 1) {
            $listed = $matched -join ', '
            if ($Language -eq 'bg') {
                throw "Няколко XCCDF файла съвпадат с -Benchmark '$needle': $listed"
            }
            throw "Multiple XCCDF entries matched -Benchmark '$needle': $listed"
        }
        return $matched[0]
    }

    if ($candidates.Count -gt 1) {
        $listed = $candidates -join ', '
        if ($Language -eq 'bg') {
            throw "В архива има няколко XCCDF файла. Изберете един с -Benchmark. Налични: $listed"
        }
        throw "Multiple XCCDF entries found in archive. Specify -Benchmark to pick one. Available: $listed"
    }

    return $candidates[0]
}

function ConvertTo-StigComparableText {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $normalized = $Text -replace "`r`n?", "`n"
    $normalized = $normalized -replace '\s+', ' '
    return $normalized.Trim()
}

function Format-StigReleaseLabel {
    param([Parameter(Mandatory)]$Header)
    $ver = if ($Header.Version) { "$($Header.Version)".Trim() } else { '' }
    $rel = if ($Header.Release) { "$($Header.Release)".Trim() } else { '' }
    if ($ver -and $rel -match '(?i)Release:\s*(\d+)(?:\s+Benchmark Date:\s*(.+))?') {
        $relNum = $Matches[1]
        $datePart = if ($Matches[2]) { $Matches[2].Trim() } else { '' }
        if ($datePart) {
            return "V${ver}R${relNum} ($datePart)"
        }
        return "V${ver}R${relNum}"
    }
    if ($ver -and $rel) {
        return "V$ver ($rel)"
    }
    if ($ver) {
        return "V$ver"
    }
    if ($rel) {
        return $rel
    }
    if ($Header.FileName) {
        return "$($Header.FileName)"
    }
    return 'Unknown'
}

function ConvertTo-StigReleaseRule {
    param(
        [Parameter(Mandatory)][System.Xml.XmlElement]$GroupNode,
        [Parameter(Mandatory)][System.Xml.XmlNamespaceManager]$NamespaceManager
    )
    $ruleNode = $GroupNode.SelectSingleNode('x:Rule', $NamespaceManager)
    if ($null -eq $ruleNode) { return $null }

    $vulnId = $GroupNode.GetAttribute('id').Trim()
    $ruleId = $ruleNode.GetAttribute('id').Trim()
    $ruleBase = $ruleId
    $ruleRevision = ''
    if ($ruleId -match '^(.+?)r(\d+)_rule$') {
        $ruleBase = $Matches[1]
        $ruleRevision = $Matches[2]
    }

    $rawSev = $ruleNode.GetAttribute('severity').Trim().ToLowerInvariant()
    $severity = if ($script:StigSeverityMap.ContainsKey($rawSev)) {
        $script:StigSeverityMap[$rawSev]
    } elseif ($rawSev) {
        $rawSev.ToUpperInvariant()
    } else {
        'UNKNOWN'
    }

    $stigIdNode = $ruleNode.SelectSingleNode('x:version', $NamespaceManager)
    $titleNode = $ruleNode.SelectSingleNode('x:title', $NamespaceManager)
    $checkNode = $ruleNode.SelectSingleNode('x:check/x:check-content', $NamespaceManager)
    $fixNode = $ruleNode.SelectSingleNode('x:fixtext', $NamespaceManager)

    return [pscustomobject]@{
        VulnId       = $vulnId
        RuleId       = $ruleId
        RuleBase     = $ruleBase
        RuleRevision = $ruleRevision
        StigId       = if ($null -ne $stigIdNode) { $stigIdNode.InnerText.Trim() } else { '' }
        Severity     = $severity
        Title        = if ($null -ne $titleNode) { $titleNode.InnerText.Trim() } else { '' }
        CheckText    = if ($null -ne $checkNode) { $checkNode.InnerText } else { '' }
        FixText      = if ($null -ne $fixNode) { $fixNode.InnerText } else { '' }
    }
}

function Read-StigReleaseXccdf {
    [CmdletBinding()]
    param(
        [string]$Path,
        [string]$XmlContent,
        [System.IO.Stream]$Stream,
        [string]$FileName,
        [string]$Benchmark,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $doc = [System.Xml.XmlDocument]::new()
    $doc.XmlResolver = $null

    $readerSettings = [System.Xml.XmlReaderSettings]::new()
    $readerSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $readerSettings.XmlResolver = $null

    $resolvedFileName = $FileName

    if (-not [string]::IsNullOrWhiteSpace($Path)) {
        $fullPath = Resolve-StigReleasePath -Path $Path
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            if ($Language -eq 'bg') {
                throw "Файлът не е намерен: $fullPath"
            }
            throw "File not found: $fullPath"
        }

        if ($fullPath.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [System.IO.Compression.ZipFile]::OpenRead($fullPath)
            try {
                $entryNames = @($zip.Entries | ForEach-Object { $_.FullName })
                $selectedName = Get-StigReleaseXccdfEntry -EntryNames $entryNames -Benchmark $Benchmark -Language $Language
                $entry = $zip.GetEntry($selectedName)
                if ([string]::IsNullOrWhiteSpace($resolvedFileName)) {
                    $resolvedFileName = [IO.Path]::GetFileName($selectedName)
                }
                $entryStream = $entry.Open()
                try {
                    $xmlReader = [System.Xml.XmlReader]::Create($entryStream, $readerSettings)
                    try {
                        $doc.Load($xmlReader)
                    } finally {
                        $xmlReader.Dispose()
                    }
                } finally {
                    $entryStream.Dispose()
                }
            } finally {
                $zip.Dispose()
            }
        } else {
            if ([string]::IsNullOrWhiteSpace($resolvedFileName)) {
                $resolvedFileName = [IO.Path]::GetFileName($fullPath)
            }
            $fileStream = [System.IO.File]::OpenRead($fullPath)
            try {
                $xmlReader = [System.Xml.XmlReader]::Create($fileStream, $readerSettings)
                try {
                    $doc.Load($xmlReader)
                } finally {
                    $xmlReader.Dispose()
                }
            } finally {
                $fileStream.Dispose()
            }
        }
    } elseif ($null -ne $Stream) {
        $xmlReader = [System.Xml.XmlReader]::Create($Stream, $readerSettings)
        try {
            $doc.Load($xmlReader)
        } finally {
            $xmlReader.Dispose()
        }
    } elseif ($PSBoundParameters.ContainsKey('XmlContent')) {
        $stringReader = [System.IO.StringReader]::new($XmlContent)
        try {
            $xmlReader = [System.Xml.XmlReader]::Create($stringReader, $readerSettings)
            try {
                $doc.Load($xmlReader)
            } finally {
                $xmlReader.Dispose()
            }
        } finally {
            $stringReader.Dispose()
        }
    } else {
        throw 'Read-StigReleaseXccdf requires -Path, -Stream, or -XmlContent.'
    }

    if ($null -eq $doc.DocumentElement) {
        throw 'Empty XCCDF XML document.'
    }

    $nsUri = $doc.DocumentElement.NamespaceURI
    if ([string]::IsNullOrWhiteSpace($nsUri)) {
        $nsUri = 'http://checklists.nist.gov/xccdf/1.1'
    }
    $ns = [System.Xml.XmlNamespaceManager]::new($doc.NameTable)
    $ns.AddNamespace('x', $nsUri)

    $titleNode = $doc.SelectSingleNode('/x:Benchmark/x:title', $ns)
    $versionNode = $doc.SelectSingleNode('/x:Benchmark/x:version', $ns)
    $releaseNode = $doc.SelectSingleNode('/x:Benchmark/x:plain-text[@id="release-info"]', $ns)

    $header = [pscustomobject]@{
        Title    = if ($null -ne $titleNode) { $titleNode.InnerText.Trim() } else { '' }
        Version  = if ($null -ne $versionNode) { $versionNode.InnerText.Trim() } else { '' }
        Release  = if ($null -ne $releaseNode) { $releaseNode.InnerText.Trim() } else { '' }
        FileName = if ($resolvedFileName) { $resolvedFileName } else { '' }
        Label    = ''
    }
    $header.Label = Format-StigReleaseLabel -Header $header

    $rules = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($groupNode in @($doc.SelectNodes('//x:Group', $ns))) {
        $rule = ConvertTo-StigReleaseRule -GroupNode $groupNode -NamespaceManager $ns
        if ($null -eq $rule -or [string]::IsNullOrWhiteSpace($rule.VulnId)) { continue }
        $key = $rule.VulnId.ToUpperInvariant()
        if ($seen.ContainsKey($key)) {
            Write-Warning ("Duplicate VulnId '{0}' in '{1}'; keeping the first occurrence." -f $rule.VulnId, $header.FileName)
            continue
        }
        $seen[$key] = $true
        $rules.Add($rule)
    }

    return [pscustomobject]@{
        Header = $header
        Rules  = @($rules.ToArray())
    }
}

function Compare-StigReleaseRule {
    param(
        [AllowEmptyCollection()][object[]]$OldRules = @(),
        [AllowEmptyCollection()][object[]]$NewRules = @()
    )
    $oldMap = @{}
    foreach ($r in @($OldRules)) {
        if ($null -eq $r -or [string]::IsNullOrWhiteSpace($r.VulnId)) { continue }
        $k = $r.VulnId.ToUpperInvariant()
        if (-not $oldMap.ContainsKey($k)) {
            $oldMap[$k] = $r
        }
    }

    $newMap = @{}
    foreach ($r in @($NewRules)) {
        if ($null -eq $r -or [string]::IsNullOrWhiteSpace($r.VulnId)) { continue }
        $k = $r.VulnId.ToUpperInvariant()
        if (-not $newMap.ContainsKey($k)) {
            $newMap[$k] = $r
        }
    }

    $added = [System.Collections.Generic.List[object]]::new()
    $removed = [System.Collections.Generic.List[object]]::new()
    $severityChanged = [System.Collections.Generic.List[object]]::new()
    $modified = [System.Collections.Generic.List[object]]::new()
    $revisionOnly = [System.Collections.Generic.List[object]]::new()
    $unchangedCount = 0
    $modifiedPrimaryCount = 0

    foreach ($k in $newMap.Keys) {
        $newRule = $newMap[$k]
        if (-not $oldMap.ContainsKey($k)) {
            $added.Add([pscustomobject]@{
                VulnId   = $newRule.VulnId
                StigId   = $newRule.StigId
                Severity = $newRule.Severity
                Title    = $newRule.Title
                RuleId   = $newRule.RuleId
            })
            continue
        }

        $oldRule = $oldMap[$k]
        $isSevChanged = ($oldRule.Severity -cne $newRule.Severity)
        if ($isSevChanged) {
            $oldRank = if ($script:StigSeverityRank.ContainsKey($oldRule.Severity)) { $script:StigSeverityRank[$oldRule.Severity] } else { 0 }
            $newRank = if ($script:StigSeverityRank.ContainsKey($newRule.Severity)) { $script:StigSeverityRank[$newRule.Severity] } else { 0 }
            $direction = if ($newRank -gt $oldRank) { 'Up' } elseif ($newRank -lt $oldRank) { 'Down' } else { 'Changed' }
            $severityChanged.Add([pscustomobject]@{
                VulnId      = $newRule.VulnId
                StigId      = $newRule.StigId
                OldSeverity = $oldRule.Severity
                NewSeverity = $newRule.Severity
                Direction   = $direction
                Title       = $newRule.Title
            })
        }

        $changedFields = [System.Collections.Generic.List[string]]::new()
        if ("$($oldRule.StigId)".Trim() -cne "$($newRule.StigId)".Trim()) {
            $changedFields.Add('StigId')
        }
        if ((ConvertTo-StigComparableText $oldRule.Title) -cne (ConvertTo-StigComparableText $newRule.Title)) {
            $changedFields.Add('Title')
        }
        if ((ConvertTo-StigComparableText $oldRule.CheckText) -cne (ConvertTo-StigComparableText $newRule.CheckText)) {
            $changedFields.Add('CheckText')
        }
        if ((ConvertTo-StigComparableText $oldRule.FixText) -cne (ConvertTo-StigComparableText $newRule.FixText)) {
            $changedFields.Add('FixText')
        }

        $isModified = ($changedFields.Count -gt 0)
        if ($isModified) {
            $modified.Add([pscustomobject]@{
                VulnId          = $newRule.VulnId
                StigId          = $newRule.StigId
                OldStigId       = $oldRule.StigId
                Severity        = $newRule.Severity
                Title           = $newRule.Title
                ChangedFields   = @($changedFields.ToArray())
                PrimaryCategory = if ($isSevChanged) { 'SeverityChanged' } else { 'Modified' }
            })
        }

        if ($isSevChanged) {
            # Primary category is SeverityChanged (already counted there; never double-counted)
        } elseif ($isModified) {
            $modifiedPrimaryCount++
        } elseif ("$($oldRule.RuleId)" -cne "$($newRule.RuleId)" -or "$($oldRule.RuleRevision)" -cne "$($newRule.RuleRevision)") {
            $revisionOnly.Add([pscustomobject]@{
                VulnId      = $newRule.VulnId
                StigId      = $newRule.StigId
                Severity    = $newRule.Severity
                OldRuleId   = $oldRule.RuleId
                NewRuleId   = $newRule.RuleId
                OldRevision = $oldRule.RuleRevision
                NewRevision = $newRule.RuleRevision
                Title       = $newRule.Title
            })
        } else {
            $unchangedCount++
        }
    }

    foreach ($k in $oldMap.Keys) {
        if (-not $newMap.ContainsKey($k)) {
            $oldRule = $oldMap[$k]
            $removed.Add([pscustomobject]@{
                VulnId   = $oldRule.VulnId
                StigId   = $oldRule.StigId
                Severity = $oldRule.Severity
                Title    = $oldRule.Title
                RuleId   = $oldRule.RuleId
            })
        }
    }

    # A rule that kept its STIG ID but got a new VulnId (e.g. WN10-CC-000327: V-230220 -> V-252896)
    # is renumbered, not removed + added. Pair them by StigId (first come, first served).
    $renumbered = [System.Collections.Generic.List[object]]::new()
    $addedByStigId = @{}
    foreach ($a in @($added.ToArray() | Sort-Object VulnId)) {
        $sk = "$($a.StigId)".Trim().ToUpperInvariant()
        if (-not $sk) { continue }
        if (-not $addedByStigId.ContainsKey($sk)) { $addedByStigId[$sk] = [System.Collections.Generic.Queue[object]]::new() }
        $addedByStigId[$sk].Enqueue($a)
    }
    foreach ($rm in @($removed.ToArray() | Sort-Object VulnId)) {
        $sk = "$($rm.StigId)".Trim().ToUpperInvariant()
        if (-not $sk -or -not $addedByStigId.ContainsKey($sk) -or $addedByStigId[$sk].Count -eq 0) { continue }
        $ad = $addedByStigId[$sk].Dequeue()
        $oldRule = $oldMap[$rm.VulnId.ToUpperInvariant()]
        $newRule = $newMap[$ad.VulnId.ToUpperInvariant()]
        $rnFields = [System.Collections.Generic.List[string]]::new()
        if ((ConvertTo-StigComparableText $oldRule.Title) -cne (ConvertTo-StigComparableText $newRule.Title)) { $rnFields.Add('Title') }
        if ((ConvertTo-StigComparableText $oldRule.CheckText) -cne (ConvertTo-StigComparableText $newRule.CheckText)) { $rnFields.Add('CheckText') }
        if ((ConvertTo-StigComparableText $oldRule.FixText) -cne (ConvertTo-StigComparableText $newRule.FixText)) { $rnFields.Add('FixText') }
        $oldRank = if ($script:StigSeverityRank.ContainsKey($oldRule.Severity)) { $script:StigSeverityRank[$oldRule.Severity] } else { 0 }
        $newRank = if ($script:StigSeverityRank.ContainsKey($newRule.Severity)) { $script:StigSeverityRank[$newRule.Severity] } else { 0 }
        $rnDirection = if ($oldRule.Severity -ceq $newRule.Severity) { '' } elseif ($newRank -gt $oldRank) { 'Up' } elseif ($newRank -lt $oldRank) { 'Down' } else { 'Changed' }
        $renumbered.Add([pscustomobject]@{
            OldVulnId     = $oldRule.VulnId
            NewVulnId     = $newRule.VulnId
            VulnId        = $newRule.VulnId
            StigId        = $newRule.StigId
            OldSeverity   = $oldRule.Severity
            NewSeverity   = $newRule.Severity
            Severity      = $newRule.Severity
            Direction     = $rnDirection
            ChangedFields = @($rnFields.ToArray())
            Title         = $newRule.Title
        })
        $null = $removed.Remove($rm)
        $null = $added.Remove($ad)
    }

    $sortedSev = @(
        $severityChanged.ToArray() | Sort-Object @{
            Expression = {
                switch ($_.Direction) {
                    'Up'   { 0 }
                    'Down' { 1 }
                    default { 2 }
                }
            }
        }, VulnId
    )
    $sortedAdded = @($added.ToArray() | Sort-Object VulnId)
    $sortedRemoved = @($removed.ToArray() | Sort-Object VulnId)
    $sortedModified = @($modified.ToArray() | Sort-Object VulnId)
    $sortedRevOnly = @($revisionOnly.ToArray() | Sort-Object VulnId)

    return [pscustomobject]@{
        OldCount          = $oldMap.Count
        NewCount          = $newMap.Count
        Added             = $sortedAdded
        Removed           = $sortedRemoved
        SeverityChanged   = $sortedSev
        SeverityUpCount   = @($sortedSev | Where-Object { $_.Direction -eq 'Up' }).Count
        SeverityDownCount = @($sortedSev | Where-Object { $_.Direction -eq 'Down' }).Count
        Modified          = $sortedModified
        ModifiedCount     = $modifiedPrimaryCount
        Renumbered        = @($renumbered.ToArray() | Sort-Object OldVulnId)
        RevisionOnly      = $sortedRevOnly
        UnchangedCount    = $unchangedCount
    }
}

function Get-StigSettingsCsvFormat {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Headers,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $headerSet = @{}
    foreach ($h in @($Headers)) {
        if (-not [string]::IsNullOrWhiteSpace($h)) {
            $headerSet[$h.Trim().TrimStart([char]0xFEFF).ToLowerInvariant()] = $true
        }
    }

    $regRequired = @('id', 'severity', 'path', 'name', 'type', 'value', 'description')
    $polRequired = @('type', 'id', 'severity', 'role', 'key', 'op', 'value', 'description', 'stigid')

    $isReg = $true
    foreach ($col in $regRequired) {
        if (-not $headerSet.ContainsKey($col)) { $isReg = $false; break }
    }

    $isPol = $true
    foreach ($col in $polRequired) {
        if (-not $headerSet.ContainsKey($col)) { $isPol = $false; break }
    }

    if ($isReg -and -not $isPol) { return 'Registry' }
    if ($isPol -and -not $isReg) { return 'Policy' }

    $joined = (@($Headers) -join ', ')
    if ($Language -eq 'bg') {
        throw "Непознат формат на CSV заглавие: $joined"
    }
    throw "Unknown CSV header format: $joined"
}

function Read-StigSettingsCsv {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $fullPath = Resolve-StigReleasePath -Path $Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        if ($Language -eq 'bg') {
            throw "CSV файлът не е намерен: $fullPath"
        }
        throw "CSV file not found: $fullPath"
    }

    $rawLines = @(Get-Content -LiteralPath $fullPath -Encoding UTF8)
    $firstLine = $null
    foreach ($line in $rawLines) {
        if (-not [string]::IsNullOrWhiteSpace($line)) {
            $firstLine = $line.TrimStart([char]0xFEFF)
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($firstLine)) {
        if ($Language -eq 'bg') {
            throw "CSV файлът е празен: $fullPath"
        }
        throw "CSV file is empty: $fullPath"
    }

    # Parse header names safely using ConvertFrom-Csv with a synthetic dummy row
    $headers = @()
    $rows = @(Import-Csv -LiteralPath $fullPath -Encoding UTF8)
    if ($rows.Count -gt 0) {
        $headers = @($rows[0].PSObject.Properties | ForEach-Object { $_.Name })
    } else {
        $headers = @($firstLine -split ',' | ForEach-Object { $_.Trim().Trim('"') })
    }

    $format = Get-StigSettingsCsvFormat -Headers $headers -Language $Language
    return [pscustomobject]@{
        Path     = $fullPath
        FileName = [IO.Path]::GetFileName($fullPath)
        Format   = $format
        Headers  = $headers
        Rows     = $rows
    }
}

function Get-StigSettingsNaturalKey {
    param(
        [Parameter(Mandatory)]$Row,
        [Parameter(Mandatory)][ValidateSet('Registry', 'Policy')][string]$Format
    )
    if ($Format -eq 'Registry') {
        return ("{0}|{1}" -f "$($Row.Path)".Trim(), "$($Row.Name)".Trim()).ToLowerInvariant()
    }
    return ("{0}|{1}" -f "$($Row.Type)".Trim(), "$($Row.Key)".Trim()).ToLowerInvariant()
}

function Get-StigSettingsTargetLabel {
    param(
        [Parameter(Mandatory)]$Row,
        [Parameter(Mandatory)][ValidateSet('Registry', 'Policy')][string]$Format
    )
    if ($Format -eq 'Registry') {
        return ("{0}\{1}" -f "$($Row.Path)".Trim(), "$($Row.Name)".Trim())
    }
    return ("{0}: {1}" -f "$($Row.Type)".Trim(), "$($Row.Key)".Trim())
}

function Compare-StigSettingsCsv {
    param(
        [AllowEmptyCollection()][object[]]$OldRows = @(),
        [AllowEmptyCollection()][object[]]$NewRows = @(),
        [Parameter(Mandatory)][ValidateSet('Registry', 'Policy')][string]$OldFormat,
        [Parameter(Mandatory)][ValidateSet('Registry', 'Policy')][string]$NewFormat,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($OldFormat -ne $NewFormat) {
        if ($Language -eq 'bg') {
            throw "Несъвместими CSV формати: старият файл е '$OldFormat', а новият е '$NewFormat'."
        }
        throw "Mismatched CSV formats: old is '$OldFormat', new is '$NewFormat'."
    }
    $format = $OldFormat

    $oldById = @{}
    foreach ($r in @($OldRows)) {
        if ($null -eq $r -or [string]::IsNullOrWhiteSpace($r.Id)) { continue }
        $idKey = "$($r.Id)".Trim().ToUpperInvariant()
        if (-not $oldById.ContainsKey($idKey)) { $oldById[$idKey] = $r }
    }

    $newById = @{}
    foreach ($r in @($NewRows)) {
        if ($null -eq $r -or [string]::IsNullOrWhiteSpace($r.Id)) { continue }
        $idKey = "$($r.Id)".Trim().ToUpperInvariant()
        if (-not $newById.ContainsKey($idKey)) { $newById[$idKey] = $r }
    }

    $matchedPairs = [System.Collections.Generic.List[object]]::new()
    $oldOnlyIds = [System.Collections.Generic.List[string]]::new()
    $newOnlyIds = [System.Collections.Generic.List[string]]::new()

    foreach ($idKey in $oldById.Keys) {
        if ($newById.ContainsKey($idKey)) {
            $matchedPairs.Add([pscustomobject]@{
                Old = $oldById[$idKey]
                New = $newById[$idKey]
            })
        } else {
            $oldOnlyIds.Add($idKey)
        }
    }
    foreach ($idKey in $newById.Keys) {
        if (-not $oldById.ContainsKey($idKey)) {
            $newOnlyIds.Add($idKey)
        }
    }

    # Detect renumbered rows: unmatched Id on both sides sharing the same natural key
    $renumbered = [System.Collections.Generic.List[object]]::new()
    $newOnlyByNatKey = @{}
    foreach ($idKey in @($newOnlyIds | Sort-Object)) {
        $row = $newById[$idKey]
        $natKey = Get-StigSettingsNaturalKey -Row $row -Format $format
        if (-not $newOnlyByNatKey.ContainsKey($natKey)) {
            $newOnlyByNatKey[$natKey] = [System.Collections.Generic.Queue[string]]::new()
        }
        $newOnlyByNatKey[$natKey].Enqueue($idKey)
    }

    $consumedOld = @{}
    $consumedNew = @{}
    foreach ($oldIdKey in @($oldOnlyIds | Sort-Object)) {
        $oldRow = $oldById[$oldIdKey]
        $natKey = Get-StigSettingsNaturalKey -Row $oldRow -Format $format
        if ($newOnlyByNatKey.ContainsKey($natKey) -and $newOnlyByNatKey[$natKey].Count -gt 0) {
            $newIdKey = $newOnlyByNatKey[$natKey].Dequeue()
            $newRow = $newById[$newIdKey]
            $consumedOld[$oldIdKey] = $true
            $consumedNew[$newIdKey] = $true
            $renumbered.Add([pscustomobject]@{
                OldId       = "$($oldRow.Id)".Trim()
                NewId       = "$($newRow.Id)".Trim()
                Target      = Get-StigSettingsTargetLabel -Row $newRow -Format $format
                Severity    = "$($newRow.Severity)".Trim()
                Description = "$($newRow.Description)".Trim()
            })
            $matchedPairs.Add([pscustomobject]@{
                Old = $oldRow
                New = $newRow
            })
        }
    }

    $removed = [System.Collections.Generic.List[object]]::new()
    foreach ($oldIdKey in @($oldOnlyIds | Sort-Object)) {
        if ($consumedOld.ContainsKey($oldIdKey)) { continue }
        $r = $oldById[$oldIdKey]
        $removed.Add([pscustomobject]@{
            Id          = "$($r.Id)".Trim()
            StigId      = if ($null -ne $r.PSObject.Properties['StigId']) { "$($r.StigId)".Trim() } else { '' }
            Severity    = "$($r.Severity)".Trim()
            Target      = Get-StigSettingsTargetLabel -Row $r -Format $format
            Value       = "$($r.Value)"
            Description = "$($r.Description)".Trim()
        })
    }

    $added = [System.Collections.Generic.List[object]]::new()
    foreach ($newIdKey in @($newOnlyIds | Sort-Object)) {
        if ($consumedNew.ContainsKey($newIdKey)) { continue }
        $r = $newById[$newIdKey]
        $added.Add([pscustomobject]@{
            Id          = "$($r.Id)".Trim()
            StigId      = if ($null -ne $r.PSObject.Properties['StigId']) { "$($r.StigId)".Trim() } else { '' }
            Severity    = "$($r.Severity)".Trim()
            Target      = Get-StigSettingsTargetLabel -Row $r -Format $format
            Value       = "$($r.Value)"
            Description = "$($r.Description)".Trim()
        })
    }

    $valueChanged = [System.Collections.Generic.List[object]]::new()
    $severityChanged = [System.Collections.Generic.List[object]]::new()

    foreach ($pair in $matchedPairs) {
        $oldRow = $pair.Old
        $newRow = $pair.New
        $displayId = "$($newRow.Id)".Trim()
        $stigId = if ($null -ne $newRow.PSObject.Properties['StigId']) { "$($newRow.StigId)".Trim() } else { '' }
        $desc = "$($newRow.Description)".Trim()

        $oldSev = "$($oldRow.Severity)".Trim()
        $newSev = "$($newRow.Severity)".Trim()
        if ($oldSev -cne $newSev) {
            $oldRank = if ($script:StigSeverityRank.ContainsKey($oldSev)) { $script:StigSeverityRank[$oldSev] } else { 0 }
            $newRank = if ($script:StigSeverityRank.ContainsKey($newSev)) { $script:StigSeverityRank[$newSev] } else { 0 }
            $direction = if ($newRank -gt $oldRank) { 'Up' } elseif ($newRank -lt $oldRank) { 'Down' } else { 'Changed' }
            $severityChanged.Add([pscustomobject]@{
                Id          = $displayId
                StigId      = $stigId
                OldSeverity = $oldSev
                NewSeverity = $newSev
                Direction   = $direction
                Target      = Get-StigSettingsTargetLabel -Row $newRow -Format $format
                Description = $desc
            })
        }

        $fieldDiffs = [System.Collections.Generic.List[object]]::new()
        if ($format -eq 'Registry') {
            if ("$($oldRow.Path)".Trim() -ine "$($newRow.Path)".Trim()) {
                $fieldDiffs.Add([pscustomobject]@{ Field = 'Path'; Old = "$($oldRow.Path)".Trim(); New = "$($newRow.Path)".Trim() })
            }
            if ("$($oldRow.Name)".Trim() -ine "$($newRow.Name)".Trim()) {
                $fieldDiffs.Add([pscustomobject]@{ Field = 'Name'; Old = "$($oldRow.Name)".Trim(); New = "$($newRow.Name)".Trim() })
            }
            if ("$($oldRow.Type)".Trim() -ine "$($newRow.Type)".Trim()) {
                $fieldDiffs.Add([pscustomobject]@{ Field = 'Type'; Old = "$($oldRow.Type)".Trim(); New = "$($newRow.Type)".Trim() })
            }
            if ("$($oldRow.Value)" -cne "$($newRow.Value)") {
                $fieldDiffs.Add([pscustomobject]@{ Field = 'Value'; Old = "$($oldRow.Value)"; New = "$($newRow.Value)" })
            }
        } else {
            if ("$($oldRow.Key)".Trim() -ine "$($newRow.Key)".Trim()) {
                $fieldDiffs.Add([pscustomobject]@{ Field = 'Key'; Old = "$($oldRow.Key)".Trim(); New = "$($newRow.Key)".Trim() })
            }
            if ("$($oldRow.Op)".Trim() -ine "$($newRow.Op)".Trim()) {
                $fieldDiffs.Add([pscustomobject]@{ Field = 'Op'; Old = "$($oldRow.Op)".Trim(); New = "$($newRow.Op)".Trim() })
            }
            if ("$($oldRow.Value)" -cne "$($newRow.Value)") {
                $fieldDiffs.Add([pscustomobject]@{ Field = 'Value'; Old = "$($oldRow.Value)"; New = "$($newRow.Value)" })
            }
            if ("$($oldRow.Role)".Trim() -ine "$($newRow.Role)".Trim()) {
                $fieldDiffs.Add([pscustomobject]@{ Field = 'Role'; Old = "$($oldRow.Role)".Trim(); New = "$($newRow.Role)".Trim() })
            }
        }

        if ($fieldDiffs.Count -gt 0) {
            $valueChanged.Add([pscustomobject]@{
                Id          = $displayId
                StigId      = $stigId
                Severity    = $newSev
                Target      = Get-StigSettingsTargetLabel -Row $newRow -Format $format
                Description = $desc
                Changes     = @($fieldDiffs.ToArray())
            })
        }
    }

    return [pscustomobject]@{
        Format          = $format
        OldCount        = $oldById.Count
        NewCount        = $newById.Count
        Added           = @($added.ToArray() | Sort-Object Id)
        Removed         = @($removed.ToArray() | Sort-Object Id)
        Renumbered      = @($renumbered.ToArray() | Sort-Object OldId)
        ValueChanged    = @($valueChanged.ToArray() | Sort-Object Id)
        SeverityChanged = @($severityChanged.ToArray() | Sort-Object Id)
    }
}

function Get-StigSettingsFileLabel {
    # 'C:\...\Windows 10\stig-settings.csv' -> 'Windows 10\stig-settings.csv': both sides of the usual
    # workflow are called stig-settings.csv, so the file name alone says nothing.
    param([Parameter(Mandatory)][string]$Path)
    $leaf = [IO.Path]::GetFileName($Path)
    $parent = Split-Path -Leaf (Split-Path -Parent $Path)
    if ([string]::IsNullOrWhiteSpace($parent) -or $parent -match '^[A-Za-z]:\\?$') { return $leaf }
    return "$parent\$leaf"
}

function ConvertTo-StigMarkdownCell {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $clean = ($Text -replace "`r`n?", ' ') -replace "`n", ' '
    return $clean.Replace('|', '\|')
}

function Format-StigShortTitle {
    param(
        [AllowNull()][string]$Title,
        [int]$MaxLength = 80
    )
    $clean = ConvertTo-StigComparableText $Title
    if ($clean.Length -le $MaxLength) { return $clean }
    return ($clean.Substring(0, $MaxLength - 3).TrimEnd() + '...')
}

function ConvertTo-StigReleaseMarkdown {
    param(
        [Parameter(Mandatory)]$Diff,
        [switch]$IncludeRevisionOnly
    )
    $arrow = [string][char]0x2192
    $lines = [System.Collections.Generic.List[string]]::new()

    $title = if ($null -ne $Diff.New -and -not [string]::IsNullOrWhiteSpace($Diff.New.Title)) {
        $Diff.New.Title
    } elseif ($null -ne $Diff.Old -and -not [string]::IsNullOrWhiteSpace($Diff.Old.Title)) {
        $Diff.Old.Title
    } elseif ($null -ne $Diff.Settings) {
        "Settings ($($Diff.Settings.Format))"
    } else {
        'STIG Release'
    }

    $oldLabel = if ($null -ne $Diff.Old -and $Diff.Old.Label) { $Diff.Old.Label } elseif ($null -ne $Diff.Old -and $Diff.Old.FileName) { $Diff.Old.FileName } else { 'Old' }
    $newLabel = if ($null -ne $Diff.New -and $Diff.New.Label) { $Diff.New.Label } elseif ($null -ne $Diff.New -and $Diff.New.FileName) { $Diff.New.FileName } else { 'New' }

    $lines.Add("# STIG changes: $title $oldLabel $arrow $newLabel")
    $lines.Add('')
    $lines.Add('| Category | Count |')
    $lines.Add('| --- | ---: |')

    if ($null -ne $Diff.Rules) {
        $r = $Diff.Rules
        $lines.Add("| SeverityChanged | $(@($r.SeverityChanged).Count) |")
        $lines.Add("| Added | $(@($r.Added).Count) |")
        $lines.Add("| Removed | $(@($r.Removed).Count) |")
        $lines.Add("| Renumbered | $(@($r.Renumbered).Count) |")
        $lines.Add("| Modified | $($r.ModifiedCount) |")
        $lines.Add("| RevisionOnly | $(@($r.RevisionOnly).Count) |")
        $lines.Add("| Unchanged | $($r.UnchangedCount) |")
    }
    if ($null -ne $Diff.Settings) {
        $s = $Diff.Settings
        $lines.Add("| Settings: SeverityChanged | $(@($s.SeverityChanged).Count) |")
        $lines.Add("| Settings: ValueChanged | $(@($s.ValueChanged).Count) |")
        $lines.Add("| Settings: Renumbered | $(@($s.Renumbered).Count) |")
        $lines.Add("| Settings: Added | $(@($s.Added).Count) |")
        $lines.Add("| Settings: Removed | $(@($s.Removed).Count) |")
    }

    if ($null -ne $Diff.Rules) {
        $r = $Diff.Rules

        if (@($r.SeverityChanged).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Severity Changed')
            $lines.Add('')
            $lines.Add('| Vuln ID | STIG ID | Severity | Title |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($r.SeverityChanged)) {
                $sevText = "$($item.OldSeverity) $arrow $($item.NewSeverity)"
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.VulnId) | $(ConvertTo-StigMarkdownCell $item.StigId) | $(ConvertTo-StigMarkdownCell $sevText) | $(ConvertTo-StigMarkdownCell $item.Title) |")
            }
        }

        if (@($r.Added).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Added')
            $lines.Add('')
            $lines.Add('| Vuln ID | STIG ID | Severity | Title |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($r.Added)) {
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.VulnId) | $(ConvertTo-StigMarkdownCell $item.StigId) | $(ConvertTo-StigMarkdownCell $item.Severity) | $(ConvertTo-StigMarkdownCell $item.Title) |")
            }
        }

        if (@($r.Removed).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Removed')
            $lines.Add('')
            $lines.Add('| Vuln ID | STIG ID | Severity | Title |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($r.Removed)) {
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.VulnId) | $(ConvertTo-StigMarkdownCell $item.StigId) | $(ConvertTo-StigMarkdownCell $item.Severity) | $(ConvertTo-StigMarkdownCell $item.Title) |")
            }
        }

        if (@($r.Renumbered).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Renumbered')
            $lines.Add('')
            $lines.Add('| Old Vuln ID | New Vuln ID | STIG ID | Severity | Changed | Title |')
            $lines.Add('| --- | --- | --- | --- | --- | --- |')
            foreach ($item in @($r.Renumbered)) {
                $sevText = if ($item.Direction) { "$($item.OldSeverity) $arrow $($item.NewSeverity)" } else { "$($item.NewSeverity)" }
                $fields = @($item.ChangedFields) -join ', '
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.OldVulnId) | $(ConvertTo-StigMarkdownCell $item.NewVulnId) | $(ConvertTo-StigMarkdownCell $item.StigId) | $(ConvertTo-StigMarkdownCell $sevText) | $(ConvertTo-StigMarkdownCell $fields) | $(ConvertTo-StigMarkdownCell $item.Title) |")
            }
        }

        if (@($r.Modified).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Modified')
            $lines.Add('')
            $lines.Add('| Vuln ID | STIG ID | Severity | Changed | Title |')
            $lines.Add('| --- | --- | --- | --- | --- |')
            foreach ($item in @($r.Modified)) {
                $fields = @($item.ChangedFields) -join ', '
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.VulnId) | $(ConvertTo-StigMarkdownCell $item.StigId) | $(ConvertTo-StigMarkdownCell $item.Severity) | $(ConvertTo-StigMarkdownCell $fields) | $(ConvertTo-StigMarkdownCell $item.Title) |")
            }
        }

        if ($IncludeRevisionOnly -and @($r.RevisionOnly).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Revision Only')
            $lines.Add('')
            $lines.Add('| Vuln ID | STIG ID | Severity | Title |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($r.RevisionOnly)) {
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.VulnId) | $(ConvertTo-StigMarkdownCell $item.StigId) | $(ConvertTo-StigMarkdownCell $item.Severity) | $(ConvertTo-StigMarkdownCell $item.Title) |")
            }
        }
    }

    if ($null -ne $Diff.Settings) {
        $s = $Diff.Settings

        if (@($s.SeverityChanged).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Settings: Severity Changed')
            $lines.Add('')
            $lines.Add('| Id | Field | Old | New |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($s.SeverityChanged)) {
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.Id) | Severity | $(ConvertTo-StigMarkdownCell $item.OldSeverity) | $(ConvertTo-StigMarkdownCell $item.NewSeverity) |")
            }
        }

        if (@($s.ValueChanged).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Settings: Value Changed')
            $lines.Add('')
            $lines.Add('| Id | Field | Old | New |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($s.ValueChanged)) {
                foreach ($ch in @($item.Changes)) {
                    $lines.Add("| $(ConvertTo-StigMarkdownCell $item.Id) | $(ConvertTo-StigMarkdownCell $ch.Field) | $(ConvertTo-StigMarkdownCell $ch.Old) | $(ConvertTo-StigMarkdownCell $ch.New) |")
                }
            }
        }

        if (@($s.Renumbered).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Settings: Renumbered')
            $lines.Add('')
            $lines.Add('| Id | Field | Old | New |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($s.Renumbered)) {
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.NewId) | Id | $(ConvertTo-StigMarkdownCell $item.OldId) | $(ConvertTo-StigMarkdownCell $item.NewId) |")
            }
        }

        if (@($s.Added).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Settings: Added')
            $lines.Add('')
            $lines.Add('| Id | Field | Old | New |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($s.Added)) {
                $newVal = "$($item.Target) = $($item.Value)"
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.Id) | Added | | $(ConvertTo-StigMarkdownCell $newVal) |")
            }
        }

        if (@($s.Removed).Count -gt 0) {
            $lines.Add('')
            $lines.Add('## Settings: Removed')
            $lines.Add('')
            $lines.Add('| Id | Field | Old | New |')
            $lines.Add('| --- | --- | --- | --- |')
            foreach ($item in @($s.Removed)) {
                $oldVal = "$($item.Target) = $($item.Value)"
                $lines.Add("| $(ConvertTo-StigMarkdownCell $item.Id) | Removed | $(ConvertTo-StigMarkdownCell $oldVal) | |")
            }
        }
    }

    return ($lines.ToArray() -join "`n") + "`n"
}

function Save-StigReleaseMarkdown {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Content,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $fullPath = Resolve-StigReleasePath -Path $Path
    $parentDir = Split-Path -Parent $fullPath
    if ([string]::IsNullOrWhiteSpace($parentDir) -or -not (Test-Path -LiteralPath $parentDir -PathType Container)) {
        if ($Language -eq 'bg') {
            throw "Целевата папка за Markdown отчета не съществува: $parentDir"
        }
        throw "Target folder for Markdown report does not exist: $parentDir"
    }

    if ($PSCmdlet.ShouldProcess($fullPath, 'Write STIG release diff Markdown')) {
        $tmpPath = "$fullPath.tmp"
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        try {
            [System.IO.File]::WriteAllText($tmpPath, $Content, $utf8NoBom)
            Move-Item -LiteralPath $tmpPath -Destination $fullPath -Force
        } catch {
            if (Test-Path -LiteralPath $tmpPath -PathType Leaf) {
                Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
            }
            throw
        }
    }
    return $fullPath
}

function Write-StigReleaseDiff {
    param(
        [Parameter(Mandatory)]$Diff,
        [switch]$IncludeRevisionOnly,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $isBg = ($Language -eq 'bg')

    $title = if ($null -ne $Diff.New -and -not [string]::IsNullOrWhiteSpace($Diff.New.Title)) {
        $Diff.New.Title
    } elseif ($null -ne $Diff.Old -and -not [string]::IsNullOrWhiteSpace($Diff.Old.Title)) {
        $Diff.Old.Title
    } elseif ($null -ne $Diff.Settings) {
        "Settings ($($Diff.Settings.Format))"
    } else {
        'STIG Release'
    }

    $oldLabel = if ($null -ne $Diff.Old -and $Diff.Old.Label) { $Diff.Old.Label } elseif ($null -ne $Diff.Old -and $Diff.Old.FileName) { $Diff.Old.FileName } else { 'Old' }
    $newLabel = if ($null -ne $Diff.New -and $Diff.New.Label) { $Diff.New.Label } elseif ($null -ne $Diff.New -and $Diff.New.FileName) { $Diff.New.FileName } else { 'New' }

    Write-Host ("{0}: {1} -> {2}" -f $title, $oldLabel, $newLabel) -ForegroundColor Cyan

    if ($null -ne $Diff.Rules) {
        $r = $Diff.Rules
        if ($isBg) {
            Write-Host ("Правила: {0} -> {1} | SeverityChanged: {2} (+{3}/-{4}) | Added: {5} | Removed: {6} | Renumbered: {10} | Modified: {7} | RevisionOnly: {8} | Unchanged: {9}" -f `
                $r.OldCount, $r.NewCount, @($r.SeverityChanged).Count, $r.SeverityUpCount, $r.SeverityDownCount, `
                @($r.Added).Count, @($r.Removed).Count, $r.ModifiedCount, @($r.RevisionOnly).Count, $r.UnchangedCount, @($r.Renumbered).Count) -ForegroundColor White
        } else {
            Write-Host ("Rules: {0} -> {1} | SeverityChanged: {2} (+{3}/-{4}) | Added: {5} | Removed: {6} | Renumbered: {10} | Modified: {7} | RevisionOnly: {8} | Unchanged: {9}" -f `
                $r.OldCount, $r.NewCount, @($r.SeverityChanged).Count, $r.SeverityUpCount, $r.SeverityDownCount, `
                @($r.Added).Count, @($r.Removed).Count, $r.ModifiedCount, @($r.RevisionOnly).Count, $r.UnchangedCount, @($r.Renumbered).Count) -ForegroundColor White
        }

        $sevUp = @($r.SeverityChanged | Where-Object { $_.Direction -eq 'Up' })
        if ($sevUp.Count -gt 0) {
            $hdr = if ($isBg) { 'Повишена критичност (SeverityChanged - Up):' } else { 'Severity increased (SeverityChanged - Up):' }
            Write-Host "`n$hdr" -ForegroundColor Red
            foreach ($item in $sevUp) {
                Write-Host ("  {0,-10} {1,-18} {2} -> {3}  {4}" -f $item.VulnId, $item.StigId, $item.OldSeverity, $item.NewSeverity, (Format-StigShortTitle $item.Title)) -ForegroundColor Red
            }
        }

        $sevDown = @($r.SeverityChanged | Where-Object { $_.Direction -ne 'Up' })
        if ($sevDown.Count -gt 0) {
            $hdr = if ($isBg) { 'Понижена критичност (SeverityChanged - Down):' } else { 'Severity decreased (SeverityChanged - Down):' }
            Write-Host "`n$hdr" -ForegroundColor Yellow
            foreach ($item in $sevDown) {
                Write-Host ("  {0,-10} {1,-18} {2} -> {3}  {4}" -f $item.VulnId, $item.StigId, $item.OldSeverity, $item.NewSeverity, (Format-StigShortTitle $item.Title)) -ForegroundColor Yellow
            }
        }

        if (@($r.Added).Count -gt 0) {
            $hdr = if ($isBg) { 'Добавени правила (Added):' } else { 'Added rules (Added):' }
            Write-Host "`n$hdr" -ForegroundColor Green
            foreach ($item in @($r.Added)) {
                Write-Host ("  {0,-10} {1,-18} {2,-4}  {3}" -f $item.VulnId, $item.StigId, $item.Severity, (Format-StigShortTitle $item.Title)) -ForegroundColor Green
            }
        }

        if (@($r.Removed).Count -gt 0) {
            $hdr = if ($isBg) { 'Премахнати правила (Removed):' } else { 'Removed rules (Removed):' }
            Write-Host "`n$hdr" -ForegroundColor Gray
            foreach ($item in @($r.Removed)) {
                Write-Host ("  {0,-10} {1,-18} {2,-4}  {3}" -f $item.VulnId, $item.StigId, $item.Severity, (Format-StigShortTitle $item.Title)) -ForegroundColor Gray
            }
        }

        if (@($r.Renumbered).Count -gt 0) {
            $hdr = if ($isBg) { 'Преномерирани правила (Renumbered, нов VulnId със същия STIG ID):' } else { 'Renumbered rules (Renumbered, new VulnId with the same STIG ID):' }
            Write-Host "`n$hdr" -ForegroundColor Magenta
            foreach ($item in @($r.Renumbered)) {
                $sevText = if ($item.Direction) { "$($item.OldSeverity) -> $($item.NewSeverity)" } else { "$($item.NewSeverity)" }
                $fields = if (@($item.ChangedFields).Count -gt 0) { " [$(@($item.ChangedFields) -join ',')]" } else { '' }
                $color = if ($item.Direction -eq 'Up') { 'Red' } else { 'Magenta' }
                Write-Host ("  {0,-10} -> {1,-10} {2,-18} {3}{4}  {5}" -f $item.OldVulnId, $item.NewVulnId, $item.StigId, $sevText, $fields, (Format-StigShortTitle $item.Title)) -ForegroundColor $color
            }
        }

        if (@($r.Modified).Count -gt 0) {
            $hdr = if ($isBg) { 'Променени правила (Modified):' } else { 'Modified rules (Modified):' }
            Write-Host "`n$hdr" -ForegroundColor Cyan
            foreach ($item in @($r.Modified)) {
                $fields = @($item.ChangedFields) -join ','
                Write-Host ("  {0,-10} {1,-18} {2,-4}  [{3}] {4}" -f $item.VulnId, $item.StigId, $item.Severity, $fields, (Format-StigShortTitle $item.Title))
            }
        }

        if ($IncludeRevisionOnly -and @($r.RevisionOnly).Count -gt 0) {
            $hdr = if ($isBg) { 'Само променена ревизия (RevisionOnly):' } else { 'Revision-only changes (RevisionOnly):' }
            Write-Host "`n$hdr" -ForegroundColor DarkGray
            foreach ($item in @($r.RevisionOnly)) {
                Write-Host ("  {0,-10} {1,-18} {2,-4}  {3}" -f $item.VulnId, $item.StigId, $item.Severity, (Format-StigShortTitle $item.Title)) -ForegroundColor DarkGray
            }
        }
    }

    if ($null -ne $Diff.Settings) {
        $s = $Diff.Settings
        if ($isBg) {
            Write-Host ("Настройки ({0}): {1} -> {2} | SeverityChanged: {3} | ValueChanged: {4} | Renumbered: {5} | Added: {6} | Removed: {7}" -f `
                $s.Format, $s.OldCount, $s.NewCount, @($s.SeverityChanged).Count, @($s.ValueChanged).Count, `
                @($s.Renumbered).Count, @($s.Added).Count, @($s.Removed).Count) -ForegroundColor White
        } else {
            Write-Host ("Settings ({0}): {1} -> {2} | SeverityChanged: {3} | ValueChanged: {4} | Renumbered: {5} | Added: {6} | Removed: {7}" -f `
                $s.Format, $s.OldCount, $s.NewCount, @($s.SeverityChanged).Count, @($s.ValueChanged).Count, `
                @($s.Renumbered).Count, @($s.Added).Count, @($s.Removed).Count) -ForegroundColor White
        }

        if (@($s.SeverityChanged).Count -gt 0) {
            $hdr = if ($isBg) { 'Настройки с променена критичност (SeverityChanged):' } else { 'Settings severity changed (SeverityChanged):' }
            Write-Host "`n$hdr" -ForegroundColor Yellow
            foreach ($item in @($s.SeverityChanged)) {
                $color = if ($item.Direction -eq 'Up') { 'Red' } else { 'Yellow' }
                Write-Host ("  {0,-12} {1} -> {2}  {3}" -f $item.Id, $item.OldSeverity, $item.NewSeverity, $item.Target) -ForegroundColor $color
            }
        }

        if (@($s.ValueChanged).Count -gt 0) {
            $hdr = if ($isBg) { 'Настройки с променена стойност (ValueChanged):' } else { 'Settings value changed (ValueChanged):' }
            Write-Host "`n$hdr" -ForegroundColor Cyan
            foreach ($item in @($s.ValueChanged)) {
                foreach ($ch in @($item.Changes)) {
                    Write-Host ("  {0,-12} {1}: '{2}' -> '{3}'" -f $item.Id, $ch.Field, $ch.Old, $ch.New)
                }
            }
        }

        if (@($s.Renumbered).Count -gt 0) {
            $hdr = if ($isBg) { 'Преномерирани настройки (Renumbered):' } else { 'Renumbered settings (Renumbered):' }
            Write-Host "`n$hdr" -ForegroundColor Magenta
            foreach ($item in @($s.Renumbered)) {
                Write-Host ("  {0} -> {1}  {2}" -f $item.OldId, $item.NewId, $item.Target)
            }
        }

        if (@($s.Added).Count -gt 0) {
            $hdr = if ($isBg) { 'Добавени настройки (Added):' } else { 'Added settings (Added):' }
            Write-Host "`n$hdr" -ForegroundColor Green
            foreach ($item in @($s.Added)) {
                Write-Host ("  {0,-12} {1,-4}  {2} = {3}" -f $item.Id, $item.Severity, $item.Target, $item.Value) -ForegroundColor Green
            }
        }

        if (@($s.Removed).Count -gt 0) {
            $hdr = if ($isBg) { 'Премахнати настройки (Removed):' } else { 'Removed settings (Removed):' }
            Write-Host "`n$hdr" -ForegroundColor Gray
            foreach ($item in @($s.Removed)) {
                Write-Host ("  {0,-12} {1,-4}  {2} = {3}" -f $item.Id, $item.Severity, $item.Target, $item.Value) -ForegroundColor Gray
            }
        }
    }
}

# ---------- dot-source guard ----------
if ($MyInvocation.InvocationName -eq '.') { return }

$paramErr = Get-StigReleaseParameterError -Old $Old -New $New -OldSettings $OldSettings -NewSettings $NewSettings -Language $Language
if ($paramErr) {
    throw $paramErr
}

$xccdfOldPath = $null
$xccdfNewPath = $null
$csvOldPath = $OldSettings
$csvNewPath = $NewSettings

if (-not [string]::IsNullOrWhiteSpace($Old)) {
    if ($Old.Trim().EndsWith('.csv', [StringComparison]::OrdinalIgnoreCase)) {
        $csvOldPath = $Old
        $csvNewPath = $New
    } else {
        $xccdfOldPath = $Old
        $xccdfNewPath = $New
    }
}

$oldHeader = $null
$newHeader = $null
$rulesDiff = $null
$settingsDiff = $null

if ($xccdfOldPath) {
    $oldDoc = Read-StigReleaseXccdf -Path $xccdfOldPath -Benchmark $Benchmark -Language $Language
    $newDoc = Read-StigReleaseXccdf -Path $xccdfNewPath -Benchmark $Benchmark -Language $Language
    $oldHeader = $oldDoc.Header
    $newHeader = $newDoc.Header
    $rulesDiff = Compare-StigReleaseRule -OldRules $oldDoc.Rules -NewRules $newDoc.Rules
}

if ($csvOldPath) {
    $oldCsv = Read-StigSettingsCsv -Path $csvOldPath -Language $Language
    $newCsv = Read-StigSettingsCsv -Path $csvNewPath -Language $Language
    $settingsDiff = Compare-StigSettingsCsv -OldRows $oldCsv.Rows -NewRows $newCsv.Rows `
        -OldFormat $oldCsv.Format -NewFormat $newCsv.Format -Language $Language
    if ($null -eq $oldHeader) {
        $oldHeader = [pscustomobject]@{
            Title    = "Settings ($($oldCsv.Format))"
            Version  = ''
            Release  = ''
            FileName = $oldCsv.FileName
            Label    = (Get-StigSettingsFileLabel -Path $oldCsv.Path)
        }
        $newHeader = [pscustomobject]@{
            Title    = "Settings ($($newCsv.Format))"
            Version  = ''
            Release  = ''
            FileName = $newCsv.FileName
            Label    = (Get-StigSettingsFileLabel -Path $newCsv.Path)
        }
    }
}

$diff = [pscustomobject]@{
    Old      = $oldHeader
    New      = $newHeader
    Rules    = $rulesDiff
    Settings = $settingsDiff
}

Write-StigReleaseDiff -Diff $diff -IncludeRevisionOnly:$IncludeRevisionOnly -Language $Language

if (-not [string]::IsNullOrWhiteSpace($MarkdownPath)) {
    $mdContent = ConvertTo-StigReleaseMarkdown -Diff $diff -IncludeRevisionOnly:$IncludeRevisionOnly
    $savedPath = Save-StigReleaseMarkdown -Path $MarkdownPath -Content $mdContent -Language $Language
    if (-not $WhatIfPreference) {
        if ($Language -eq 'bg') {
            Write-Host "`nMarkdown отчетът е записан в: $savedPath" -ForegroundColor Green
        } else {
            Write-Host "`nMarkdown report written to: $savedPath" -ForegroundColor Green
        }
    }
}

if ($PassThru) {
    return $diff
}
