<#
.SYNOPSIS
  Imports external compliance results (XCCDF 1.1/1.2 TestResult, SCC ARF, STIG Viewer .ckl/.cklb,
  and prior Hardening JSON reports), compares two result sets (Diff), and merges manual/external
  findings with live Hardening scan rows. Read-only: never modifies the host system.

.DESCRIPTION
  Supported input formats (detected by file content root, not only by extension):
    - XCCDF 1.1 / 1.2 TestResult XML (SCC, OpenSCAP) and SCC ARF (asset-report-collection)
    - STIG Viewer Classic .ckl (XML CHECKLIST/STIGS/iSTIG/VULN)
    - STIG Viewer v3 .cklb (JSON stigs[].rules[])
    - Hardening JSON reports (hardening-report.json and rollup-report.json, SchemaVersion 1)

.EXAMPLE
  .\Import-HardeningResults.ps1 -Path .\new.cklb -CompareWith .\old-scc-xccdf.xml -OutDir .\cmp -Language bg

.EXAMPLE
  .\Import-HardeningResults.ps1 -Path .\hardening-report.json -MergeExternal .\manual.ckl -OutDir .\merged
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Path,
    [string]$CompareWith,
    [string[]]$MergeExternal,
    [string]$OutDir,
    [ValidateSet('Html', 'Json', 'Cklb')][string[]]$Format = @('Html', 'Json', 'Cklb'),
    [ValidateSet('en', 'bg')][string]$Language = 'en',
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

# ---------- pure helpers (unit-testable; keep above the dot-source guard) ----------

function Resolve-ImportResultPath {
    param([Parameter(Mandatory)][string]$Path)
    $psPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    return [IO.Path]::GetFullPath($psPath)
}

function ConvertTo-ImportSeverity {
    param([AllowNull()][string]$Severity)
    if ([string]::IsNullOrWhiteSpace($Severity)) { return '' }
    switch ($Severity.Trim().ToUpperInvariant()) {
        { $_ -in 'HIGH', 'CAT1', 'CAT I', 'I' }     { return 'CAT1' }
        { $_ -in 'MEDIUM', 'CAT2', 'CAT II', 'II' } { return 'CAT2' }
        { $_ -in 'LOW', 'CAT3', 'CAT III', 'III' }  { return 'CAT3' }
        default                                      { return $Severity.Trim().ToUpperInvariant() }
    }
}

function ConvertTo-XccdfState {
    param([AllowNull()][string]$Result)
    if ([string]::IsNullOrWhiteSpace($Result)) { return 'NOT_REVIEWED' }
    switch ($Result.Trim().ToLowerInvariant()) {
        { $_ -in 'pass', 'fixed' }                                       { return 'OK' }
        'fail'                                                           { return 'DIFF' }
        'notapplicable'                                                  { return 'NOT_APPLICABLE' }
        { $_ -in 'notchecked', 'notselected', 'informational', 'unknown' } { return 'NOT_REVIEWED' }
        'error'                                                          { return 'FAILED' }
        default                                                          { return 'NOT_REVIEWED' }
    }
}

function ConvertTo-ChecklistState {
    param([AllowNull()][string]$Status)
    if ([string]::IsNullOrWhiteSpace($Status)) { return 'NOT_REVIEWED' }
    switch ($Status.Trim().ToLowerInvariant()) {
        { $_ -in 'notafinding', 'not_a_finding' }       { return 'OK' }
        'open'                                           { return 'DIFF' }
        { $_ -in 'not_applicable', 'notapplicable' }     { return 'NOT_APPLICABLE' }
        { $_ -in 'not_reviewed', 'notreviewed' }         { return 'NOT_REVIEWED' }
        default                                          { return 'NOT_REVIEWED' }
    }
}

function Get-RuleIdInfo {
    param([AllowNull()][string]$RawId)
    if ([string]::IsNullOrWhiteSpace($RawId)) {
        return [pscustomobject]@{ RuleId = ''; RuleIdBase = '' }
    }
    $clean = $RawId.Trim()
    $ruleId = $clean
    if ($clean -match '(?i)(?:^|_)rule_(SV-\d+r\d+_rule)$') {
        $ruleId = $Matches[1]
    } elseif ($clean -match '(?i)(?:^|_)rule_(.+)$') {
        $ruleId = $Matches[1]
    } elseif ($clean -match '(?i)(SV-\d+r\d+_rule)$') {
        $ruleId = $Matches[1]
    }

    $ruleIdBase = ''
    if ($ruleId -match '(?i)^(SV-\d+)(?:r\d+_rule)?$') {
        $ruleIdBase = $Matches[1].ToUpperInvariant()
    } elseif ($ruleId -match '(?i)^(.+?)r\d+_rule$') {
        $ruleIdBase = $Matches[1]
    } elseif ($ruleId -match '(?i)^SV-\d+') {
        $ruleIdBase = $Matches[0].ToUpperInvariant()
    }

    return [pscustomobject]@{
        RuleId     = $ruleId
        RuleIdBase = $ruleIdBase
    }
}

function Get-BaseVulnId {
    param([AllowNull()][string]$Id)
    if ([string]::IsNullOrWhiteSpace($Id)) { return '' }
    $clean = $Id.Trim()
    if ($clean -match '(?i)(?:^|_)group_(V-\d+)$') {
        return $Matches[1].ToUpperInvariant()
    }
    if ($clean -match '(?i)^(V-\d+)-\d+$') {
        return $Matches[1].ToUpperInvariant()
    }
    if ($clean -match '(?i)^(V-\d+)$') {
        return $Matches[1].ToUpperInvariant()
    }
    return $clean
}

function Read-SafeXmlDocument {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $fullPath = Resolve-ImportResultPath -Path $Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        if ($Language -eq 'bg') { throw "Файлът не е намерен: $fullPath" }
        throw "File not found: $fullPath"
    }
    $item = Get-Item -LiteralPath $fullPath
    if ($item.Length -eq 0) {
        if ($Language -eq 'bg') { throw "Файлът е празен: $fullPath" }
        throw "File is empty: $fullPath"
    }

    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.IgnoreComments = $true
    $settings.IgnoreWhitespace = $true

    $stream = [System.IO.File]::OpenRead($fullPath)
    $reader = $null
    try {
        $reader = [System.Xml.XmlReader]::Create($stream, $settings)
        $xml = [xml]::new()
        $xml.XmlResolver = $null
        $xml.Load($reader)
        return $xml
    } catch [System.Xml.XmlException] {
        $msg = $_.Exception.Message
        if ($msg -match '(?i)DTD') {
            if ($Language -eq 'bg') {
                throw "DTD декларациите са забранени от съображения за сигурност (DTD prohibited): $fullPath"
            }
            throw "DTD declarations are prohibited for security reasons (DTD prohibited): $fullPath"
        }
        if ($Language -eq 'bg') {
            throw "Невалиден XML файл '$fullPath': $msg"
        }
        throw "Invalid XML file '$fullPath': $msg"
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function ConvertTo-ImportedHardeningRow {
    param(
        [string]$Machine = '',
        [string]$Set = 'OS',
        [string]$Engine = 'External',
        [string]$Type = 'External',
        [string]$Id = '',
        [string]$VulnId = '',
        [string]$RuleId = '',
        [string]$StigId = '',
        [string]$Severity = '',
        [string]$State = 'NOT_REVIEWED',
        [string]$Setting = '',
        [string]$Current = '',
        [string]$Wanted = '',
        [string]$Reason = '',
        [string]$Description = '',
        [string]$Source = '',
        [string]$Comments = '',
        [string]$FindingDetails = ''
    )
    $effSet = if ([string]::IsNullOrWhiteSpace($Set)) { 'OS' } else { $Set.Trim() }
    $effEngine = if ([string]::IsNullOrWhiteSpace($Engine)) { 'External' } else { $Engine.Trim() }
    $effType = if ([string]::IsNullOrWhiteSpace($Type)) { $effEngine } else { $Type.Trim() }
    $effState = if ([string]::IsNullOrWhiteSpace($State)) { 'NOT_REVIEWED' } else { $State.Trim().ToUpperInvariant() }
    $effId = if (-not [string]::IsNullOrWhiteSpace($Id)) { $Id.Trim() } elseif (-not [string]::IsNullOrWhiteSpace($VulnId)) { $VulnId.Trim() } else { '' }
    $effVulnId = if (-not [string]::IsNullOrWhiteSpace($VulnId)) { Get-BaseVulnId -Id $VulnId } elseif ($effId -match '(?i)^V-\d+') { Get-BaseVulnId -Id $effId } else { '' }

    return [pscustomobject]@{
        Machine        = "$Machine".Trim()
        Set            = $effSet
        Engine         = $effEngine
        Type           = $effType
        Id             = $effId
        StigId         = "$StigId".Trim()
        Severity       = ConvertTo-ImportSeverity -Severity $Severity
        State          = $effState
        Setting        = "$Setting"
        Current        = "$Current"
        Wanted         = "$Wanted"
        Reason         = "$Reason"
        Description    = "$Description"
        VulnId         = $effVulnId
        RuleId         = "$RuleId".Trim()
        Source         = "$Source".Trim()
        Comments       = "$Comments"
        FindingDetails = "$FindingDetails"
    }
}

function Read-XccdfTestResult {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $fullPath = Resolve-ImportResultPath -Path $Path
    $xml = Read-SafeXmlDocument -Path $fullPath -Language $Language
    $root = $xml.DocumentElement
    if ($null -eq $root) {
        if ($Language -eq 'bg') { throw "XML файлът няма коренов елемент: $fullPath" }
        throw "XML file has no root element: $fullPath"
    }

    $xccdfNs11 = 'http://checklists.nist.gov/xccdf/1.1'
    $xccdfNs12 = 'http://checklists.nist.gov/xccdf/1.2'
    $validXccdfNs = @($xccdfNs11, $xccdfNs12)

    $isArf = ($root.LocalName -eq 'asset-report-collection')
    $testResultNodes = @(
        $xml.SelectNodes("//*[local-name()='TestResult']") |
        Where-Object { $_.NamespaceURI -in $validXccdfNs }
    )
    if ($testResultNodes.Count -eq 0) {
        if ($Language -eq 'bg') {
            throw "Във файла не е намерен XCCDF TestResult (1.1/1.2): $fullPath"
        }
        throw "No XCCDF TestResult (1.1/1.2) element found in file: $fullPath"
    }

    $primaryTr = $testResultNodes[0]
    $trNs = $primaryTr.NamespaceURI
    $sourceFormat = if ($isArf) {
        'SCC-ARF'
    } elseif ($trNs -eq $xccdfNs11) {
        'XCCDF-1.1'
    } else {
        'XCCDF-1.2'
    }

    # Build optional Benchmark metadata lookup (Group -> VulnId, Rule -> StigId, Severity, Title)
    $benchmarkMeta = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    $benchmarkTitle = ''
    $benchmarkNodes = @(
        $xml.SelectNodes("//*[local-name()='Benchmark']") |
        Where-Object { $_.NamespaceURI -in $validXccdfNs }
    )
    foreach ($bm in $benchmarkNodes) {
        if (-not $benchmarkTitle) {
            $tNode = $bm.SelectSingleNode("*[local-name()='title']")
            if ($null -ne $tNode -and -not [string]::IsNullOrWhiteSpace($tNode.InnerText)) {
                $benchmarkTitle = $tNode.InnerText.Trim()
            }
        }
        foreach ($grp in @($bm.SelectNodes(".//*[local-name()='Group']"))) {
            $rawGrpId = $grp.GetAttribute('id')
            $vulnId = Get-BaseVulnId -Id $rawGrpId
            foreach ($rule in @($grp.SelectNodes("*[local-name()='Rule']"))) {
                $rawRuleId = $rule.GetAttribute('id')
                $parts = Get-RuleIdInfo -RawId $rawRuleId
                $verNode = $rule.SelectSingleNode("*[local-name()='version']")
                $titleNode = $rule.SelectSingleNode("*[local-name()='title']")
                $meta = [pscustomobject]@{
                    VulnId   = $vulnId
                    StigId   = if ($null -ne $verNode) { $verNode.InnerText.Trim() } else { '' }
                    Severity = ConvertTo-ImportSeverity -Severity ($rule.GetAttribute('severity'))
                    Title    = if ($null -ne $titleNode) { $titleNode.InnerText.Trim() } else { '' }
                }
                foreach ($k in @($rawRuleId, $parts.RuleId, $parts.RuleIdBase)) {
                    if (-not [string]::IsNullOrWhiteSpace($k) -and -not $benchmarkMeta.ContainsKey($k)) {
                        $benchmarkMeta[$k] = $meta
                    }
                }
            }
        }
    }

    $hostName = ''
    $targetNode = $primaryTr.SelectSingleNode("*[local-name()='target']")
    if ($null -ne $targetNode -and -not [string]::IsNullOrWhiteSpace($targetNode.InnerText)) {
        $hostName = $targetNode.InnerText.Trim()
    }
    if (-not $hostName -and $isArf) {
        $fqdnNode = $xml.SelectSingleNode("//*[local-name()='fqdn']")
        if ($null -ne $fqdnNode -and -not [string]::IsNullOrWhiteSpace($fqdnNode.InnerText)) {
            $hostName = $fqdnNode.InnerText.Trim()
        }
    }

    $setName = $benchmarkTitle
    if (-not $setName) {
        $trTitle = $primaryTr.SelectSingleNode("*[local-name()='title']")
        if ($null -ne $trTitle -and -not [string]::IsNullOrWhiteSpace($trTitle.InnerText)) {
            $setName = $trTitle.InnerText.Trim()
        }
    }
    if (-not $setName) {
        $bmRef = $primaryTr.SelectSingleNode("*[local-name()='benchmark']")
        if ($null -ne $bmRef) {
            $href = $bmRef.GetAttribute('href')
            if (-not [string]::IsNullOrWhiteSpace($href)) {
                $setName = [IO.Path]::GetFileNameWithoutExtension($href)
            }
        }
    }
    if (-not $setName) { $setName = 'OS' }

    $sourceName = [IO.Path]::GetFileName($fullPath)
    $rows = [System.Collections.Generic.List[object]]::new()

    foreach ($tr in $testResultNodes) {
        foreach ($rr in @($tr.SelectNodes("*[local-name()='rule-result']"))) {
            $idref = $rr.GetAttribute('idref').Trim()
            if ([string]::IsNullOrWhiteSpace($idref)) { continue }
            $resNode = $rr.SelectSingleNode("*[local-name()='result']")
            $rawRes = if ($null -ne $resNode) { $resNode.InnerText.Trim() } else { '' }
            $state = ConvertTo-XccdfState -Result $rawRes

            $parts = Get-RuleIdInfo -RawId $idref
            $meta = $null
            foreach ($k in @($idref, $parts.RuleId, $parts.RuleIdBase)) {
                if (-not [string]::IsNullOrWhiteSpace($k) -and $benchmarkMeta.ContainsKey($k)) {
                    $meta = $benchmarkMeta[$k]
                    break
                }
            }

            $vulnId = if ($null -ne $meta) { $meta.VulnId } else { '' }
            $stigId = if ($null -ne $meta) { $meta.StigId } else { '' }
            $sevAttr = $rr.GetAttribute('severity')
            $severity = if (-not [string]::IsNullOrWhiteSpace($sevAttr)) {
                ConvertTo-ImportSeverity -Severity $sevAttr
            } elseif ($null -ne $meta) {
                $meta.Severity
            } else {
                ''
            }
            $title = if ($null -ne $meta) { $meta.Title } else { '' }

            $msgNodes = @($rr.SelectNodes("*[local-name()='message']"))
            $comments = if ($msgNodes.Count -gt 0) {
                (@($msgNodes | ForEach-Object { $_.InnerText.Trim() } | Where-Object { $_ })) -join ' | '
            } else { '' }

            $rowId = if ($vulnId) { $vulnId } elseif ($parts.RuleIdBase) { $parts.RuleIdBase } else { $parts.RuleId }
            $rows.Add((ConvertTo-ImportedHardeningRow `
                -Machine $hostName `
                -Set $setName `
                -Engine 'External' `
                -Type 'XCCDF' `
                -Id $rowId `
                -VulnId $vulnId `
                -RuleId $parts.RuleId `
                -StigId $stigId `
                -Severity $severity `
                -State $state `
                -Setting $parts.RuleId `
                -Current $rawRes `
                -Wanted 'pass' `
                -Reason $comments `
                -Description $title `
                -Source $sourceName `
                -Comments $comments `
                -FindingDetails $comments))
        }
    }

    return [pscustomobject]@{
        SourceFormat = $sourceFormat
        SourcePath   = $fullPath
        HostName     = $hostName
        Set          = $setName
        TargetOS     = $setName
        Profile      = ''
        Mode         = 'External'
        Rows         = @($rows)
    }
}

function Read-StigChecklistCkl {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $fullPath = Resolve-ImportResultPath -Path $Path
    $xml = Read-SafeXmlDocument -Path $fullPath -Language $Language
    $root = $xml.DocumentElement
    if ($null -eq $root -or $root.LocalName -ne 'CHECKLIST') {
        if ($Language -eq 'bg') {
            throw "Файлът не е валиден STIG Viewer .ckl (липсва коренов елемент CHECKLIST): $fullPath"
        }
        throw "File is not a valid STIG Viewer .ckl (missing CHECKLIST root element): $fullPath"
    }

    $hostName = ''
    $hnNode = $root.SelectSingleNode('ASSET/HOST_NAME')
    if ($null -ne $hnNode -and -not [string]::IsNullOrWhiteSpace($hnNode.InnerText)) {
        $hostName = $hnNode.InnerText.Trim()
    } else {
        $fqdnNode = $root.SelectSingleNode('ASSET/HOST_FQDN')
        if ($null -ne $fqdnNode -and -not [string]::IsNullOrWhiteSpace($fqdnNode.InnerText)) {
            $hostName = $fqdnNode.InnerText.Trim()
        }
    }

    $sourceName = [IO.Path]::GetFileName($fullPath)
    $rows = [System.Collections.Generic.List[object]]::new()
    $firstSet = 'OS'
    $iStigNodes = @($root.SelectNodes('STIGS/iSTIG'))
    if ($iStigNodes.Count -eq 0) {
        if ($Language -eq 'bg') {
            throw "В .ckl файла не са намерени STIGS/iSTIG елементи: $fullPath"
        }
        throw "No STIGS/iSTIG elements found in .ckl file: $fullPath"
    }

    foreach ($iStig in $iStigNodes) {
        $setName = 'OS'
        $titleNode = $iStig.SelectSingleNode("STIG_INFO/SI_DATA[SID_NAME='title']/SID_DATA")
        if ($null -ne $titleNode -and -not [string]::IsNullOrWhiteSpace($titleNode.InnerText)) {
            $setName = $titleNode.InnerText.Trim()
        } else {
            $stigIdNode = $iStig.SelectSingleNode("STIG_INFO/SI_DATA[SID_NAME='stigid']/SID_DATA")
            if ($null -ne $stigIdNode -and -not [string]::IsNullOrWhiteSpace($stigIdNode.InnerText)) {
                $setName = $stigIdNode.InnerText.Trim()
            }
        }
        if ($firstSet -eq 'OS' -and $setName -ne 'OS') { $firstSet = $setName }

        foreach ($vuln in @($iStig.SelectNodes('VULN'))) {
            $attrs = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($sd in @($vuln.SelectNodes('STIG_DATA'))) {
                $kNode = $sd.SelectSingleNode('VULN_ATTRIBUTE')
                $vNode = $sd.SelectSingleNode('ATTRIBUTE_DATA')
                if ($null -ne $kNode -and -not [string]::IsNullOrWhiteSpace($kNode.InnerText)) {
                    $k = $kNode.InnerText.Trim()
                    $v = if ($null -ne $vNode) { $vNode.InnerText.Trim() } else { '' }
                    if (-not $attrs.ContainsKey($k)) { $attrs[$k] = $v }
                }
            }

            $vulnNum = if ($attrs.ContainsKey('Vuln_Num')) { $attrs['Vuln_Num'] } else { '' }
            $rawRuleId = if ($attrs.ContainsKey('Rule_ID')) { $attrs['Rule_ID'] } else { '' }
            $parts = Get-RuleIdInfo -RawId $rawRuleId
            $ruleVer = if ($attrs.ContainsKey('Rule_Ver')) { $attrs['Rule_Ver'] } else { '' }
            $sev = if ($attrs.ContainsKey('Severity')) { $attrs['Severity'] } else { '' }
            $ruleTitle = if ($attrs.ContainsKey('Rule_Title')) { $attrs['Rule_Title'] } else { '' }

            $statusNode = $vuln.SelectSingleNode('STATUS')
            $rawStatus = if ($null -ne $statusNode) { $statusNode.InnerText.Trim() } else { '' }
            $state = ConvertTo-ChecklistState -Status $rawStatus

            $fdNode = $vuln.SelectSingleNode('FINDING_DETAILS')
            $findingDetails = if ($null -ne $fdNode) { $fdNode.InnerText.Trim() } else { '' }

            $cmNode = $vuln.SelectSingleNode('COMMENTS')
            $comments = if ($null -ne $cmNode) { $cmNode.InnerText.Trim() } else { '' }

            $rowId = if ($vulnNum) { $vulnNum } elseif ($ruleVer) { $ruleVer } else { $parts.RuleId }
            $rows.Add((ConvertTo-ImportedHardeningRow `
                -Machine $hostName `
                -Set $setName `
                -Engine 'External' `
                -Type 'CKL' `
                -Id $rowId `
                -VulnId $vulnNum `
                -RuleId $parts.RuleId `
                -StigId $ruleVer `
                -Severity $sev `
                -State $state `
                -Setting $ruleVer `
                -Current $rawStatus `
                -Wanted 'NotAFinding' `
                -Reason $findingDetails `
                -Description $ruleTitle `
                -Source $sourceName `
                -Comments $comments `
                -FindingDetails $findingDetails))
        }
    }

    return [pscustomobject]@{
        SourceFormat = 'CKL'
        SourcePath   = $fullPath
        HostName     = $hostName
        Set          = $firstSet
        TargetOS     = $firstSet
        Profile      = ''
        Mode         = 'External'
        Rows         = @($rows)
    }
}

function Read-StigChecklistCklb {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $fullPath = Resolve-ImportResultPath -Path $Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        if ($Language -eq 'bg') { throw "Файлът не е намерен: $fullPath" }
        throw "File not found: $fullPath"
    }
    $raw = Get-Content -LiteralPath $fullPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        if ($Language -eq 'bg') { throw "Файлът е празен: $fullPath" }
        throw "File is empty: $fullPath"
    }
    try {
        $doc = $raw | ConvertFrom-Json
    } catch {
        if ($Language -eq 'bg') { throw "Невалиден JSON в .cklb файл '$fullPath': $($_.Exception.Message)" }
        throw "Invalid JSON in .cklb file '$fullPath': $($_.Exception.Message)"
    }

    if ($null -eq $doc -or -not ($doc.PSObject.Properties.Name -contains 'stigs') -or $null -eq $doc.stigs) {
        if ($Language -eq 'bg') {
            throw "Файлът не е валиден STIG Viewer .cklb (липсва поле 'stigs'): $fullPath"
        }
        throw "File is not a valid STIG Viewer .cklb (missing 'stigs' field): $fullPath"
    }

    $hostName = ''
    if ($doc.PSObject.Properties.Name -contains 'target_data' -and $null -ne $doc.target_data) {
        if ($doc.target_data.PSObject.Properties.Name -contains 'host_name' -and -not [string]::IsNullOrWhiteSpace("$($doc.target_data.host_name)")) {
            $hostName = "$($doc.target_data.host_name)".Trim()
        } elseif ($doc.target_data.PSObject.Properties.Name -contains 'fqdn' -and -not [string]::IsNullOrWhiteSpace("$($doc.target_data.fqdn)")) {
            $hostName = "$($doc.target_data.fqdn)".Trim()
        }
    }

    $sourceName = [IO.Path]::GetFileName($fullPath)
    $rows = [System.Collections.Generic.List[object]]::new()
    $firstSet = 'OS'

    foreach ($stig in @($doc.stigs)) {
        if ($null -eq $stig) { continue }
        $setName = 'OS'
        if ($stig.PSObject.Properties.Name -contains 'display_name' -and -not [string]::IsNullOrWhiteSpace("$($stig.display_name)")) {
            $setName = "$($stig.display_name)".Trim()
        } elseif ($stig.PSObject.Properties.Name -contains 'stig_name' -and -not [string]::IsNullOrWhiteSpace("$($stig.stig_name)")) {
            $setName = "$($stig.stig_name)".Trim()
        } elseif ($stig.PSObject.Properties.Name -contains 'stig_id' -and -not [string]::IsNullOrWhiteSpace("$($stig.stig_id)")) {
            $setName = "$($stig.stig_id)".Trim()
        }
        if ($firstSet -eq 'OS' -and $setName -ne 'OS') { $firstSet = $setName }

        foreach ($rule in @($stig.rules)) {
            if ($null -eq $rule) { continue }
            $groupId = if ($rule.PSObject.Properties.Name -contains 'group_id' -and $null -ne $rule.group_id) { "$($rule.group_id)".Trim() } else { '' }
            $rawRuleId = if ($rule.PSObject.Properties.Name -contains 'rule_id' -and $null -ne $rule.rule_id) { "$($rule.rule_id)".Trim() } else { '' }
            $parts = Get-RuleIdInfo -RawId $rawRuleId
            $ruleVer = if ($rule.PSObject.Properties.Name -contains 'rule_version' -and $null -ne $rule.rule_version) { "$($rule.rule_version)".Trim() } else { '' }
            $sev = if ($rule.PSObject.Properties.Name -contains 'severity' -and $null -ne $rule.severity) { "$($rule.severity)".Trim() } else { '' }
            $rawStatus = if ($rule.PSObject.Properties.Name -contains 'status' -and $null -ne $rule.status) { "$($rule.status)".Trim() } else { '' }
            $state = ConvertTo-ChecklistState -Status $rawStatus
            $fd = if ($rule.PSObject.Properties.Name -contains 'finding_details' -and $null -ne $rule.finding_details) { "$($rule.finding_details)".Trim() } else { '' }
            $cm = if ($rule.PSObject.Properties.Name -contains 'comments' -and $null -ne $rule.comments) { "$($rule.comments)".Trim() } else { '' }
            $title = if ($rule.PSObject.Properties.Name -contains 'rule_title' -and $null -ne $rule.rule_title) { "$($rule.rule_title)".Trim() } else { '' }

            $rowId = if ($groupId) { $groupId } elseif ($ruleVer) { $ruleVer } else { $parts.RuleId }
            $rows.Add((ConvertTo-ImportedHardeningRow `
                -Machine $hostName `
                -Set $setName `
                -Engine 'External' `
                -Type 'CKLB' `
                -Id $rowId `
                -VulnId $groupId `
                -RuleId $parts.RuleId `
                -StigId $ruleVer `
                -Severity $sev `
                -State $state `
                -Setting $ruleVer `
                -Current $rawStatus `
                -Wanted 'not_a_finding' `
                -Reason $fd `
                -Description $title `
                -Source $sourceName `
                -Comments $cm `
                -FindingDetails $fd))
        }
    }

    return [pscustomobject]@{
        SourceFormat = 'CKLB'
        SourcePath   = $fullPath
        HostName     = $hostName
        Set          = $firstSet
        TargetOS     = $firstSet
        Profile      = ''
        Mode         = 'External'
        Rows         = @($rows)
    }
}

function Read-HardeningReportJson {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $fullPath = Resolve-ImportResultPath -Path $Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        if ($Language -eq 'bg') { throw "Файлът не е намерен: $fullPath" }
        throw "File not found: $fullPath"
    }
    $raw = Get-Content -LiteralPath $fullPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        if ($Language -eq 'bg') { throw "Файлът е празен: $fullPath" }
        throw "File is empty: $fullPath"
    }
    try {
        $doc = $raw | ConvertFrom-Json
    } catch {
        if ($Language -eq 'bg') { throw "Невалиден JSON отчет '$fullPath': $($_.Exception.Message)" }
        throw "Invalid JSON report '$fullPath': $($_.Exception.Message)"
    }

    $propNames = @($doc.PSObject.Properties.Name)
    if ($propNames -notcontains 'SchemaVersion' -or $propNames -notcontains 'Rows') {
        if ($Language -eq 'bg') {
            throw "Невалидна схема на Hardening отчет (липсва SchemaVersion или Rows): $fullPath"
        }
        throw "Invalid Hardening report schema (missing SchemaVersion or Rows): $fullPath"
    }
    if ("$($doc.SchemaVersion)" -ne '1') {
        if ($Language -eq 'bg') {
            throw "Неподдържана версия на схемата SchemaVersion='$($doc.SchemaVersion)' (очаква се 1): $fullPath"
        }
        throw "Unsupported Hardening report SchemaVersion='$($doc.SchemaVersion)' (expected 1): $fullPath"
    }

    $hostName = if ($propNames -contains 'ComputerName' -and -not [string]::IsNullOrWhiteSpace("$($doc.ComputerName)")) {
        "$($doc.ComputerName)".Trim()
    } else { '' }
    $targetOs = if ($propNames -contains 'TargetOS' -and -not [string]::IsNullOrWhiteSpace("$($doc.TargetOS)")) {
        "$($doc.TargetOS)".Trim()
    } else { 'Windows' }
    $profileName = if ($propNames -contains 'Profile' -and $null -ne $doc.Profile) { "$($doc.Profile)".Trim() } else { '' }
    $modeName = if ($propNames -contains 'Mode' -and -not [string]::IsNullOrWhiteSpace("$($doc.Mode)")) { "$($doc.Mode)".Trim() } else { 'Audit' }
    $reportType = if ($propNames -contains 'ReportType' -and -not [string]::IsNullOrWhiteSpace("$($doc.ReportType)")) { "$($doc.ReportType)".Trim() } else { 'SingleMachine' }

    $sourceFormat = if ($reportType -eq 'MultiMachine') { 'HardeningRollup' } else { 'HardeningReport' }
    $sourceName = [IO.Path]::GetFileName($fullPath)
    $hasNormalizer = $null -ne (Get-Command -Name 'ConvertTo-NormalizedReportRow' -ErrorAction SilentlyContinue)

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($doc.Rows)) {
        if ($null -eq $r) { continue }
        $rProps = @($r.PSObject.Properties.Name)
        $baseRow = if ($hasNormalizer) {
            ConvertTo-NormalizedReportRow -Row $r -DefaultMachine $hostName
        } else {
            $m = if ($rProps -contains 'Machine' -and -not [string]::IsNullOrWhiteSpace("$($r.Machine)")) { "$($r.Machine)".Trim() } else { $hostName }
            $s = if ($rProps -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($r.Set)")) { "$($r.Set)".Trim() } else { 'OS' }
            $e = if ($rProps -contains 'Engine' -and -not [string]::IsNullOrWhiteSpace("$($r.Engine)")) { "$($r.Engine)".Trim() } else { 'Registry' }
            $ty = if ($rProps -contains 'Type' -and -not [string]::IsNullOrWhiteSpace("$($r.Type)")) { "$($r.Type)".Trim() } else { $e }
            $sev = if ($rProps -contains 'Severity' -and -not [string]::IsNullOrWhiteSpace("$($r.Severity)")) { "$($r.Severity)".Trim().ToUpperInvariant() } else { '' }
            $cur = if ($rProps -contains 'DisplayCurrent') { "$($r.DisplayCurrent)" } elseif ($rProps -contains 'Current') { "$($r.Current)" } else { '' }
            $desc = if ($rProps -contains 'Description' -and $null -ne $r.Description) { "$($r.Description)" } else { '' }
            $stid = if ($rProps -contains 'StigId' -and $null -ne $r.StigId) { "$($r.StigId)".Trim() } else { '' }
            $rsn = if ($rProps -contains 'Reason' -and $null -ne $r.Reason) { "$($r.Reason)" } else { '' }
            [pscustomobject]@{
                Machine     = $m
                Set         = $s
                Engine      = $e
                Type        = $ty
                Id          = "$($r.Id)"
                StigId      = $stid
                Severity    = $sev
                State       = "$($r.State)".Trim().ToUpperInvariant()
                Setting     = "$($r.Setting)"
                Current     = $cur
                Wanted      = "$($r.Wanted)"
                Reason      = $rsn
                Description = $desc
            }
        }

        $vId = if ($rProps -contains 'VulnId' -and -not [string]::IsNullOrWhiteSpace("$($r.VulnId)")) {
            Get-BaseVulnId -Id "$($r.VulnId)"
        } elseif ($baseRow.Id -match '(?i)^V-\d+') {
            Get-BaseVulnId -Id $baseRow.Id
        } else { '' }
        $ruleId = if ($rProps -contains 'RuleId' -and $null -ne $r.RuleId) { "$($r.RuleId)".Trim() } else { '' }
        $src = if ($rProps -contains 'Source' -and -not [string]::IsNullOrWhiteSpace("$($r.Source)")) { "$($r.Source)".Trim() } else { $sourceName }
        $cm = if ($rProps -contains 'Comments' -and $null -ne $r.Comments) { "$($r.Comments)" } else { '' }
        $fd = if ($rProps -contains 'FindingDetails' -and $null -ne $r.FindingDetails) { "$($r.FindingDetails)" } else { '' }

        $rows.Add([pscustomobject]@{
            Machine        = $baseRow.Machine
            Set            = $baseRow.Set
            Engine         = $baseRow.Engine
            Type           = $baseRow.Type
            Id             = $baseRow.Id
            StigId         = $baseRow.StigId
            Severity       = $baseRow.Severity
            State          = $baseRow.State
            Setting        = $baseRow.Setting
            Current        = $baseRow.Current
            Wanted         = $baseRow.Wanted
            Reason         = $baseRow.Reason
            Description    = $baseRow.Description
            VulnId         = $vId
            RuleId         = $ruleId
            Source         = $src
            Comments       = $cm
            FindingDetails = $fd
        })
    }

    return [pscustomobject]@{
        SourceFormat = $sourceFormat
        SourcePath   = $fullPath
        HostName     = $hostName
        Set          = $targetOs
        TargetOS     = $targetOs
        Profile      = $profileName
        Mode         = $modeName
        ReportType   = $reportType
        Environment  = if ($propNames -contains 'Environment') { $doc.Environment } else { $null }
        Document     = $doc
        Rows         = @($rows)
    }
}

function Import-HardeningResult {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $fullPath = Resolve-ImportResultPath -Path $Path
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        if ($Language -eq 'bg') { throw "Файлът не е намерен: $fullPath" }
        throw "File not found: $fullPath"
    }
    $item = Get-Item -LiteralPath $fullPath
    if ($item.Length -eq 0) {
        if ($Language -eq 'bg') { throw "Файлът е празен: $fullPath" }
        throw "File is empty: $fullPath"
    }

    $raw = Get-Content -LiteralPath $fullPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        if ($Language -eq 'bg') { throw "Файлът е празен: $fullPath" }
        throw "File is empty: $fullPath"
    }
    $trimmed = $raw.TrimStart([char]0xFEFF, ' ', "`t", "`r", "`n")

    if ($trimmed.StartsWith('<')) {
        $xml = Read-SafeXmlDocument -Path $fullPath -Language $Language
        $rootName = if ($null -ne $xml.DocumentElement) { $xml.DocumentElement.LocalName } else { '' }
        if ($rootName -eq 'CHECKLIST') {
            return Read-StigChecklistCkl -Path $fullPath -Language $Language
        }
        $xccdfNs = @('http://checklists.nist.gov/xccdf/1.1', 'http://checklists.nist.gov/xccdf/1.2')
        $hasTr = @($xml.SelectNodes("//*[local-name()='TestResult']") | Where-Object { $_.NamespaceURI -in $xccdfNs }).Count -gt 0
        if ($hasTr -or $rootName -in @('asset-report-collection', 'TestResult')) {
            return Read-XccdfTestResult -Path $fullPath -Language $Language
        }
        if ($Language -eq 'bg') {
            throw "Непознат XML формат (корен '$rootName'). Поддържат се XCCDF TestResult (1.1/1.2), SCC ARF и STIG Viewer .ckl: $fullPath"
        }
        throw "Unrecognized XML format (root '$rootName'). Supported formats: XCCDF TestResult (1.1/1.2), SCC ARF, and STIG Viewer .ckl: $fullPath"
    }

    if ($trimmed.StartsWith('{')) {
        try {
            $json = $trimmed | ConvertFrom-Json
        } catch {
            if ($Language -eq 'bg') { throw "Невалиден JSON файл '$fullPath': $($_.Exception.Message)" }
            throw "Invalid JSON file '$fullPath': $($_.Exception.Message)"
        }
        $props = @($json.PSObject.Properties.Name)
        if ($props -contains 'stigs') {
            return Read-StigChecklistCklb -Path $fullPath -Language $Language
        }
        if ($props -contains 'SchemaVersion' -and $props -contains 'Rows') {
            return Read-HardeningReportJson -Path $fullPath -Language $Language
        }
        if ($Language -eq 'bg') {
            throw "Непознат JSON формат. Поддържат се STIG Viewer .cklb и Hardening JSON отчети (SchemaVersion 1): $fullPath"
        }
        throw "Unrecognized JSON format. Supported formats: STIG Viewer .cklb and Hardening JSON reports (SchemaVersion 1): $fullPath"
    }

    if ($Language -eq 'bg') {
        throw "Непознат формат на файла (очаква се XML или JSON): $fullPath"
    }
    throw "Unrecognized file format (expected XML or JSON): $fullPath"
}

# ---------- rule matching, aggregation, diff, and merge ----------

function Get-HardeningResultKey {
    param([Parameter(Mandatory)]$Row)
    $props = @($Row.PSObject.Properties.Name)
    $rawId = if ($props -contains 'Id' -and $null -ne $Row.Id) { "$($Row.Id)".Trim() } else { '' }
    $rawVuln = if ($props -contains 'VulnId' -and $null -ne $Row.VulnId) { "$($Row.VulnId)".Trim() } else { '' }
    $rawStig = if ($props -contains 'StigId' -and $null -ne $Row.StigId) { "$($Row.StigId)".Trim() } else { '' }
    $rawRule = if ($props -contains 'RuleId' -and $null -ne $Row.RuleId) { "$($Row.RuleId)".Trim() } else { '' }

    $vulnId = ''
    if (-not [string]::IsNullOrWhiteSpace($rawVuln)) {
        $vulnId = Get-BaseVulnId -Id $rawVuln
    } elseif (-not [string]::IsNullOrWhiteSpace($rawId) -and $rawId -notmatch '(?i)^SV-\d+' -and $rawId -notmatch '(?i)^xccdf_') {
        $vulnId = Get-BaseVulnId -Id $rawId
    }

    $stigId = $rawStig
    $ruleIdBase = ''
    if (-not [string]::IsNullOrWhiteSpace($rawRule)) {
        $ruleIdBase = (Get-RuleIdInfo -RawId $rawRule).RuleIdBase
    } elseif (-not [string]::IsNullOrWhiteSpace($rawId) -and ($rawId -match '(?i)^SV-\d+' -or $rawId -match '(?i)^xccdf_')) {
        $ruleIdBase = (Get-RuleIdInfo -RawId $rawId).RuleIdBase
    }

    $allKeys = [System.Collections.Generic.List[string]]::new()
    if ($vulnId) { $allKeys.Add("VULN:$($vulnId.ToUpperInvariant())") }
    if ($stigId) { $allKeys.Add("STIG:$($stigId.ToUpperInvariant())") }
    if ($ruleIdBase) { $allKeys.Add("RULE:$($ruleIdBase.ToUpperInvariant())") }
    if ($allKeys.Count -eq 0 -and $rawId) { $allKeys.Add("ID:$($rawId.ToUpperInvariant())") }

    $primaryKey = if ($allKeys.Count -gt 0) { $allKeys[0] } else { '' }

    return [pscustomobject]@{
        VulnId     = $vulnId
        StigId     = $stigId
        RuleIdBase = $ruleIdBase
        PrimaryKey = $primaryKey
        AllKeys    = @($allKeys)
    }
}

function Resolve-AggregatedHardeningState {
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$States)
    $clean = @($States | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim().ToUpperInvariant() })
    if ($clean.Count -eq 0) { return 'NOT_REVIEWED' }
    if ($clean.Count -eq 1) { return $clean[0] }

    foreach ($s in $clean) {
        if ($s -in @('DIFF', 'FAILED')) { return 'DIFF' }
    }
    $allOk = $true
    foreach ($s in $clean) {
        if ($s -notin @('OK', 'APPLIED')) { $allOk = $false; break }
    }
    if ($allOk) { return 'OK' }

    $priority = @(
        'NEEDS_ADMIN',
        'PENDING_REBOOT',
        'SKIPPED',
        'NOT_REVIEWED',
        'EXCEPTION',
        'NOT_APPLICABLE',
        'APPLIED',
        'OK'
    )
    foreach ($p in $priority) {
        if ($clean -contains $p) { return $p }
    }
    return $clean[0]
}

function ConvertTo-HardeningResultLookup {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Rows,
        [ValidateSet('Auto', 'Aggregate', 'FirstWins')][string]$DuplicatePolicy = 'Auto',
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $byVuln = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    $byStig = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    $byRule = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    $byPrimary = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    $entries = [System.Collections.Generic.List[object]]::new()

    foreach ($row in @($Rows)) {
        if ($null -eq $row) { continue }
        $rowProps = @($row.PSObject.Properties.Name)
        $rowId = if ($rowProps -contains 'Id' -and $null -ne $row.Id) { "$($row.Id)".Trim() } else { '' }
        if ($rowId -like 'BASELINE-*') { continue }

        $keyInfo = Get-HardeningResultKey -Row $row
        if ([string]::IsNullOrWhiteSpace($keyInfo.PrimaryKey)) { continue }

        $engine = if ($rowProps -contains 'Engine' -and -not [string]::IsNullOrWhiteSpace("$($row.Engine)")) { "$($row.Engine)".Trim() } else { 'Registry' }
        $effPolicy = if ($DuplicatePolicy -eq 'Auto') {
            # Split multi-value rules (V-xxxxx-1, V-xxxxx-2, as Hardening's own .cklb writes them)
            # are parts of one rule and aggregate; only an exact duplicate in an external file is first-wins.
            if ($engine -ne 'External' -or $rowId -match '(?i)^V-\d+-\d+$') { 'Aggregate' } else { 'FirstWins' }
        } else {
            $DuplicatePolicy
        }

        # Check if already present by VulnId -> StigId -> RuleIdBase -> PrimaryKey
        $existing = $null
        if ($keyInfo.VulnId -and $byVuln.ContainsKey($keyInfo.VulnId)) {
            $existing = $byVuln[$keyInfo.VulnId]
        } elseif ($keyInfo.StigId -and $byStig.ContainsKey($keyInfo.StigId)) {
            $existing = $byStig[$keyInfo.StigId]
        } elseif ($keyInfo.RuleIdBase -and $byRule.ContainsKey($keyInfo.RuleIdBase)) {
            $existing = $byRule[$keyInfo.RuleIdBase]
        } elseif ($byPrimary.ContainsKey($keyInfo.PrimaryKey)) {
            $existing = $byPrimary[$keyInfo.PrimaryKey]
        }

        if ($null -ne $existing) {
            if ($effPolicy -eq 'FirstWins') {
                $dupId = if ($keyInfo.VulnId) { $keyInfo.VulnId } elseif ($keyInfo.StigId) { $keyInfo.StigId } else { $keyInfo.RuleIdBase }
                if ($Language -eq 'bg') {
                    Write-Warning "Дублиран ключ '$dupId' във външния файл — запазва се първият запис."
                } else {
                    Write-Warning "Duplicate key '$dupId' in external file — keeping the first entry."
                }
                continue
            }
            $existing.Rows.Add($row)
            $allStates = @($existing.Rows | ForEach-Object { "$($_.State)".Trim().ToUpperInvariant() })
            $existing.State = Resolve-AggregatedHardeningState -States $allStates
            if (-not $existing.StigId -and $keyInfo.StigId) {
                $existing.StigId = $keyInfo.StigId
                if (-not $byStig.ContainsKey($keyInfo.StigId)) { $byStig[$keyInfo.StigId] = $existing }
            }
            if (-not $existing.RuleIdBase -and $keyInfo.RuleIdBase) {
                $existing.RuleIdBase = $keyInfo.RuleIdBase
                if (-not $byRule.ContainsKey($keyInfo.RuleIdBase)) { $byRule[$keyInfo.RuleIdBase] = $existing }
            }
            continue
        }

        $rowList = [System.Collections.Generic.List[object]]::new()
        $rowList.Add($row)
        $state = if ($rowProps -contains 'State' -and $null -ne $row.State) { "$($row.State)".Trim().ToUpperInvariant() } else { 'NOT_REVIEWED' }
        $sev = if ($rowProps -contains 'Severity' -and $null -ne $row.Severity) { ConvertTo-ImportSeverity -Severity "$($row.Severity)" } else { '' }
        $setName = if ($rowProps -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($row.Set)")) { "$($row.Set)".Trim() } else { 'OS' }
        $desc = if ($rowProps -contains 'Description' -and $null -ne $row.Description) { "$($row.Description)" } else { '' }
        $ruleId = if ($rowProps -contains 'RuleId' -and $null -ne $row.RuleId) { "$($row.RuleId)".Trim() } else { '' }
        $displayId = if ($keyInfo.VulnId) { $keyInfo.VulnId } elseif ($keyInfo.StigId) { $keyInfo.StigId } elseif ($keyInfo.RuleIdBase) { $keyInfo.RuleIdBase } else { $rowId }

        $entry = [pscustomobject]@{
            Id                = $displayId
            PrimaryKey        = $keyInfo.PrimaryKey
            Keys              = $keyInfo
            VulnId            = $keyInfo.VulnId
            StigId            = $keyInfo.StigId
            RuleId            = $ruleId
            RuleIdBase        = $keyInfo.RuleIdBase
            Severity          = $sev
            Set               = $setName
            State             = $state
            Description       = $desc
            Rows              = $rowList
            RepresentativeRow = $row
        }
        $entries.Add($entry)
        $byPrimary[$keyInfo.PrimaryKey] = $entry
        if ($keyInfo.VulnId -and -not $byVuln.ContainsKey($keyInfo.VulnId)) { $byVuln[$keyInfo.VulnId] = $entry }
        if ($keyInfo.StigId -and -not $byStig.ContainsKey($keyInfo.StigId)) { $byStig[$keyInfo.StigId] = $entry }
        if ($keyInfo.RuleIdBase -and -not $byRule.ContainsKey($keyInfo.RuleIdBase)) { $byRule[$keyInfo.RuleIdBase] = $entry }
    }

    return [pscustomobject]@{
        Entries    = @($entries)
        ByVulnId   = $byVuln
        ByStigId   = $byStig
        ByRuleIdBase = $byRule
        ByPrimary  = $byPrimary
    }
}

function Find-HardeningLookupEntry {
    param(
        [Parameter(Mandatory)]$Lookup,
        [Parameter(Mandatory)]$KeyInfo
    )
    if ($KeyInfo.VulnId -and $Lookup.ByVulnId.ContainsKey($KeyInfo.VulnId)) {
        return [pscustomobject]@{ Entry = $Lookup.ByVulnId[$KeyInfo.VulnId]; MatchedBy = 'VulnId' }
    }
    if ($KeyInfo.StigId -and $Lookup.ByStigId.ContainsKey($KeyInfo.StigId)) {
        return [pscustomobject]@{ Entry = $Lookup.ByStigId[$KeyInfo.StigId]; MatchedBy = 'StigId' }
    }
    if ($KeyInfo.RuleIdBase -and $Lookup.ByRuleIdBase.ContainsKey($KeyInfo.RuleIdBase)) {
        return [pscustomobject]@{ Entry = $Lookup.ByRuleIdBase[$KeyInfo.RuleIdBase]; MatchedBy = 'RuleIdBase' }
    }
    if ($KeyInfo.PrimaryKey -and $Lookup.ByPrimary.ContainsKey($KeyInfo.PrimaryKey)) {
        return [pscustomobject]@{ Entry = $Lookup.ByPrimary[$KeyInfo.PrimaryKey]; MatchedBy = 'Id' }
    }
    return $null
}

function Compare-HardeningResult {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$Baseline,
        [AllowEmptyCollection()][object[]]$Current,
        [string]$BaselineLabel = 'Baseline',
        [string]$CurrentLabel = 'Current',
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $baseLookup = ConvertTo-HardeningResultLookup -Rows $Baseline -DuplicatePolicy 'Auto' -Language $Language
    $currLookup = ConvertTo-HardeningResultLookup -Rows $Current -DuplicatePolicy 'Auto' -Language $Language

    $compliantStates = @('OK', 'APPLIED')
    $failingStates = @('DIFF', 'FAILED')

    $newlyFailing = [System.Collections.Generic.List[object]]::new()
    $remediated = [System.Collections.Generic.List[object]]::new()
    $stillFailing = [System.Collections.Generic.List[object]]::new()
    $unchangedCompliant = [System.Collections.Generic.List[object]]::new()
    $statusChanged = [System.Collections.Generic.List[object]]::new()
    $unchangedOther = [System.Collections.Generic.List[object]]::new()
    $added = [System.Collections.Generic.List[object]]::new()
    $removed = [System.Collections.Generic.List[object]]::new()

    $matchedBaselineKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($cEntry in @($currLookup.Entries)) {
        $match = Find-HardeningLookupEntry -Lookup $baseLookup -KeyInfo $cEntry.Keys
        if ($null -eq $match) {
            $added.Add([pscustomobject]@{
                Category      = 'Added'
                Id            = $cEntry.Id
                VulnId        = $cEntry.VulnId
                StigId        = $cEntry.StigId
                RuleId        = $cEntry.RuleId
                Severity      = $cEntry.Severity
                Set           = $cEntry.Set
                BaselineState = ''
                CurrentState  = $cEntry.State
                Description   = $cEntry.Description
                MatchedBy     = ''
            })
            continue
        }

        $bEntry = $match.Entry
        [void]$matchedBaselineKeys.Add($bEntry.PrimaryKey)

        $bState = $bEntry.State
        $cState = $cEntry.State
        $bComp = $bState -in $compliantStates
        $cComp = $cState -in $compliantStates
        $bFail = $bState -in $failingStates
        $cFail = $cState -in $failingStates

        $category = if ($bComp -and $cFail) {
            'NewlyFailing'
        } elseif ($bFail -and $cComp) {
            'Remediated'
        } elseif ($bFail -and $cFail) {
            'StillFailing'
        } elseif ($bComp -and $cComp) {
            'UnchangedCompliant'
        } elseif ($bState -ne $cState) {
            'StatusChanged'
        } else {
            'UnchangedOther'
        }

        $item = [pscustomobject]@{
            Category      = $category
            Id            = if ($cEntry.VulnId) { $cEntry.VulnId } elseif ($bEntry.VulnId) { $bEntry.VulnId } else { $cEntry.Id }
            VulnId        = if ($cEntry.VulnId) { $cEntry.VulnId } else { $bEntry.VulnId }
            StigId        = if ($cEntry.StigId) { $cEntry.StigId } else { $bEntry.StigId }
            RuleId        = if ($cEntry.RuleId) { $cEntry.RuleId } else { $bEntry.RuleId }
            Severity      = if ($cEntry.Severity) { $cEntry.Severity } else { $bEntry.Severity }
            Set           = if ($cEntry.Set) { $cEntry.Set } else { $bEntry.Set }
            BaselineState = $bState
            CurrentState  = $cState
            Description   = if ($cEntry.Description) { $cEntry.Description } else { $bEntry.Description }
            MatchedBy     = $match.MatchedBy
        }

        switch ($category) {
            'NewlyFailing'       { $newlyFailing.Add($item) }
            'Remediated'         { $remediated.Add($item) }
            'StillFailing'       { $stillFailing.Add($item) }
            'UnchangedCompliant' { $unchangedCompliant.Add($item) }
            'StatusChanged'      { $statusChanged.Add($item) }
            'UnchangedOther'     { $unchangedOther.Add($item) }
        }
    }

    foreach ($bEntry in @($baseLookup.Entries)) {
        if ($matchedBaselineKeys.Contains($bEntry.PrimaryKey)) { continue }
        $removed.Add([pscustomobject]@{
            Category      = 'Removed'
            Id            = $bEntry.Id
            VulnId        = $bEntry.VulnId
            StigId        = $bEntry.StigId
            RuleId        = $bEntry.RuleId
            Severity      = $bEntry.Severity
            Set           = $bEntry.Set
            BaselineState = $bEntry.State
            CurrentState  = ''
            Description   = $bEntry.Description
            MatchedBy     = ''
        })
    }

    $allItems = @(
        @($newlyFailing) + @($remediated) + @($stillFailing) +
        @($unchangedCompliant) + @($statusChanged) + @($unchangedOther) +
        @($added) + @($removed)
    )
    $bySev = [System.Collections.Generic.List[object]]::new()
    foreach ($sev in @('CAT1', 'CAT2', 'CAT3')) {
        $sub = @($allItems | Where-Object { $_.Severity -eq $sev })
        $bySev.Add([pscustomobject]@{
            Severity           = $sev
            NewlyFailing       = @($sub | Where-Object { $_.Category -eq 'NewlyFailing' }).Count
            Remediated         = @($sub | Where-Object { $_.Category -eq 'Remediated' }).Count
            StillFailing       = @($sub | Where-Object { $_.Category -eq 'StillFailing' }).Count
            UnchangedCompliant = @($sub | Where-Object { $_.Category -eq 'UnchangedCompliant' }).Count
            StatusChanged      = @($sub | Where-Object { $_.Category -eq 'StatusChanged' }).Count
            UnchangedOther     = @($sub | Where-Object { $_.Category -eq 'UnchangedOther' }).Count
            Added              = @($sub | Where-Object { $_.Category -eq 'Added' }).Count
            Removed            = @($sub | Where-Object { $_.Category -eq 'Removed' }).Count
        })
    }

    $changes = @(@($newlyFailing) + @($remediated) + @($statusChanged) + @($added) + @($removed))

    return [pscustomobject]@{
        BaselineLabel      = $BaselineLabel
        CurrentLabel       = $CurrentLabel
        Summary            = [pscustomobject]@{
            BaselineTotal      = $baseLookup.Entries.Count
            CurrentTotal       = $currLookup.Entries.Count
            NewlyFailing       = $newlyFailing.Count
            Remediated         = $remediated.Count
            StillFailing       = $stillFailing.Count
            UnchangedCompliant = $unchangedCompliant.Count
            StatusChanged      = $statusChanged.Count
            UnchangedOther     = $unchangedOther.Count
            Added              = $added.Count
            Removed            = $removed.Count
        }
        BySeverity         = @($bySev)
        NewlyFailing       = @($newlyFailing)
        Remediated         = @($remediated)
        StillFailing       = @($stillFailing)
        UnchangedCompliant = @($unchangedCompliant)
        StatusChanged      = @($statusChanged)
        UnchangedOther     = @($unchangedOther)
        Added              = @($added)
        Removed            = @($removed)
        Changes            = $changes
    }
}

function Merge-HardeningExternalResult {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()][object[]]$LiveRows,
        [AllowEmptyCollection()][object[]]$ExternalRows,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $liveList = @($LiveRows | Where-Object { $null -ne $_ })
    $liveLookup = ConvertTo-HardeningResultLookup -Rows $liveList -DuplicatePolicy 'Aggregate' -Language $Language
    $extLookup = ConvertTo-HardeningResultLookup -Rows $ExternalRows -DuplicatePolicy 'FirstWins' -Language $Language

    $mergedRows = [System.Collections.Generic.List[object]]::new()
    foreach ($lr in $liveList) { $mergedRows.Add($lr) }

    $addedExternal = [System.Collections.Generic.List[object]]::new()
    $conflicts = [System.Collections.Generic.List[object]]::new()

    foreach ($extEntry in @($extLookup.Entries)) {
        $extRow = $extEntry.RepresentativeRow
        $extProps = @($extRow.PSObject.Properties.Name)
        $extSource = if ($extProps -contains 'Source' -and $null -ne $extRow.Source) { "$($extRow.Source)" } else { '' }
        $extComments = if ($extProps -contains 'Comments' -and $null -ne $extRow.Comments) { "$($extRow.Comments)" } else { '' }
        $extFd = if ($extProps -contains 'FindingDetails' -and $null -ne $extRow.FindingDetails) { "$($extRow.FindingDetails)" } else { '' }

        $match = Find-HardeningLookupEntry -Lookup $liveLookup -KeyInfo $extEntry.Keys
        if ($null -ne $match) {
            $liveEntry = $match.Entry
            $liveEff = if ($liveEntry.State -eq 'APPLIED') { 'OK' } else { $liveEntry.State }
            $extEff = if ($extEntry.State -eq 'APPLIED') { 'OK' } else { $extEntry.State }
            if ($liveEff -ne $extEff) {
                $conflicts.Add([pscustomobject]@{
                    Id              = $liveEntry.Id
                    VulnId          = if ($liveEntry.VulnId) { $liveEntry.VulnId } else { $extEntry.VulnId }
                    StigId          = if ($liveEntry.StigId) { $liveEntry.StigId } else { $extEntry.StigId }
                    Severity        = if ($liveEntry.Severity) { $liveEntry.Severity } else { $extEntry.Severity }
                    Set             = $liveEntry.Set
                    LiveState       = $liveEntry.State
                    ExternalState   = $extEntry.State
                    ExternalSource  = $extSource
                    ExternalComment = $extComments
                    FindingDetails  = $extFd
                    Description     = if ($liveEntry.Description) { $liveEntry.Description } else { $extEntry.Description }
                    MatchedBy       = $match.MatchedBy
                })
            }
            continue
        }

        $extRowCopy = ConvertTo-ImportedHardeningRow `
            -Machine $(if ($extProps -contains 'Machine') { "$($extRow.Machine)" } else { '' }) `
            -Set $extEntry.Set `
            -Engine 'External' `
            -Type $(if ($extProps -contains 'Type' -and -not [string]::IsNullOrWhiteSpace("$($extRow.Type)")) { "$($extRow.Type)" } else { 'External' }) `
            -Id $extEntry.Id `
            -VulnId $extEntry.VulnId `
            -RuleId $extEntry.RuleId `
            -StigId $extEntry.StigId `
            -Severity $extEntry.Severity `
            -State $extEntry.State `
            -Setting $(if ($extProps -contains 'Setting') { "$($extRow.Setting)" } else { '' }) `
            -Current $(if ($extProps -contains 'Current') { "$($extRow.Current)" } else { '' }) `
            -Wanted $(if ($extProps -contains 'Wanted') { "$($extRow.Wanted)" } else { '' }) `
            -Reason $(if ($extProps -contains 'Reason') { "$($extRow.Reason)" } else { '' }) `
            -Description $extEntry.Description `
            -Source $extSource `
            -Comments $extComments `
            -FindingDetails $extFd

        $mergedRows.Add($extRowCopy)
        $addedExternal.Add($extRowCopy)
    }

    return [pscustomobject]@{
        Rows              = @($mergedRows)
        AddedExternalRows = @($addedExternal)
        Conflicts         = @($conflicts)
        Summary           = [pscustomobject]@{
            LiveCount          = $liveList.Count
            ExternalCount      = $extLookup.Entries.Count
            AddedExternalCount = $addedExternal.Count
            ConflictCount      = $conflicts.Count
            MergedCount        = $mergedRows.Count
        }
    }
}

function Write-HardeningComparisonConsole {
    param(
        [Parameter(Mandatory)]$Comparison,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $s = $Comparison.Summary
    if ($Language -eq 'bg') {
        Write-Host ""
        Write-Host ("Сравнение: {0} -> {1}" -f $Comparison.BaselineLabel, $Comparison.CurrentLabel) -ForegroundColor Cyan
        Write-Host ("  Нови несъответствия : {0}" -f $s.NewlyFailing) -ForegroundColor $(if ($s.NewlyFailing -gt 0) { 'Red' } else { 'Gray' })
        Write-Host ("  Отстранени          : {0}" -f $s.Remediated) -ForegroundColor $(if ($s.Remediated -gt 0) { 'Green' } else { 'Gray' })
        Write-Host ("  Все още несъотв.    : {0}" -f $s.StillFailing) -ForegroundColor $(if ($s.StillFailing -gt 0) { 'Yellow' } else { 'Gray' })
        Write-Host ("  Без промяна (ОК)    : {0}" -f $s.UnchangedCompliant) -ForegroundColor Gray
        Write-Host ("  Променен статус     : {0}" -f $s.StatusChanged) -ForegroundColor $(if ($s.StatusChanged -gt 0) { 'Yellow' } else { 'Gray' })
        Write-Host ("  Добавени / Премахнати: {0} / {1}" -f $s.Added, $s.Removed) -ForegroundColor Cyan
    } else {
        Write-Host ""
        Write-Host ("Comparison: {0} -> {1}" -f $Comparison.BaselineLabel, $Comparison.CurrentLabel) -ForegroundColor Cyan
        Write-Host ("  Newly Failing       : {0}" -f $s.NewlyFailing) -ForegroundColor $(if ($s.NewlyFailing -gt 0) { 'Red' } else { 'Gray' })
        Write-Host ("  Remediated          : {0}" -f $s.Remediated) -ForegroundColor $(if ($s.Remediated -gt 0) { 'Green' } else { 'Gray' })
        Write-Host ("  Still Failing       : {0}" -f $s.StillFailing) -ForegroundColor $(if ($s.StillFailing -gt 0) { 'Yellow' } else { 'Gray' })
        Write-Host ("  Unchanged Compliant : {0}" -f $s.UnchangedCompliant) -ForegroundColor Gray
        Write-Host ("  Status Changed      : {0}" -f $s.StatusChanged) -ForegroundColor $(if ($s.StatusChanged -gt 0) { 'Yellow' } else { 'Gray' })
        Write-Host ("  Added / Removed     : {0} / {1}" -f $s.Added, $s.Removed) -ForegroundColor Cyan
    }

    foreach ($item in @($Comparison.NewlyFailing)) {
        Write-Host ("  [NewlyFailing] {0} ({1}) {2} -> {3}" -f $item.Id, $item.Severity, $item.BaselineState, $item.CurrentState) -ForegroundColor Red
    }
    foreach ($item in @($Comparison.Remediated)) {
        Write-Host ("  [Remediated]   {0} ({1}) {2} -> {3}" -f $item.Id, $item.Severity, $item.BaselineState, $item.CurrentState) -ForegroundColor Green
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests / callers

# ---------- CLI entry point ----------

if ([string]::IsNullOrWhiteSpace($Path)) {
    if ($Language -eq 'bg') {
        throw 'Подайте входен файл чрез -Path (XCCDF XML, SCC ARF, .ckl, .cklb или Hardening JSON отчет).'
    }
    throw 'Provide an input file via -Path (XCCDF XML, SCC ARF, .ckl, .cklb, or Hardening JSON report).'
}

$primary = Import-HardeningResult -Path $Path -Language $Language
$effectiveRows = @($primary.Rows)
$conflicts = @()
$comparison = $null

if ($MergeExternal -and $MergeExternal.Count -gt 0) {
    $allExtRows = [System.Collections.Generic.List[object]]::new()
    foreach ($extPath in @($MergeExternal)) {
        if ([string]::IsNullOrWhiteSpace($extPath)) { continue }
        $extData = Import-HardeningResult -Path $extPath -Language $Language
        foreach ($er in @($extData.Rows)) { $allExtRows.Add($er) }
    }
    $merged = Merge-HardeningExternalResult -LiveRows $effectiveRows -ExternalRows @($allExtRows) -Language $Language
    $effectiveRows = @($merged.Rows)
    $conflicts = @($merged.Conflicts)
    if ($Language -eq 'bg') {
        Write-Host ("Обединени външни резултати: +{0} добавени, {1} конфликта." -f $merged.Summary.AddedExternalCount, $merged.Summary.ConflictCount) -ForegroundColor Cyan
    } else {
        Write-Host ("Merged external results: +{0} added, {1} conflict(s)." -f $merged.Summary.AddedExternalCount, $merged.Summary.ConflictCount) -ForegroundColor Cyan
    }
}

if (-not [string]::IsNullOrWhiteSpace($CompareWith)) {
    $baseline = Import-HardeningResult -Path $CompareWith -Language $Language
    $baseLabel = [IO.Path]::GetFileName($baseline.SourcePath)
    $currLabel = [IO.Path]::GetFileName($primary.SourcePath)
    $comparison = Compare-HardeningResult -Baseline $baseline.Rows -Current $effectiveRows -BaselineLabel $baseLabel -CurrentLabel $currLabel -Language $Language
    Write-HardeningComparisonConsole -Comparison $comparison -Language $Language
}

# Save own parameters before dot-sourcing Export-HardeningReport.ps1 (overlapping OutDir/Format/Language/PassThru/CompareWith/MergeExternal)
$ownParams = @{}
foreach ($pn in $MyInvocation.MyCommand.Parameters.Keys) {
    $pv = Get-Variable -Name $pn -Scope Local -ErrorAction SilentlyContinue
    if ($null -ne $pv) { $ownParams[$pn] = $pv.Value }
}
. (Join-Path $PSScriptRoot 'Export-HardeningReport.ps1')
foreach ($kv in $ownParams.GetEnumerator()) {
    Set-Variable -Name $kv.Key -Value $kv.Value -Scope Local -WhatIf:$false -Confirm:$false
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$resolvedOutDir = if ([string]::IsNullOrWhiteSpace($OutDir)) {
    Join-Path $PSScriptRoot ("import-{0}" -f $stamp)
} else {
    Resolve-ImportResultPath -Path $OutDir
}

$hostName = if (-not [string]::IsNullOrWhiteSpace($primary.HostName)) { $primary.HostName } else { $env:COMPUTERNAME }
$targetOs = if (-not [string]::IsNullOrWhiteSpace($primary.TargetOS)) { $primary.TargetOS } else { 'Windows' }
$doc = ConvertTo-HardeningReportDocument `
    -Rows $effectiveRows `
    -TargetOS $targetOs `
    -ProfileName $primary.Profile `
    -Mode $primary.Mode `
    -HostName $hostName `
    -Language $Language `
    -Comparison $comparison `
    -Conflicts $conflicts

$written = [System.Collections.Generic.List[string]]::new()
$actionWrite = if ($Language -eq 'bg') { 'Запис на отчет' } else { 'Write report' }

if ($Format -contains 'Json') {
    $p = Join-Path $resolvedOutDir 'hardening-report.json'
    if ($PSCmdlet.ShouldProcess($p, $actionWrite)) {
        Save-TextFileAtomic -Path $p -Content ($doc | ConvertTo-Json -Depth 10)
        $written.Add($p)
    }
}
if ($Format -contains 'Html') {
    $p = Join-Path $resolvedOutDir 'hardening-report.html'
    if ($PSCmdlet.ShouldProcess($p, $actionWrite)) {
        Save-TextFileAtomic -Path $p -Content (ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language $Language)
        $written.Add($p)
    }
}
if ($Format -contains 'Cklb') {
    $cklb = ConvertTo-StigChecklistDocument -Rows $effectiveRows -TargetOS $targetOs -HostName $hostName
    $safeHost = ($hostName -replace '[^\w\.-]', '_')
    $safeOs = ($targetOs -replace '[^\w\.-]', '_')
    $p = Join-Path $resolvedOutDir ("{0}-{1}.cklb" -f $safeHost, $safeOs)
    if ($PSCmdlet.ShouldProcess($p, $actionWrite)) {
        Save-TextFileAtomic -Path $p -Content ($cklb | ConvertTo-Json -Depth 10)
        $written.Add($p)
    }
}

if ($written.Count -gt 0) {
    $savedMsg = if ($Language -eq 'bg') { "Отчетите са записани в: $resolvedOutDir" } else { "Reports saved to: $resolvedOutDir" }
    Write-Host $savedMsg -ForegroundColor Cyan
    foreach ($w in $written) { Write-Host "  - $w" -ForegroundColor Gray }
}

if ($PassThru) {
    [pscustomobject]@{
        Source     = $primary
        OutDir     = $resolvedOutDir
        Files      = @($written)
        Comparison = $comparison
        Conflicts  = @($conflicts)
        Document   = $doc
    }
}
