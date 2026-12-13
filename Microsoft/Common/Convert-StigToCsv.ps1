<#
.SYNOPSIS
  Converts a DISA STIG XCCDF (Manual STIG xml) into CSV files for Invoke-RegistryHardening.ps1.
.DESCRIPTION
  Parses the "Registry Hive / Registry Path / Value Name / Type / Value" blocks of each rule's check text.
    settings.csv      unambiguous HKLM/HKCU registry rules (exact DWORD/String value) -> safe for the engine
    needs-review.csv  everything else (conditional, ranges, multi-value, non-registry) with the reason
  Treats the XML purely as data. Nothing in it is executed.
.EXAMPLE
  .\Convert-StigToCsv.ps1 -XccdfFile .\U_MS_Windows_11_STIG_V2R11_Manual-xccdf.xml -OutDir '..\Windows 11' -Prefix stig
#>
param(
    [string]$XccdfFile,
    [string]$OutDir,
    [string]$Prefix = 'stig'
)
$ErrorActionPreference = 'Stop'

function Test-ValidStigRegistryPath {
    param([string]$RegistryPath)
    if ([string]::IsNullOrWhiteSpace($RegistryPath)) { return $false }
    if ($RegistryPath -match '[()]' -or $RegistryPath -match '\s{2,}') { return $false }
    $trimmed = $RegistryPath.Trim('\')
    if ([string]::IsNullOrWhiteSpace($trimmed)) { return $false }
    foreach ($seg in ($trimmed -split '\\')) {
        if ([string]::IsNullOrEmpty($seg)) { return $false }
        if ($seg -ne $seg.Trim()) { return $false }
    }
    return $true
}

function Test-ValidStigRegistryValueName {
    param([string]$ValueName)
    if ([string]::IsNullOrWhiteSpace($ValueName)) { return $false }
    if ($ValueName -ne $ValueName.Trim()) { return $false }
    if ($ValueName -match '[()]' -or $ValueName -match '\s{2,}') { return $false }
    return $true
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests
if (-not $XccdfFile -or -not $OutDir) {
    throw 'Both -XccdfFile and -OutDir are required.'
}

[xml]$doc = Get-Content -LiteralPath $XccdfFile -Raw -Encoding UTF8
$ns = New-Object Xml.XmlNamespaceManager $doc.NameTable
$ns.AddNamespace('x', $doc.DocumentElement.NamespaceURI)
$sevMap = @{ high = 'CAT1'; medium = 'CAT2'; low = 'CAT3' }
$typeMap = @{ REG_DWORD = 'DWord'; REG_QWORD = 'QWord'; REG_SZ = 'String' }

$good = [System.Collections.Generic.List[object]]::new()
$review = [System.Collections.Generic.List[object]]::new()

foreach ($g in $doc.SelectNodes('//x:Group', $ns)) {
    $rule = $g.SelectSingleNode('x:Rule', $ns)
    $vid = $g.id
    $stigId = $rule.version
    $sev = $sevMap[$rule.severity]
    $title = $rule.title
    $text = [string]$rule.check.'check-content'
    $fixText = if ($rule.fixtext -and $rule.fixtext.'#text') { [string]$rule.fixtext.'#text' } else { [string]$rule.fixtext }

    function Add-Review($reason) {
        $review.Add([pscustomobject]@{ Id = $vid; Severity = $sev; StigId = $stigId; Title = $title; Reason = $reason })
    }

    # collect (hive, path, name, type, value) tuples
    $tuples = @(); $hive = $null; $path = $null; $cur = $null
    if ($text -match 'Registry Path' -or ($text -match '(?i)navigate to the following:' -and $text -match 'Value Name:')) {
        foreach ($line in ($text -split "`r?`n")) {
            $l = $line.Trim()
            if ($l -match '^Registry Hive:\s*(\S+)') {
                $rawH = $Matches[1].ToUpperInvariant()
                $hive = switch ($rawH) {
                    'HKLM' { 'HKEY_LOCAL_MACHINE' }
                    'HKCU' { 'HKEY_CURRENT_USER' }
                    default { $Matches[1] }
                }
            }
            elseif ($l -match '^Registry Path:\s*(.+)$') { $path = $Matches[1].Trim() }
            elseif ($l -match '(?i)navigate to the following:\s*(HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU)(\\.+)$') {
                $rawH = $Matches[1].ToUpperInvariant()
                $hive = if ($rawH -in @('HKLM', 'HKEY_LOCAL_MACHINE')) { 'HKEY_LOCAL_MACHINE' } else { 'HKEY_CURRENT_USER' }
                $path = $Matches[2].Trim().TrimEnd('.').TrimEnd('\')
            }
            elseif ($l -match '^Value Name:\s*(.+)$') { $cur = @{ Hive = $hive; Path = $path; Name = $Matches[1].Trim() } }
            elseif ($l -match '^(?:Value )?Type:\s*(\S+)' -and $cur) { $cur.Type = $Matches[1] }
            elseif ($l -match '^Value:\s*(.*)$' -and $cur) { $cur.Value = $Matches[1].Trim(); $tuples += [pscustomobject]$cur; $cur = $null }
        }
        # Policy-based key + non-policy fallback with identical Name/Type/Value: keep the authoritative policy-based key
        if ($tuples.Count -eq 2 -and
            $text -match 'If the policy-based registry value does not exist,\s*verify the following registry value' -and
            $tuples[0].Hive -eq $tuples[1].Hive -and
            $tuples[0].Name -eq $tuples[1].Name -and
            $tuples[0].Type -eq $tuples[1].Type -and
            $tuples[0].Value -eq $tuples[1].Value -and
            $tuples[0].Path -match '^\\?SOFTWARE\\Policies\\') {
            $tuples = @($tuples[0])
        }
        if (-not $tuples) { Add-Review 'registry path found but no Value Name/Type/Value block parsed'; continue }
    }
    elseif ($text -match '(?is)Windows\s+(?:method|registry):') {
        # Chrome-style "Windows method:" / "Windows registry:" check format
        $winSection = if ($text -match '(?is)Windows\s+(?:method|registry):(.+)$') { $Matches[1] } else { '' }
        $pathMatches = [regex]::Matches($winSection, '(?i)Navigate to\s+(?:the key\s+)?["' + [char]0x201C + ']?(HKLM|HKEY_LOCAL_MACHINE|HKCU|HKEY_CURRENT_USER)(\\[^\r\n"' + [char]0x201D + ']+)')
        if ($pathMatches.Count -eq 0) { Add-Review 'not a registry rule (policy/audit/service/manual check)'; continue }
        if ($pathMatches.Count -gt 1) { Add-Review 'multiple registry paths in prose check'; continue }
        $rawHive = $pathMatches[0].Groups[1].Value.ToUpperInvariant()
        $normHive = if ($rawHive -in @('HKLM', 'HKEY_LOCAL_MACHINE')) { 'HKEY_LOCAL_MACHINE' } else { 'HKEY_CURRENT_USER' }
        $chromePath = $pathMatches[0].Groups[2].Value.Trim().TrimEnd('.').TrimEnd('\')
        if ($normHive -notin @('HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER')) { Add-Review 'unsupported registry hive'; continue }
        $chromeValRe = '(?i)If the\s+(?:(?:value name|key)\s+)?["' + [char]0x201C + ']?([A-Za-z][A-Za-z0-9_]+)["' + [char]0x201D + ']?(?:\s+value name)?\s+does not exist or\s+(?:its value data\s+)?is not set to\s+["' + [char]0x201C + ']?(\d+)[,"' + [char]0x201D + ']?\s*,?\s*(?:then\s+)?this is a finding'
        $vm = [regex]::Match($winSection, $chromeValRe)
        if (-not $vm.Success) {
            if ($chromePath -match '(?i)Blocklist|Allowlist' -or $winSection -match '(?i)value name of 1|list of administrator') {
                Add-Review 'list/indexed registry policy'; continue
            }
            Add-Review 'registry path found but no exact Value/Type criteria parsed'; continue
        }
        $tuples += [pscustomobject]@{
            Hive      = $normHive
            Path      = $chromePath
            Name      = $vm.Groups[1].Value.Trim()
            Type      = 'REG_DWORD'
            Value     = $vm.Groups[2].Value.Trim()
            FromProse = $true
        }
    }
    elseif ($text -match '(?i)(?:Type|Enter)\s+"about:policies"' -and $fixText -match '(?i)Windows group policy:' -and $fixText -match '(?i)Administrative Templates\\Mozilla\\Firefox') {
        # Firefox STIG: top-level boolean policies mapped to HKLM\SOFTWARE\Policies\Mozilla\Firefox (REG_DWORD 1/0)
        $ffRe = '(?i)If\s+"([A-Za-z][A-Za-z0-9_]+)"\s+is not displayed under Policy Name or the Policy Value\s+(?:is not|does not have a value of)\s+"(true|false)",\s*this is a finding'
        $ffMatch = [regex]::Match($text, $ffRe)
        if (-not $ffMatch.Success) {
            Add-Review 'nested/complex Firefox policy or non-registry check'; continue
        }
        $ffBool = $ffMatch.Groups[2].Value.ToLowerInvariant()
        $tuples += [pscustomobject]@{
            Hive      = 'HKEY_LOCAL_MACHINE'
            Path      = '\SOFTWARE\Policies\Mozilla\Firefox'
            Name      = $ffMatch.Groups[1].Value.Trim()
            Type      = 'REG_DWORD'
            Value     = if ($ffBool -eq 'true') { '1' } else { '0' }
            FromProse = $true
        }
    }
    else {
        # Prose registry format (e.g. Microsoft Defender Antivirus, Microsoft Edge, Office 365 ProPlus STIGs)
        $primaryText = ($text -split '(?i)\bAlternate Check\b')[0]
        if ($primaryText -notmatch '(?i)navigate to the following key') {
            Add-Review 'not a registry rule (policy/audit/service/manual check)'; continue
        }
        $pathMatches = [regex]::Matches($primaryText, '(?m)^\s*"?(HKLM|HKEY_LOCAL_MACHINE|HKCU|HKEY_CURRENT_USER)(\\[^\r\n"]+)"?\s*$')
        if ($pathMatches.Count -eq 0) { Add-Review 'not a registry rule (policy/audit/service/manual check)'; continue }
        if ($pathMatches.Count -gt 1) { Add-Review 'multiple registry paths in prose check'; continue }
        $rawHive = $pathMatches[0].Groups[1].Value.ToUpperInvariant()
        $proseHive = if ($rawHive -in @('HKLM', 'HKEY_LOCAL_MACHINE')) { 'HKEY_LOCAL_MACHINE' } else { 'HKEY_CURRENT_USER' }
        $prosePath = $pathMatches[0].Groups[2].Value.Trim().TrimEnd('.').TrimEnd('\')
        if ($proseHive -notin @('HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER')) { Add-Review 'unsupported registry hive'; continue }
        $usedExtendedProse = $false
        $valMatches = [regex]::Matches($primaryText, '(?i)If the value\s+"([^"]+)"\s+is\s*"?(REG_DWORD|REG_QWORD|REG_SZ)\s*=\s*([^",\r\n]+)"?,?\s*this is not a finding')
        if ($valMatches.Count -eq 0) {
            $posRe = '(?i)If the value\s+(?:for\s+)?["' + [char]0x201C + ']?([A-Za-z0-9_.\-]+)["' + [char]0x201D + ']?\s+is(?:\s+set\s+to)?\s+["' + [char]0x201C + ']?(REG_DWORD|REG_QWORD|REG_SZ)\s*=\s*(?:["' + [char]0x201C + ']([^"' + [char]0x201D + '\r\n]+)["' + [char]0x201D + ']|([^"' + [char]0x201D + ',\r\n]+?)),?\s*this is not a finding'
            $valMatches = [regex]::Matches($primaryText, $posRe)
            $usedExtendedProse = ($valMatches.Count -gt 0)
        }
        if ($valMatches.Count -eq 0) {
            $negRe = '(?i)If the value\s+(?:for\s+)?["' + [char]0x201C + ']?([A-Za-z0-9_.\-]+)["' + [char]0x201D + ']?\s+is not set to\s+["' + [char]0x201C + ']?(REG_DWORD|REG_QWORD|REG_SZ)\s*=\s*([^"' + [char]0x201D + '\r\n]+?)["' + [char]0x201D + ']?,?\s*(?:then\s+)?this is a finding'
            $valMatches = [regex]::Matches($primaryText, $negRe)
            $usedExtendedProse = ($valMatches.Count -gt 0)
        }
        if ($valMatches.Count -eq 0) { Add-Review 'registry path found but no exact Value/Type criteria parsed'; continue }
        foreach ($vm in $valMatches) {
            $parsedVal = if ($vm.Groups.Count -ge 5 -and $vm.Groups[4].Success) { $vm.Groups[4].Value.Trim() } else { $vm.Groups[3].Value.Trim() }
            $tuples += [pscustomobject]@{
                Hive      = $proseHive
                Path      = $prosePath
                Name      = $vm.Groups[1].Value.Trim()
                Type      = $vm.Groups[2].Value.ToUpperInvariant()
                Value     = $parsedVal
                FromProse = $usedExtendedProse
            }
        }
    }

    # Ignore obsolete Windows 10 v1709 version-floor notice when checking for NA clauses
    $naCheckText = $text -replace '(?i)This setting is applicable starting with v1709 of Windows 10[.,]\s*It is NA for prior versions\.?', ''

    $reason = $null
    if ($naCheckText -match '\bNA\b|\bN/A\b|not applicable') { $reason = 'has an NA/conditional clause' }
    elseif ($text -match 'one of the following|either|also acceptable|If the system is|If the device is|domain-joined|member of a domain') { $reason = 'conditional / alternative values' }
    elseif (($tuples.Name | Select-Object -Unique).Count -ne $tuples.Count) { $reason = 'same value name with several allowed values' }
    elseif ($tuples | Where-Object { $_.Hive -notin @('HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER') }) { $reason = 'unsupported registry hive' }
    elseif ($tuples | Where-Object { -not $_.Path -or -not $_.Hive }) { $reason = 'registry path/hive not parsed' }
    elseif ($tuples | Where-Object { ($_.Name -match '^\d+$' -and $_.Path -match '(?i)Blocklist|Allowlist') -or $_.Path -match '\\\d+$' }) { $reason = 'list/indexed registry policy' }
    elseif ($tuples | Where-Object { -not (Test-ValidStigRegistryPath $_.Path) -or -not (Test-ValidStigRegistryValueName $_.Name) }) { $reason = 'malformed registry path/name (contains note, parentheses, or extra spaces)' }
    elseif ($tuples | Where-Object { -not $_.Type -or -not $typeMap.ContainsKey($_.Type) }) { $reason = 'unsupported registry type' }
    if ($reason) { Add-Review $reason; continue }

    $rows = @()
    $tupleIdx = 0
    foreach ($t in $tuples) {
        $tupleIdx++
        $isProseString = ($t.PSObject.Properties.Name -contains 'FromProse') -and $t.FromProse -and ($t.Type -eq 'REG_SZ')
        if ($t.Type -eq 'String' -or $isProseString) {
            if ($t.Value -notmatch '^[^()]+$') { $reason = "complex string value: $($t.Value)"; break }
            $val = $t.Value
        }
        else {
            # accept "1", "0x00000001 (1)", "0x00000001 (1) (label)", "0 (or if the Value Name does not exist)";
            # reject anything offering alternatives or ranges ("or less", "1, 3, or 8", ...)
            $v = $t.Value -replace '\(or if the Value Name does not exist\)', ''
            if ($v -match '\bor\b|,' -or $v -notmatch '^(?:0x[0-9a-fA-F]+\s*\()?(\d+)\)?(?:\s|$)') { $reason = "non-exact value: $($t.Value)"; break }
            $val = $Matches[1]
        }
        $hivePrefix = if ($t.Hive -eq 'HKEY_CURRENT_USER') { 'HKCU' } else { 'HKLM' }
        $rowId = if ($tuples.Count -gt 1) { "$vid-$tupleIdx" } else { $vid }
        $rows += [pscustomobject]@{
            Id = $rowId; Severity = $sev
            Path = $hivePrefix + ('\' + $t.Path.Trim('\'))
            Name = $t.Name; Type = $typeMap[$t.Type]; Value = $val
            Description = $title; StigId = $stigId
        }
    }
    if ($reason) { Add-Review $reason; continue }
    foreach ($r in $rows) { $good.Add($r) }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$good | Export-Csv (Join-Path $OutDir "$Prefix-settings.csv") -NoTypeInformation -Encoding UTF8
$review | Export-Csv (Join-Path $OutDir "$Prefix-needs-review.csv") -NoTypeInformation -Encoding UTF8
Write-Host "Rules: $(@($doc.SelectNodes('//x:Group',$ns)).Count) | ready: $($good.Count) rows | needs review: $($review.Count)" -ForegroundColor Cyan
$review | Group-Object Reason | Sort-Object Count -Descending | ForEach-Object { '  {0,3}  {1}' -f $_.Count, $_.Name }
