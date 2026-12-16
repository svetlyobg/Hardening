<#
.SYNOPSIS
  Exports STIG/custom registry and policy rules as GPO-ready artifacts (LGPO text, GptTmpl.inf, audit.csv)
  with dated comments, either as one Combined package or one folder PerRule.
.PARAMETER SettingsFile
  Registry CSV file(s) (stig-settings.csv, custom-settings.csv).
.PARAMETER PolicyFile
  Policy CSV file (policy-settings.csv).
.PARAMETER ExportMode
  Combined (default) = single GPO package | PerRule = separate folder per rule.
.PARAMETER OutDir
  Output directory (defaults to Microsoft\Common\gpo-export-<TargetOS>-<timestamp>).
.PARAMETER TargetOS
  Label used in GPO comments and default folder name (e.g. Windows11, Server2025).
.PARAMETER Type
  Policy types to include: Audit, Account, Right (default: Audit,Account).
.PARAMETER Role
  Member (default) or DC (for Server STIGs).
.PARAMETER Severity
  Filter by CAT1, CAT2, CAT3 (default: all).
.PARAMETER Language
  en (default) or bg.
#>
[CmdletBinding()]
param(
    [string[]]$SettingsFile,
    [object[]]$SettingsSets,
    [string]$PolicyFile,
    [ValidateSet('Combined', 'PerRule')][string]$ExportMode = 'Combined',
    [string]$OutDir,
    [string]$TargetOS = 'Windows',
    [ValidateSet('Audit', 'Account', 'Right')][string[]]$Type = @('Audit', 'Account'),
    [ValidateSet('Member', 'DC')][string]$Role = 'Member',
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [ValidateSet('', 'Block', 'Audit', 'Warn')][string]$AsrMode = '',
    [string]$ExceptionFile,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Get-HardeningProfile.ps1')

$now = Get-Date
$stamp = $now.ToString('yyyy-MM-dd')
$year = $now.ToString('yyyy')
if (-not $OutDir) {
    $OutDir = Join-Path $PSScriptRoot ("gpo-export-{0}-{1}-{2}" -f $TargetOS, $ExportMode.ToLower(), $now.ToString('yyyyMMdd-HHmmss'))
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function ConvertTo-LgpoType([string]$RegType, [string]$Value) {
    switch ($RegType) {
        'DWord'        { "DWORD:$Value" }
        'QWord'        { "QWORD:$Value" }
        'String'       { "SZ:$Value" }
        'ExpandString' { "EXSZ:$Value" }
        'MultiString'  { "MULTISZ:$Value" }
        default        { "SZ:$Value" }
    }
}

function ConvertTo-LgpoPath([string]$FullPath) {
    # Strip HKLM\ or HKCU\ prefix for LGPO text format
    if ($FullPath -match '^HKEY_LOCAL_MACHINE\\(.+)$' -or $FullPath -match '^HKLM\\(.+)$') {
        return @{ Scope = 'Computer'; SubKey = $Matches[1] }
    }
    if ($FullPath -match '^HKEY_CURRENT_USER\\(.+)$' -or $FullPath -match '^HKCU\\(.+)$') {
        return @{ Scope = 'User'; SubKey = $Matches[1] }
    }
    return @{ Scope = 'Computer'; SubKey = $FullPath }
}

function Get-SafeFolderName([string]$Id, [string]$Name) {
    $clean = ("{0}_{1}" -f $Id, $Name) -replace '[^a-zA-Z0-9._-]', '_'
    if ($clean.Length -gt 80) { $clean = $clean.Substring(0, 80) }
    $clean.Trim('_')
}

function Format-LgpoBlock($Row, [string]$DateStamp, [string]$YearStamp) {
    $p = ConvertTo-LgpoPath $Row.Path
    $val = ConvertTo-LgpoType $Row.Type $Row.Value
    @(
        "; Hardening $YearStamp ($DateStamp) | $($Row.Id) [$($Row.Severity)] - $($Row.Description)"
        $p.Scope
        $p.SubKey
        $Row.Name
        $val
        ''
    ) -join "`r`n"
}

function Write-SecInf([string]$Path, [hashtable]$AccountRows, [hashtable]$RightRows, [string]$HeaderComment) {
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine("; $HeaderComment")
    [void]$sb.AppendLine('[Unicode]')
    [void]$sb.AppendLine('Unicode=yes')
    [void]$sb.AppendLine('[Version]')
    [void]$sb.AppendLine('signature="$CHICAGO$"')
    [void]$sb.AppendLine('Revision=1')
    if ($AccountRows.Count) {
        [void]$sb.AppendLine('[System Access]')
        foreach ($k in $AccountRows.Keys) { [void]$sb.AppendLine("$k = $($AccountRows[$k])") }
    }
    if ($RightRows.Count) {
        [void]$sb.AppendLine('[Privilege Rights]')
        foreach ($k in $RightRows.Keys) { [void]$sb.AppendLine("$k = " + ($RightRows[$k] -replace ';', ',')) }
    }
    Set-Content -LiteralPath $Path -Value $sb.ToString() -Encoding Unicode
}

function Write-AuditCsv([string]$Path, $AuditRows) {
    # Standard auditpol /restore CSV header
    $lines = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
    $merged = [ordered]@{}
    foreach ($r in $AuditRows) {
        $prev = $merged[$r.Key]
        $combined = (@($prev, $r.Value) -join ' ')
        $s = $combined -match 'Success'
        $f = $combined -match 'Failure'
        $setting = if ($s -and $f) { 'Success and Failure' } elseif ($s) { 'Success' } elseif ($f) { 'Failure' } else { 'No Auditing' }
        $code = if ($s -and $f) { 3 } elseif ($s) { 1 } elseif ($f) { 2 } else { 0 }
        $merged[$r.Key] = @{ Setting = $setting; Code = $code }
    }
    foreach ($sub in $merged.Keys) {
        $m = $merged[$sub]
        $lines += ",System,$sub,,$($m.Setting),,$($m.Code)"
    }
    Set-Content -LiteralPath $Path -Value ($lines -join "`r`n") -Encoding UTF8
}

# Load registry rules (OS + optional baseline sets)
$regRows = @()
$loadedReg = [System.Collections.Generic.List[object]]::new()
if ($SettingsSets -and $SettingsSets.Count -gt 0) {
    foreach ($setEntry in $SettingsSets) {
        $setName = if ($setEntry.Set) { "$($setEntry.Set)" } else { 'OS' }
        foreach ($f in @($setEntry.Files)) {
            if (-not $f -or -not (Test-Path -LiteralPath $f)) { continue }
            foreach ($csvRow in (Import-Csv -LiteralPath $f)) {
                $csvRow | Add-Member -NotePropertyName 'Set' -NotePropertyValue $setName -Force
                $loadedReg.Add($csvRow)
            }
        }
    }
} elseif ($SettingsFile) {
    foreach ($f in @($SettingsFile | Where-Object { Test-Path -LiteralPath $_ })) {
        foreach ($csvRow in (Import-Csv -LiteralPath $f)) {
            $csvRow | Add-Member -NotePropertyName 'Set' -NotePropertyValue 'OS' -Force
            $loadedReg.Add($csvRow)
        }
    }
}
if ($loadedReg.Count -gt 0) {
    $dedup = [ordered]@{}
    foreach ($r in $loadedReg) {
        $key = "$($r.Path)|$($r.Name)".ToLowerInvariant()
        if (-not $dedup.Contains($key)) {
            $asrInfo = Resolve-AsrRuleWantedValue -Rule $r -AsrMode $AsrMode -Language $Language
            $copy = $r.PSObject.Copy()
            $copy.Value = $asrInfo.WantedValue
            $dedup[$key] = $copy
        }
    }
    $regRows = @($dedup.Values)
    if ($Severity) { $regRows = @($regRows | Where-Object { $Severity -contains $_.Severity }) }
}

# Load policy rules
$polRows = @()
if ($PolicyFile -and (Test-Path $PolicyFile)) {
    $polRows = @(Import-Csv $PolicyFile | Where-Object { $Type -contains $_.Type })
    $polRows = @($polRows | Where-Object { if ($Role -eq 'DC') { $_.Role -in 'All', 'DC' } else { $_.Role -in 'All', 'MS', $null, '' } })
    if ($Severity) { $polRows = @($polRows | Where-Object { $Severity -contains $_.Severity }) }
}

# Rules with an active waiver are not exported: a GPO would enforce them (see waived-rules.csv)
$waivedRows = @()
if (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) {
    $gpoExceptions = @(Import-HardeningException -Path $ExceptionFile -Language $Language)
    Write-ExpiredRuleExceptionWarning -Exceptions $gpoExceptions -Language $Language
    $regSplit = Split-WaivedHardeningRow -Rows $regRows -Exceptions $gpoExceptions
    $polSplit = Split-WaivedHardeningRow -Rows $polRows -Exceptions $gpoExceptions
    $regRows = @($regSplit.Kept)
    $polRows = @($polSplit.Kept)
    $waivedRows = @($regSplit.Waived) + @($polSplit.Waived)
}

$exportedCount = 0

if ($ExportMode -eq 'Combined') {
    if ($regRows.Count) {
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.AppendLine("; Hardening GPO Registry Export - $TargetOS ($Role) - $stamp")
        [void]$sb.AppendLine("; Generated by svetlyobg/Hardening ($year) | Rules: $($regRows.Count)")
        [void]$sb.AppendLine('')
        foreach ($r in $regRows) { [void]$sb.Append((Format-LgpoBlock $r $stamp $year)) }
        Set-Content -LiteralPath (Join-Path $OutDir 'lgpo-registry.txt') -Value $sb.ToString() -Encoding UTF8
        $exportedCount += $regRows.Count
    }

    $acc = [ordered]@{}; $rgt = [ordered]@{}; $aud = @()
    foreach ($r in $polRows) {
        switch ($r.Type) {
            'Account' { $acc[$r.Key] = $r.Value }
            'Right'   { $rgt[$r.Key] = $r.Value }
            'Audit'   { $aud += $r }
        }
    }
    if ($acc.Count + $rgt.Count) {
        Write-SecInf (Join-Path $OutDir 'GptTmpl.inf') $acc $rgt "Hardening GPO Security Policy - $TargetOS ($Role) - $stamp ($year)"
        $exportedCount += ($acc.Count + $rgt.Count)
    }
    if ($aud.Count) {
        Write-AuditCsv (Join-Path $OutDir 'audit.csv') $aud
        $exportedCount += $aud.Count
    }
} else {
    # PerRule mode: one folder per rule
    $perRuleRoot = Join-Path $OutDir 'per-rule'
    New-Item -ItemType Directory -Path $perRuleRoot -Force | Out-Null

    foreach ($r in $regRows) {
        $ruleDir = Join-Path $perRuleRoot (Get-SafeFolderName $r.Id $r.Name)
        New-Item -ItemType Directory -Path $ruleDir -Force | Out-Null
        $content = Format-LgpoBlock $r $stamp $year
        Set-Content -LiteralPath (Join-Path $ruleDir 'lgpo-registry.txt') -Value $content -Encoding UTF8
        $exportedCount++
    }
    foreach ($r in $polRows) {
        $ruleDir = Join-Path $perRuleRoot (Get-SafeFolderName $r.Id $r.Key)
        New-Item -ItemType Directory -Path $ruleDir -Force | Out-Null
        $comment = "Hardening $year ($stamp) | $($r.Id) [$($r.Severity)] - $($r.Description)"
        switch ($r.Type) {
            'Account' { Write-SecInf (Join-Path $ruleDir 'GptTmpl.inf') ([ordered]@{ $r.Key = $r.Value }) ([ordered]@{}) $comment }
            'Right'   { Write-SecInf (Join-Path $ruleDir 'GptTmpl.inf') ([ordered]@{}) ([ordered]@{ $r.Key = $r.Value }) $comment }
            'Audit'   { Write-AuditCsv (Join-Path $ruleDir 'audit.csv') @($r) }
        }
        $exportedCount++
    }
}

$readmeText = @"
Hardening GPO Export ($TargetOS | Role: $Role | Mode: $ExportMode | Date: $stamp)
Rules exported: $exportedCount

1. Apply to Local Group Policy on Windows Pro / Enterprise / Standalone Server (requires Microsoft LGPO.exe):
   LGPO.exe /t lgpo-registry.txt
   LGPO.exe /s GptTmpl.inf
   LGPO.exe /a audit.csv

2. Convert lgpo-registry.txt to registry.pol for Domain Controller / GPMC import:
   LGPO.exe /r lgpo-registry.txt /w registry.pol

3. Import into Active Directory GPO (on a Domain Controller / RSAT machine):
   Create a new GPO in GPMC (e.g. "Hardening - $TargetOS ($year)") and place registry.pol / GptTmpl.inf / audit.csv
   into a GPO backup or apply via LGPO.exe /g.
"@
if ($waivedRows.Count -gt 0) {
    $waivedRows | Select-Object Id, Setting, Reason, Expires | Export-Csv -LiteralPath (Join-Path $OutDir 'waived-rules.csv') -NoTypeInformation -Encoding UTF8
    $readmeText += @"

Rules NOT exported because of an active waiver (exceptions.csv): $($waivedRows.Count) - see waived-rules.csv.
A GPO does not expire with the waiver: export again after a waiver's Expires date to enforce the rule.
"@
}
Set-Content -LiteralPath (Join-Path $OutDir 'README-IMPORT.txt') -Value $readmeText -Encoding UTF8

if ($Language -eq 'bg') {
    Write-Host ("GPO експортът завърши ({0}): {1} правила -> {2}" -f $ExportMode, $exportedCount, $OutDir) -ForegroundColor Green
} else {
    Write-Host ("GPO export complete ({0}): {1} rules -> {2}" -f $ExportMode, $exportedCount, $OutDir) -ForegroundColor Green
}
if ($waivedRows.Count -gt 0) {
    if ($Language -eq 'bg') {
        Write-Host ("Пропуснати поради активно изключение: {0} правила (waived-rules.csv). Експортирайте отново след изтичането им." -f $waivedRows.Count) -ForegroundColor DarkCyan
    } else {
        Write-Host ("Left out because of an active waiver: {0} rules (waived-rules.csv). Export again after they expire." -f $waivedRows.Count) -ForegroundColor DarkCyan
    }
}
