<#
.SYNOPSIS
  Exports STIG/custom registry rules for Microsoft Intune (Custom OMA-URI Configuration Profile
  JSON + CSV) and Intune Proactive Remediations / Azure Arc Run Command scripts.
.PARAMETER SettingsFile
  One or more registry CSV files.
.PARAMETER SettingsSets
  Structured array of @{ Set = '<name>'; Files = @(...) } sets.
.PARAMETER OutDir
  Output directory (defaults to Microsoft\Common\intune-export-<TargetOS>-<timestamp>).
.PARAMETER TargetOS
  Label used in profile names and default folder name (e.g. Windows11, Server2025).
.PARAMETER Severity
  Filter by CAT1, CAT2, CAT3.
.PARAMETER AsrMode
  Optional ASR mode override: Block, Audit, Warn.
.PARAMETER Language
  en (default) or bg.
#>
[CmdletBinding()]
param(
    [string[]]$SettingsFile,
    [object[]]$SettingsSets,
    [string]$OutDir,
    [string]$TargetOS = 'Windows',
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [ValidateSet('', 'Block', 'Audit', 'Warn')][string]$AsrMode = '',
    [string]$ExceptionFile,
    [ValidateSet('en', 'bg')][string]$Language = 'en',
    [switch]$PassThru
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Get-HardeningProfile.ps1')

# ---------- pure helpers (unit-testable; dot-source guard below) ----------
function ConvertTo-IntuneOmaUriEntry {
    param([Parameter(Mandatory)]$Row)
    $path = "$($Row.Path)".Trim()
    $name = "$($Row.Name)".Trim()
    $type = "$($Row.Type)".Trim()
    $val  = "$($Row.Value)"

    $scopePrefix = if ($path -imatch '^(?:HKCU|HKEY_CURRENT_USER)\\') { './User' } else { './Device' }
    $omaDataType = if ($type -in 'DWord', 'QWord') { '#microsoft.graph.omaSettingInteger' } else { '#microsoft.graph.omaSettingString' }
    $typedValue  = if ($type -in 'DWord', 'QWord') {
        $i = 0
        if ([int]::TryParse($val, [ref]$i)) { $i } else { $val }
    } else { $val }

    $omaUri = $null
    $cspArea = $null

    # 1. Microsoft Edge ADMX-backed Policy CSP
    if ($path -imatch '\\SOFTWARE\\Policies\\Microsoft\\Edge(?:\\(.+))?$') {
        $sub = if ($Matches[1]) { ($Matches[1] -replace '\\', '~') } else { '' }
        $area = if ($sub) { "Edge~Policy~microsoft_edge~$sub" } else { 'Edge~Policy~microsoft_edge' }
        $omaUri = "$scopePrefix/Vendor/MSFT/Policy/Config/$area/$name"
        $cspArea = 'Edge Policy CSP'
    }
    # 2. Google Chrome ADMX-backed Policy CSP
    elseif ($path -imatch '\\SOFTWARE\\Policies\\Google\\Chrome(?:\\(.+))?$') {
        $sub = if ($Matches[1]) { ($Matches[1] -replace '\\', '~') } else { '' }
        $area = if ($sub) { "Chrome~Policy~googlechrome~$sub" } else { 'Chrome~Policy~googlechrome' }
        $omaUri = "$scopePrefix/Vendor/MSFT/Policy/Config/$area/$name"
        $cspArea = 'Chrome Policy CSP'
    }
    # 3. Defender Attack Surface Reduction (ASR) rules
    elseif ($path -imatch '\\Windows Defender Exploit Guard\\ASR\\Rules$') {
        $omaUri = './Device/Vendor/MSFT/Policy/Config/Defender/AttackSurfaceReductionRules'
        $omaDataType = '#microsoft.graph.omaSettingString'
        $typedValue = "$name=$val"
        $cspArea = 'Defender CSP (ASR)'
    }
    # 4. Microsoft Defender Antivirus Policy CSP
    elseif ($path -imatch '\\SOFTWARE\\Policies\\Microsoft\\Windows Defender(?:\\(.+))?$') {
        $omaUri = "./Device/Vendor/MSFT/Policy/Config/Defender/$name"
        $cspArea = 'Defender CSP'
    }
    # 5. Windows Defender Firewall MdmStore CSP
    elseif ($path -imatch '\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\(DomainProfile|PrivateProfile|PublicProfile)$') {
        $profName = switch ($Matches[1]) {
            'DomainProfile'  { 'DomainProfile' }
            'PrivateProfile' { 'PrivateProfile' }
            'PublicProfile'  { 'PublicProfile' }
        }
        $omaUri = "./Device/Vendor/MSFT/Firewall/MdmStore/$profName/$name"
        $cspArea = 'Firewall CSP'
    }
    # 6. Microsoft 365 Apps / Office ADMX-backed Policy CSP
    elseif ($path -imatch '\\SOFTWARE\\Policies\\Microsoft\\Office\\16\.0\\(.+)$') {
        $sub = ($Matches[1] -replace '\\', '~')
        $omaUri = "$scopePrefix/Vendor/MSFT/Policy/Config/Office16~$sub/$name"
        $cspArea = 'Office ADMX Policy CSP'
    }
    # 7. Standard Windows Policies under SOFTWARE\Policies\Microsoft\Windows\<Area>
    elseif ($path -imatch '\\SOFTWARE\\Policies\\Microsoft\\Windows\\([^\\]+)(?:\\(.+))?$') {
        $area = $Matches[1]
        $omaUri = "$scopePrefix/Vendor/MSFT/Policy/Config/$area/$name"
        $cspArea = 'Windows Policy CSP'
    }

    if ($null -eq $omaUri) {
        return [pscustomobject]@{
            Mapped      = $false
            Id          = "$($Row.Id)"
            Severity    = "$($Row.Severity)"
            Path        = $path
            Name        = $name
            Type        = $type
            Value       = $val
            Reason      = 'No direct built-in Policy CSP URI (use generated Intune Remediation / Azure Arc script)'
            Description = "$($Row.Description)"
        }
    }

    return [pscustomobject]@{
        Mapped       = $true
        Id           = "$($Row.Id)"
        Severity     = "$($Row.Severity)"
        CspArea      = $cspArea
        OmaUri       = $omaUri
        OmaDataType  = $omaDataType
        Value        = $typedValue
        DisplayName  = "$($Row.Id) - $name"
        Description  = "$($Row.Description)"
        OriginalPath = $path
        Name         = $name
    }
}

function ConvertTo-IntuneOmaUriProfile {
    param(
        [object[]]$Entries,
        [string]$TargetOS = 'Windows',
        [string]$Stamp = (Get-Date -Format 'yyyy-MM-dd')
    )
    $mapped = @($Entries | Where-Object { $null -ne $_ -and $_.Mapped })

    # Aggregate ASR entries into one combined AttackSurfaceReductionRules OMA-URI setting (GUID=Value|GUID=Value)
    $asrEntries = @($mapped | Where-Object { $_.OmaUri -eq './Device/Vendor/MSFT/Policy/Config/Defender/AttackSurfaceReductionRules' })
    $otherEntries = @($mapped | Where-Object { $_.OmaUri -ne './Device/Vendor/MSFT/Policy/Config/Defender/AttackSurfaceReductionRules' })

    $omaSettings = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $otherEntries) {
        $omaSettings.Add([ordered]@{
            '@odata.type' = $e.OmaDataType
            displayName   = $e.DisplayName
            description   = $e.Description
            omaUri        = $e.OmaUri
            value         = $e.Value
        })
    }
    if ($asrEntries.Count -gt 0) {
        $combinedAsr = (@($asrEntries | ForEach-Object { "$($_.Value)" } | Sort-Object -Unique) -join '|')
        $omaSettings.Add([ordered]@{
            '@odata.type' = '#microsoft.graph.omaSettingString'
            displayName   = 'Defender - AttackSurfaceReductionRules (Combined)'
            description   = "Combined DISA STIG ASR rules ($($asrEntries.Count) rules)"
            omaUri        = './Device/Vendor/MSFT/Policy/Config/Defender/AttackSurfaceReductionRules'
            value         = $combinedAsr
        })
    }

    return [ordered]@{
        '@odata.type' = '#microsoft.graph.windows10CustomConfiguration'
        displayName   = "DISA STIG Hardening - $TargetOS ($Stamp)"
        description   = "Auto-generated from Hardening repository on $Stamp ($($omaSettings.Count) OMA-URI settings)"
        omaSettings   = @($omaSettings)
    }
}

function ConvertTo-IntuneRemediationScript {
    param(
        [Parameter(Mandatory)][object[]]$Rows,
        [ValidateSet('Detect', 'Remediate')][string]$ScriptKind = 'Detect'
    )
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('# Auto-generated by Export-HardeningIntune.ps1 for Intune Proactive Remediations / Azure Arc Run Command')
    [void]$sb.AppendLine('$ErrorActionPreference = ''Stop''')
    [void]$sb.AppendLine('$rules = @(')
    foreach ($r in @($Rows)) {
        $pEsc = "$($r.Path)".Replace("'", "''")
        $nEsc = "$($r.Name)".Replace("'", "''")
        $tEsc = "$($r.Type)".Replace("'", "''")
        $vEsc = "$($r.Value)".Replace("'", "''")
        $idEsc = "$($r.Id)".Replace("'", "''")
        [void]$sb.AppendLine("    @{ Id = '$idEsc'; Path = '$pEsc'; Name = '$nEsc'; Type = '$tEsc'; Value = '$vEsc' }")
    }
    [void]$sb.AppendLine(')')

    if ($ScriptKind -eq 'Detect') {
        [void]$sb.AppendLine(@'
$nonCompliant = @()
foreach ($r in $rules) {
    $key = "Registry::$($r.Path)"
    if (-not (Test-Path -LiteralPath $key)) { $nonCompliant += $r.Id; continue }
    $item = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
    try {
        if ($null -eq $item -or ($item.GetValueNames() -notcontains $r.Name)) { $nonCompliant += $r.Id; continue }
        $kind = "$($item.GetValueKind($r.Name))"
        $val  = "$($item.GetValue($r.Name))"
        if ($kind -ne $r.Type -or $val -ne "$($r.Value)") { $nonCompliant += $r.Id }
    } finally {
        if ($null -ne $item) { $item.Close() }
    }
}
if ($nonCompliant.Count -gt 0) {
    Write-Output ("Non-compliant ($($nonCompliant.Count)): " + ($nonCompliant -join ', '))
    exit 1
}
Write-Output "Compliant ($($rules.Count) rules)"
exit 0
'@)
    } else {
        [void]$sb.AppendLine(@'
foreach ($r in $rules) {
    $key = "Registry::$($r.Path)"
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    $want = if ($r.Type -eq 'DWord') { [int]$r.Value } elseif ($r.Type -eq 'QWord') { [int64]$r.Value } else { $r.Value }
    New-ItemProperty -LiteralPath $key -Name $r.Name -Value $want -PropertyType $r.Type -Force | Out-Null
}
Write-Output "Applied $($rules.Count) registry rules"
exit 0
'@)
    }
    return $sb.ToString()
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests

$now = Get-Date
$stamp = $now.ToString('yyyy-MM-dd')
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $PSScriptRoot ("intune-export-{0}-{1}" -f ($TargetOS -replace '\s+', ''), $now.ToString('yyyyMMdd-HHmmss'))
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Load & deduplicate registry rules
$loaded = [System.Collections.Generic.List[object]]::new()
if ($SettingsSets -and $SettingsSets.Count -gt 0) {
    foreach ($setEntry in $SettingsSets) {
        $setName = if ($setEntry.Set) { "$($setEntry.Set)" } else { 'OS' }
        foreach ($f in @($setEntry.Files)) {
            if (-not $f -or -not (Test-Path -LiteralPath $f)) { continue }
            foreach ($csvRow in (Import-Csv -LiteralPath $f)) {
                $csvRow | Add-Member -NotePropertyName 'Set' -NotePropertyValue $setName -Force
                $loaded.Add($csvRow)
            }
        }
    }
} elseif ($SettingsFile) {
    foreach ($f in @($SettingsFile | Where-Object { Test-Path -LiteralPath $_ })) {
        foreach ($csvRow in (Import-Csv -LiteralPath $f)) {
            $csvRow | Add-Member -NotePropertyName 'Set' -NotePropertyValue 'OS' -Force
            $loaded.Add($csvRow)
        }
    }
}

$dedup = [ordered]@{}
foreach ($r in $loaded) {
    if ($Severity -and $Severity -notcontains $r.Severity) { continue }
    $k = "$($r.Path)|$($r.Name)".ToLowerInvariant()
    if (-not $dedup.Contains($k)) {
        $asrInfo = Resolve-AsrRuleWantedValue -Rule $r -AsrMode $AsrMode -Language $Language
        $copy = $r.PSObject.Copy()
        $copy.Value = $asrInfo.WantedValue
        $dedup[$k] = $copy
    }
}
$rows = @($dedup.Values)

# Rules with an active waiver are not exported: Intune would enforce them (see waived-rules.csv)
$waivedRows = @()
if (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) {
    $intuneExceptions = @(Import-HardeningException -Path $ExceptionFile -Language $Language)
    Write-ExpiredRuleExceptionWarning -Exceptions $intuneExceptions -Language $Language
    $split = Split-WaivedHardeningRow -Rows $rows -Exceptions $intuneExceptions
    $rows = @($split.Kept)
    $waivedRows = @($split.Waived)
}

$entries = @(foreach ($r in $rows) { ConvertTo-IntuneOmaUriEntry -Row $r })
$mapped = @($entries | Where-Object { $_.Mapped })
$unmapped = @($entries | Where-Object { -not $_.Mapped })

$profileObj = ConvertTo-IntuneOmaUriProfile -Entries $entries -TargetOS $TargetOS -Stamp $stamp
$profilePath = Join-Path $OutDir 'intune-custom-profile.json'
Set-Content -LiteralPath $profilePath -Value ($profileObj | ConvertTo-Json -Depth 8) -Encoding UTF8

$omaCsvPath = Join-Path $OutDir 'oma-uri-settings.csv'
$mapped | Select-Object Id, Severity, CspArea, OmaUri, OmaDataType, Value, Description | Export-Csv -LiteralPath $omaCsvPath -NoTypeInformation -Encoding UTF8

$unmappedPath = Join-Path $OutDir 'unmapped-rules.csv'
$unmapped | Select-Object Id, Severity, Path, Name, Type, Value, Reason, Description | Export-Csv -LiteralPath $unmappedPath -NoTypeInformation -Encoding UTF8

$detectPath = Join-Path $OutDir 'Detect-Hardening.ps1'
$remediatePath = Join-Path $OutDir 'Remediate-Hardening.ps1'
Set-Content -LiteralPath $detectPath -Value (ConvertTo-IntuneRemediationScript -Rows $rows -ScriptKind 'Detect') -Encoding UTF8
Set-Content -LiteralPath $remediatePath -Value (ConvertTo-IntuneRemediationScript -Rows $rows -ScriptKind 'Remediate') -Encoding UTF8

$readmeTxt = if ($Language -eq 'bg') {
@"
Intune / Azure Arc експорт ($TargetOS, $stamp)
=============================================
Общо правила: $($rows.Count) | OMA-URI (CSP): $($mapped.Count) | Без директен CSP (чрез Remediation скрипт): $($unmapped.Count)

Файлове:
- intune-custom-profile.json  : Microsoft Graph JSON профил (#microsoft.graph.windows10CustomConfiguration)
- oma-uri-settings.csv        : Списък на OMA-URI настройките за ръчно въвеждане в Intune портала
- unmapped-rules.csv          : Правила без директен Policy CSP (прилагат се чрез Remediation скрипта)
- Detect-Hardening.ps1        : Скрипт за проверка (Intune Remediations / Azure Arc)
- Remediate-Hardening.ps1     : Скрипт за прилагане (Intune Remediations / Azure Arc)
"@
} else {
@"
Intune / Azure Arc Export ($TargetOS, $stamp)
=============================================
Total rules: $($rows.Count) | OMA-URI (CSP): $($mapped.Count) | No direct CSP (via Remediation script): $($unmapped.Count)

Files:
- intune-custom-profile.json  : Microsoft Graph JSON profile (#microsoft.graph.windows10CustomConfiguration)
- oma-uri-settings.csv        : Table of OMA-URI settings for manual Intune portal import
- unmapped-rules.csv          : Rules without a direct built-in Policy CSP (covered by Remediation script)
- Detect-Hardening.ps1        : Detection script (Intune Proactive Remediations / Azure Arc Run Command)
- Remediate-Hardening.ps1     : Remediation script (Intune Proactive Remediations / Azure Arc Run Command)
"@
}
if ($waivedRows.Count -gt 0) {
    $waivedRows | Select-Object Id, Setting, Reason, Expires | Export-Csv -LiteralPath (Join-Path $OutDir 'waived-rules.csv') -NoTypeInformation -Encoding UTF8
    $readmeTxt += if ($Language -eq 'bg') {
@"

Пропуснати поради активно изключение (exceptions.csv): $($waivedRows.Count) правила - вижте waived-rules.csv.
Профилът не изтича заедно с изключението: експортирайте отново след датата Expires, за да се прилага правилото.
"@
    } else {
@"

Rules NOT exported because of an active waiver (exceptions.csv): $($waivedRows.Count) - see waived-rules.csv.
The profile does not expire with the waiver: export again after a waiver's Expires date to enforce the rule.
"@
    }
}
Set-Content -LiteralPath (Join-Path $OutDir 'README-IMPORT.txt') -Value $readmeTxt -Encoding UTF8

$doneMsg = if ($Language -eq 'bg') {
    "Intune експортът е готов в: $OutDir (OMA-URI: $($mapped.Count), Remediation скриптове: $($rows.Count) правила)"
} else {
    "Intune export ready in: $OutDir (OMA-URI: $($mapped.Count), Remediation scripts: $($rows.Count) rules)"
}
Write-Host $doneMsg -ForegroundColor Green
if ($waivedRows.Count -gt 0) {
    if ($Language -eq 'bg') {
        Write-Host ("Пропуснати поради активно изключение: {0} правила (waived-rules.csv). Експортирайте отново след изтичането им." -f $waivedRows.Count) -ForegroundColor DarkCyan
    } else {
        Write-Host ("Left out because of an active waiver: {0} rules (waived-rules.csv). Export again after they expire." -f $waivedRows.Count) -ForegroundColor DarkCyan
    }
}

if ($PassThru) {
    [pscustomobject]@{
        OutDir        = $OutDir
        TotalRules    = $rows.Count
        MappedCount   = $mapped.Count
        UnmappedCount = $unmapped.Count
        WaivedCount   = $waivedRows.Count
        ProfilePath   = $profilePath
        DetectPath    = $detectPath
        RemediatePath = $remediatePath
    }
}
