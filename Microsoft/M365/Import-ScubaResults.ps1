<#
.SYNOPSIS
  Imports CISA ScubaGear 2.0 JSON results into Windows Hardening report rows.
.DESCRIPTION
  Reads a ScubaGear 2.0 ScubaResults_*.json file and converts its product control
  results into structured rows compatible with Microsoft/Common/Export-HardeningReport.ps1
  (HTML, JSON, and DISA STIG Viewer v3 .cklb checklists).

  This script never connects to a Microsoft 365 tenant and never reads or exports
  the Raw section of the ScubaGear JSON file.
.PARAMETER Path
  Path to a ScubaGear 2.0 ScubaResults_*.json file (required when run as a script).
.PARAMETER ReportDir
  Optional output directory to generate HTML/JSON/CKLB reports via Export-HardeningReport.ps1.
.PARAMETER ReportFormat
  One or more report formats when -ReportDir is set: Html, Json, Cklb (default: Html, Json, Cklb).
.PARAMETER Language
  Output language for script messages and report headers: en (default) or bg.
  Requirement and detail text from ScubaGear remains in English.
.PARAMETER PassThru
  Return structured report row objects to the pipeline.
.EXAMPLE
  .\Microsoft\M365\Import-ScubaResults.ps1 -Path .\ScubaResults_2026.json -ReportDir .\reports\m365 -Language en
.EXAMPLE
  .\Microsoft\M365\Import-ScubaResults.ps1 -Path .\ScubaResults_2026.json -Language bg -PassThru
#>
[CmdletBinding()]
param(
    [string]$Path = '',
    [string]$ReportDir = '',
    [ValidateSet('Html', 'Json', 'Cklb')][string[]]$ReportFormat = @('Html', 'Json', 'Cklb'),
    [ValidateSet('en', 'bg')][string]$Language = 'en',
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

# ---------- pure helpers (unit-testable; dot-source guard at bottom) ----------

function ConvertFrom-ScubaHtml {
    param(
        [AllowNull()][string]$Text
    )
    if ([string]::IsNullOrEmpty($Text)) { return '' }

    # 1. Remove the whole <div class='policy-indicators'>...</div> block first
    $clean = [regex]::Replace(
        $Text,
        '<div\b[^>]*\bclass\s*=\s*[''"][^''"]*\bpolicy-indicators\b[^''"]*[''"][^>]*>.*?</div>',
        '',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Singleline
    )

    # 2. Turn <br> / <br/> into a single space
    $clean = [regex]::Replace(
        $clean,
        '\s*<br\s*/?>\s*',
        ' ',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    )

    # 3. Strip remaining HTML tags
    $clean = [regex]::Replace(
        $clean,
        '<[^>]+>',
        '',
        [System.Text.RegularExpressions.RegexOptions]::Singleline
    )

    # 4. Decode HTML entities and trim
    $clean = [System.Net.WebUtility]::HtmlDecode($clean)
    return $clean.Trim()
}

function Get-ScubaRowState {
    [CmdletBinding()]
    param(
        [AllowNull()][string]$Result,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $trimmed = if ($null -eq $Result) { '' } else { $Result.Trim() }
    switch ($trimmed) {
        'Pass'                         { return 'OK' }
        'Fail'                         { return 'DIFF' }
        'Warning'                      { return 'DIFF' }
        'N/A'                          { return 'MANUAL_REVIEW' }
        'Omitted'                      { return 'EXCEPTION' }
        'Incorrect result'             { return 'MANUAL_REVIEW' }
        'Error'                        { return 'MANUAL_REVIEW' }
        'Error - Test results missing' { return 'MANUAL_REVIEW' }
        '-'                            { return $null }
        default {
            if ($Language -eq 'bg') {
                Write-Warning "Непозната стойност на Result в ScubaGear: '$trimmed'. Третира се като MANUAL_REVIEW."
            } else {
                Write-Warning "Unknown ScubaGear Result value: '$trimmed'. Treating as MANUAL_REVIEW."
            }
            return 'MANUAL_REVIEW'
        }
    }
}

function Get-ScubaRowSeverity {
    param(
        [AllowNull()][string]$Criticality
    )
    $trimmed = if ($null -eq $Criticality) { '' } else { $Criticality.Trim() }
    if ($trimmed -match '^Shall\b' -or $trimmed -match '^Shall(/|$)') {
        return 'CAT2'
    }
    if ($trimmed -match '^Should\b' -or $trimmed -match '^Should(/|$)') {
        return 'CAT3'
    }
    return 'CAT2'
}

function Read-ScubaResultsFile {
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ([string]::IsNullOrWhiteSpace($Path)) {
        $msg = if ($Language -eq 'bg') {
            'Пътят до ScubaGear JSON файла не може да е празен.'
        } else {
            'Path to ScubaGear JSON file cannot be empty.'
        }
        throw $msg
    }

    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (-not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        $msg = if ($Language -eq 'bg') {
            "Файлът с резултати от ScubaGear не е намерен: $Path"
        } else {
            "ScubaGear results file not found: $Path"
        }
        throw $msg
    }

    try {
        $rawText = [System.IO.File]::ReadAllText($resolved, [System.Text.UTF8Encoding]::new($false))
        $rawText = $rawText.TrimStart([char]0xFEFF)
    } catch {
        $msg = if ($Language -eq 'bg') {
            "Неуспешно четене на файла '$Path': $($_.Exception.Message)"
        } else {
            "Failed to read file '$Path': $($_.Exception.Message)"
        }
        throw $msg
    }

    if ([string]::IsNullOrWhiteSpace($rawText)) {
        $msg = if ($Language -eq 'bg') {
            "Файлът '$Path' е празен и не съдържа валиден JSON."
        } else {
            "File '$Path' is empty and does not contain valid JSON."
        }
        throw $msg
    }

    try {
        $doc = $rawText | ConvertFrom-Json -ErrorAction Stop
    } catch {
        $msg = if ($Language -eq 'bg') {
            "Невалиден JSON във файл '$Path': $($_.Exception.Message)"
        } else {
            "Invalid JSON in file '$Path': $($_.Exception.Message)"
        }
        throw $msg
    }

    if ($null -eq $doc -or -not ($doc.PSObject.Properties.Name -contains 'Results') -or $null -eq $doc.Results) {
        $msg = if ($Language -eq 'bg') {
            "Файлът '$Path' не съдържа задължителната секция 'Results' на ScubaGear."
        } else {
            "File '$Path' does not contain the required ScubaGear 'Results' section."
        }
        throw $msg
    }

    return $doc
}

function ConvertTo-ScubaReportRow {
    param(
        [Parameter(Mandatory)]$Document,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($null -eq $Document -or -not ($Document.PSObject.Properties.Name -contains 'Results') -or $null -eq $Document.Results) {
        $msg = if ($Language -eq 'bg') {
            "Документът не съдържа секция 'Results'."
        } else {
            "Document does not contain a 'Results' section."
        }
        throw $msg
    }

    $machine = ''
    if ($Document.PSObject.Properties.Name -contains 'MetaData' -and $null -ne $Document.MetaData) {
        $meta = $Document.MetaData
        if ($meta.PSObject.Properties.Name -contains 'DomainName' -and -not [string]::IsNullOrWhiteSpace("$($meta.DomainName)")) {
            $machine = "$($meta.DomainName)".Trim()
        } elseif ($meta.PSObject.Properties.Name -contains 'TenantId' -and -not [string]::IsNullOrWhiteSpace("$($meta.TenantId)")) {
            $machine = "$($meta.TenantId)".Trim()
        }
    }

    $rows = [System.Collections.Generic.List[object]]::new()

    foreach ($productProp in @($Document.Results.PSObject.Properties)) {
        if ($null -eq $productProp) { continue }
        $productKey = "$($productProp.Name)".Trim()
        if ([string]::IsNullOrWhiteSpace($productKey)) { continue }

        $groups = @($productProp.Value)
        foreach ($group in $groups) {
            if ($null -eq $group) { continue }
            $groupName = if ($group.PSObject.Properties.Name -contains 'GroupName' -and $null -ne $group.GroupName) {
                "$($group.GroupName)".Trim()
            } else { '' }

            $controls = @(
                if ($group.PSObject.Properties.Name -contains 'Controls' -and $null -ne $group.Controls) {
                    @($group.Controls)
                } else {
                    @()
                }
            )

            foreach ($ctrl in $controls) {
                if ($null -eq $ctrl) { continue }

                $rawResult = if ($ctrl.PSObject.Properties.Name -contains 'Result' -and $null -ne $ctrl.Result) {
                    "$($ctrl.Result)"
                } else { '' }

                $state = Get-ScubaRowState -Result $rawResult -Language $Language
                if ($null -eq $state) { continue }

                $criticality = if ($ctrl.PSObject.Properties.Name -contains 'Criticality' -and $null -ne $ctrl.Criticality) {
                    "$($ctrl.Criticality)".Trim()
                } else { '' }

                $severity = Get-ScubaRowSeverity -Criticality $criticality

                $controlId = if ($ctrl.PSObject.Properties.Name -contains 'Control ID' -and $null -ne $ctrl.'Control ID') {
                    "$($ctrl.'Control ID')".Trim()
                } else { '' }

                $detailsRaw = if ($ctrl.PSObject.Properties.Name -contains 'Details' -and $null -ne $ctrl.Details) {
                    "$($ctrl.Details)"
                } else { '' }

                $reqRaw = if ($ctrl.PSObject.Properties.Name -contains 'Requirement' -and $null -ne $ctrl.Requirement) {
                    "$($ctrl.Requirement)"
                } else { '' }

                $commentParts = [System.Collections.Generic.List[string]]::new()
                if ($ctrl.PSObject.Properties.Name -contains 'Comments' -and $null -ne $ctrl.Comments) {
                    foreach ($c in @($ctrl.Comments)) {
                        if ($null -ne $c -and -not [string]::IsNullOrWhiteSpace("$c")) {
                            $commentParts.Add("$c".Trim())
                        }
                    }
                }
                if ($ctrl.PSObject.Properties.Name -contains 'ResolutionDate' -and -not [string]::IsNullOrWhiteSpace("$($ctrl.ResolutionDate)")) {
                    $commentParts.Add("ResolutionDate: $("$($ctrl.ResolutionDate)".Trim())")
                }
                $commentsText = $commentParts -join '; '

                $rows.Add([pscustomobject]@{
                    Machine     = $machine
                    Set         = "SCuBA-$productKey"
                    Engine      = 'ScubaGear'
                    Type        = 'ScubaGear'
                    Id          = $controlId
                    StigId      = ''
                    Severity    = $severity
                    State       = $state
                    Setting     = $groupName
                    Current     = (ConvertFrom-ScubaHtml -Text $detailsRaw)
                    Wanted      = $criticality
                    Description = (ConvertFrom-ScubaHtml -Text $reqRaw)
                    Reason      = $rawResult
                    Comments    = $commentsText
                })
            }
        }
    }

    return $rows.ToArray()
}

# ---------- dot-source guard ----------
if ($MyInvocation.InvocationName -eq '.') { return }

# ---------- main execution ----------
if ([string]::IsNullOrWhiteSpace($Path)) {
    $msg = if ($Language -eq 'bg') {
        'Параметърът -Path е задължителен. Посочете път до ScubaResults_*.json.'
    } else {
        'The -Path parameter is required. Specify the path to a ScubaResults_*.json file.'
    }
    throw $msg
}

$doc = Read-ScubaResultsFile -Path $Path -Language $Language
$results = @(ConvertTo-ScubaReportRow -Document $doc -Language $Language)

$hostName = ''
$toolVersion = ''
if ($doc.PSObject.Properties.Name -contains 'MetaData' -and $null -ne $doc.MetaData) {
    if ($doc.MetaData.PSObject.Properties.Name -contains 'DomainName' -and -not [string]::IsNullOrWhiteSpace("$($doc.MetaData.DomainName)")) {
        $hostName = "$($doc.MetaData.DomainName)".Trim()
    } elseif ($doc.MetaData.PSObject.Properties.Name -contains 'TenantId' -and -not [string]::IsNullOrWhiteSpace("$($doc.MetaData.TenantId)")) {
        $hostName = "$($doc.MetaData.TenantId)".Trim()
    }
    if ($doc.MetaData.PSObject.Properties.Name -contains 'ToolVersion' -and -not [string]::IsNullOrWhiteSpace("$($doc.MetaData.ToolVersion)")) {
        $toolVersion = "$($doc.MetaData.ToolVersion)".Trim()
    }
}
if ([string]::IsNullOrWhiteSpace($hostName)) { $hostName = 'Microsoft 365' }
$profileName = if ([string]::IsNullOrWhiteSpace($toolVersion)) { 'SCuBA' } else { "SCuBA-$toolVersion" }

$okCount  = @($results | Where-Object { $_.State -eq 'OK' }).Count
$difCount = @($results | Where-Object { $_.State -eq 'DIFF' }).Count
$manCount = @($results | Where-Object { $_.State -eq 'MANUAL_REVIEW' }).Count
$excCount = @($results | Where-Object { $_.State -eq 'EXCEPTION' }).Count

Write-Host ''
if ($Language -eq 'bg') {
    Write-Host "=== Импорт на ScubaGear ($profileName) | Тенант: $hostName ===" -ForegroundColor Cyan
} else {
    Write-Host "=== ScubaGear Import ($profileName) | Tenant: $hostName ===" -ForegroundColor Cyan
}

foreach ($r in $results) {
    $color = switch ($r.State) {
        'OK'            { 'Green' }
        'DIFF'          { 'Yellow' }
        'EXCEPTION'     { 'Magenta' }
        'MANUAL_REVIEW' { 'DarkCyan' }
        default         { 'Gray' }
    }
    Write-Host ("[{0,-13}] {1} ({2}, {3}) | {4}" -f $r.State, $r.Id, $r.Set, $r.Severity, $r.Description) -ForegroundColor $color
}

Write-Host ''
if ($Language -eq 'bg') {
    Write-Host ("Обобщение: OK={0} | DIFF={1} | MANUAL_REVIEW={2} | EXCEPTION={3} | Общо={4}" -f $okCount, $difCount, $manCount, $excCount, $results.Count) -ForegroundColor Cyan
} else {
    Write-Host ("Summary: OK={0} | DIFF={1} | MANUAL_REVIEW={2} | EXCEPTION={3} | Total={4}" -f $okCount, $difCount, $manCount, $excCount, $results.Count) -ForegroundColor Cyan
}

if (-not [string]::IsNullOrWhiteSpace($ReportDir)) {
    $reportScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'Common\Export-HardeningReport.ps1'
    if (Test-Path -LiteralPath $reportScript) {
        & $reportScript -Rows $results -OutDir $ReportDir -Format $ReportFormat -TargetOS 'Microsoft 365' -ProfileName $profileName -Mode 'Audit' -HostName $hostName -Language $Language
    }
}

if ($PassThru) {
    $results
}
