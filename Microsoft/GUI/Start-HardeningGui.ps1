<#
.SYNOPSIS
  Bilingual (EN/BG) WPF desktop GUI over the Windows Hardening (DISA STIG) PowerShell engines.
.DESCRIPTION
  Thin UI layer containing no compliance, hardening, or reporting logic of its own.
  Every Audit, Apply preview (-WhatIf), Apply, Rollback, Remote Audit, Compare, Merge,
  and Report export executes the existing scripts under Microsoft/Common/ in a child process.
.PARAMETER Language
  Initial UI and engine language: 'en' (default) or 'bg'. Can be toggled live in the window.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\GUI\Start-HardeningGui.ps1 -Language bg
#>
[CmdletBinding()]
param(
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

# Dot-source only param-less shared helpers (no parameter collision risk)
$script:GuiRoot = $PSScriptRoot
$script:CommonDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'Common'
. (Join-Path $script:CommonDir 'Get-SystemEnvironment.ps1')
. (Join-Path $script:CommonDir 'Get-HardeningProfile.ps1')
. (Join-Path $script:CommonDir 'Get-HardeningBackup.ps1')

# ---------- pure helpers (unit-testable; dot-source guard below) ----------

function Get-HardeningGuiString {
    param(
        [Parameter(Mandatory)][hashtable]$Strings,
        [ValidateSet('en', 'bg')][string]$Language = 'en',
        [Parameter(Mandatory)][string]$Key,
        [object[]]$FormatArgs
    )
    $text = $null
    if ($Strings.ContainsKey($Language) -and $null -ne $Strings[$Language] -and $Strings[$Language].ContainsKey($Key)) {
        $cand = "$($Strings[$Language][$Key])"
        if (-not [string]::IsNullOrEmpty($cand)) { $text = $cand }
    }
    if ($null -eq $text -and $Strings.ContainsKey('en') -and $null -ne $Strings['en'] -and $Strings['en'].ContainsKey($Key)) {
        $cand = "$($Strings['en'][$Key])"
        if (-not [string]::IsNullOrEmpty($cand)) { $text = $cand }
    }
    if ($null -eq $text) { $text = $Key }
    if ($FormatArgs -and $FormatArgs.Count -gt 0) {
        return ($text -f @($FormatArgs))
    }
    return $text
}

function Resolve-HardeningGuiTargetList {
    param(
        [AllowEmptyString()][string]$Text
    )
    $hosts = [System.Collections.Generic.List[string]]::new()
    $invalid = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    if (-not [string]::IsNullOrWhiteSpace($Text)) {
        $lines = @($Text -split "`r?`n")
        foreach ($rawLine in $lines) {
            $line = "$rawLine"
            $hashIdx = $line.IndexOf('#')
            if ($hashIdx -ge 0) {
                $line = $line.Substring(0, $hashIdx)
            }
            $trimmed = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }

            # Accept standard NetBIOS/DNS hostnames and IPv4 addresses; reject whitespace or unsafe characters
            $isValid = ($trimmed.Length -le 255) -and
                       ($trimmed -match '^[A-Za-z0-9][A-Za-z0-9\._-]*[A-Za-z0-9]$|^[A-Za-z0-9]$') -and
                       ($trimmed -notmatch '\.\.') -and
                       ($trimmed -notmatch '^-|-$')
            if (-not $isValid) {
                if ($invalid -notcontains $trimmed) { $invalid.Add($trimmed) }
                continue
            }
            if ($seen.Add($trimmed)) {
                $hosts.Add($trimmed)
            }
        }
    }

    return [pscustomobject]@{
        Hosts   = @($hosts)
        Invalid = @($invalid)
    }
}

function Get-HardeningGuiStateStyle {
    param(
        [AllowEmptyString()][string]$State
    )
    $norm = if ([string]::IsNullOrWhiteSpace($State)) { 'NOT_REVIEWED' } else { $State.Trim().ToUpperInvariant() }
    switch ($norm) {
        'OK'             { return [pscustomobject]@{ State = 'OK';             LabelKey = 'State_OK';             Color = '#2E7D32'; Background = '#E8F5E9' } }
        'APPLIED'        { return [pscustomobject]@{ State = 'APPLIED';        LabelKey = 'State_APPLIED';        Color = '#1B5E20'; Background = '#E8F5E9' } }
        'DIFF'           { return [pscustomobject]@{ State = 'DIFF';           LabelKey = 'State_DIFF';           Color = '#9A5B00'; Background = '#FFF8E1' } }
        'FAILED'         { return [pscustomobject]@{ State = 'FAILED';         LabelKey = 'State_FAILED';         Color = '#C62828'; Background = '#FFEBEE' } }
        'NOT_APPLICABLE' { return [pscustomobject]@{ State = 'NOT_APPLICABLE'; LabelKey = 'State_NOT_APPLICABLE'; Color = '#616161'; Background = '#F0F0F0' } }
        'EXCEPTION'      { return [pscustomobject]@{ State = 'EXCEPTION';      LabelKey = 'State_EXCEPTION';      Color = '#0277BD'; Background = '#E1F5FE' } }
        'NOT_REVIEWED'   { return [pscustomobject]@{ State = 'NOT_REVIEWED';   LabelKey = 'State_NOT_REVIEWED';   Color = '#6A1B9A'; Background = '#F3E5F5' } }
        'MANUAL_REVIEW'  { return [pscustomobject]@{ State = 'MANUAL_REVIEW';  LabelKey = 'State_MANUAL_REVIEW';  Color = '#6A1B9A'; Background = '#F3E5F5' } }
        'SKIPPED'        { return [pscustomobject]@{ State = 'SKIPPED';        LabelKey = 'State_SKIPPED';        Color = '#455A64'; Background = '#ECEFF1' } }
        'NEEDS_ADMIN'    { return [pscustomobject]@{ State = 'NEEDS_ADMIN';    LabelKey = 'State_NEEDS_ADMIN';    Color = '#D84315'; Background = '#FBE9E7' } }
        'PENDING_REBOOT' { return [pscustomobject]@{ State = 'PENDING_REBOOT'; LabelKey = 'State_PENDING_REBOOT'; Color = '#00695C'; Background = '#E0F2F1' } }
        default          { return [pscustomobject]@{ State = $norm;            LabelKey = 'State_NOT_REVIEWED';   Color = '#616161'; Background = '#F0F0F0' } }
    }
}

function Get-HardeningGuiPlanItemKey {
    param(
        $Item,
        [string]$Engine,
        [string]$Set,
        [string]$Id,
        [string]$Setting
    )
    if ($null -ne $Item) {
        if ($Item -is [System.Collections.IDictionary]) {
            $Engine  = if ($Item.Contains('Engine'))  { "$($Item['Engine'])" }  else { '' }
            $Set     = if ($Item.Contains('Set'))     { "$($Item['Set'])" }     else { '' }
            $Id      = if ($Item.Contains('Id'))      { "$($Item['Id'])" }      else { '' }
            $Setting = if ($Item.Contains('Setting')) { "$($Item['Setting'])" } else { '' }
        } else {
            $props = @($Item.PSObject.Properties.Name)
            $Engine  = if ($props -contains 'Engine')  { "$($Item.Engine)" }  else { '' }
            $Set     = if ($props -contains 'Set')     { "$($Item.Set)" }     else { '' }
            $Id      = if ($props -contains 'Id')      { "$($Item.Id)" }      else { '' }
            $Setting = if ($props -contains 'Setting') { "$($Item.Setting)" } else { '' }
        }
    }
    $engNorm = if ([string]::IsNullOrWhiteSpace($Engine)) { 'Registry' } else { $Engine.Trim() }
    $setNorm = if ([string]::IsNullOrWhiteSpace($Set)) { 'OS' } else { $Set.Trim() }
    $idNorm  = if ([string]::IsNullOrWhiteSpace($Id)) { '' } else { $Id.Trim() }
    $stNorm  = if ([string]::IsNullOrWhiteSpace($Setting)) { '' } else { $Setting.Trim() }
    return "$engNorm|$setNorm|$idNorm|$stNorm"
}

function Join-HardeningGuiReportPlan {
    param(
        [AllowEmptyCollection()][object[]]$ReportRows,
        [AllowEmptyCollection()][object[]]$PlanItems,
        [Parameter(Mandatory)][hashtable]$Strings,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $planMap = @{}
    foreach ($pi in @($PlanItems | Where-Object { $null -ne $_ })) {
        $k = (Get-HardeningGuiPlanItemKey -Item $pi).ToLowerInvariant()
        if (-not $planMap.ContainsKey($k)) {
            $planMap[$k] = $pi
        }
    }

    $riskKeys = @{
        Low    = 'Risk_Low'
        Medium = 'Risk_Medium'
        High   = 'Risk_High'
    }

    $result = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($ReportRows | Where-Object { $null -ne $_ })) {
        $key = Get-HardeningGuiPlanItemKey -Item $r
        $keyLower = $key.ToLowerInvariant()
        $planMatch = if ($planMap.ContainsKey($keyLower)) { $planMap[$keyLower] } else { $null }
        $isSelectable = ($null -ne $planMatch)

        $props = @($r.PSObject.Properties.Name)
        $stateRaw = if ($props -contains 'State' -and $null -ne $r.State) { "$($r.State)".Trim().ToUpperInvariant() } else { 'NOT_REVIEWED' }
        $style = Get-HardeningGuiStateStyle -State $stateRaw
        $stateLabel = Get-HardeningGuiString -Strings $Strings -Language $Language -Key $style.LabelKey

        $riskRaw = if ($isSelectable) {
            if ($planMatch -is [System.Collections.IDictionary] -and $planMatch.Contains('Risk')) { "$($planMatch['Risk'])" }
            elseif ($planMatch.PSObject.Properties.Name -contains 'Risk') { "$($planMatch.Risk)" }
            else { 'Low' }
        } else {
            '-'
        }
        $riskLabelKey = if ($riskKeys.ContainsKey($riskRaw)) { $riskKeys[$riskRaw] } else { 'Risk_None' }
        $riskLabel = Get-HardeningGuiString -Strings $Strings -Language $Language -Key $riskLabelKey

        $currentVal = if ($props -contains 'Current' -and $null -ne $r.Current) { "$($r.Current)" }
                      elseif ($props -contains 'DisplayCurrent' -and $null -ne $r.DisplayCurrent) { "$($r.DisplayCurrent)" }
                      else { '' }

        $result.Add([pscustomobject]@{
            Selected        = $isSelectable
            IsSelectable    = $isSelectable
            PlanKey         = $key
            Engine          = if ($props -contains 'Engine' -and $r.Engine) { "$($r.Engine)" } else { 'Registry' }
            Type            = if ($props -contains 'Type' -and $r.Type) { "$($r.Type)" } else { '' }
            Set             = if ($props -contains 'Set' -and $r.Set) { "$($r.Set)" } else { 'OS' }
            Id              = if ($props -contains 'Id' -and $r.Id) { "$($r.Id)" } else { '' }
            StigId          = if ($props -contains 'StigId' -and $r.StigId) { "$($r.StigId)" } else { '' }
            Severity        = if ($props -contains 'Severity' -and $r.Severity) { "$($r.Severity)" } else { '' }
            State           = $style.State
            StateLabel      = $stateLabel
            StateColor      = $style.Color
            StateBackground = $style.Background
            Setting         = if ($props -contains 'Setting' -and $r.Setting) { "$($r.Setting)" } else { '' }
            Current         = $currentVal
            Wanted          = if ($props -contains 'Wanted' -and $null -ne $r.Wanted) { "$($r.Wanted)" } else { '' }
            Risk            = $riskRaw
            RiskLabel       = $riskLabel
            Reason          = if ($props -contains 'Reason' -and $r.Reason) { "$($r.Reason)" } else { '' }
            Description     = if ($props -contains 'Description' -and $r.Description) { "$($r.Description)" } else { '' }
        })
    }

    return @($result)
}

function Select-HardeningGuiPlan {
    param(
        [Parameter(Mandatory)]$Plan,
        [AllowEmptyCollection()][string[]]$SelectedKey,
        [string]$OutPath
    )
    $keySet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($SelectedKey)) {
        if (-not [string]::IsNullOrWhiteSpace($k)) {
            [void]$keySet.Add($k.Trim())
        }
    }

    $keptItems = [System.Collections.Generic.List[object]]::new()
    foreach ($item in @($Plan.Items | Where-Object { $null -ne $_ })) {
        $itemKey = Get-HardeningGuiPlanItemKey -Item $item
        if ($keySet.Contains($itemKey)) {
            $keptItems.Add($item)
        }
    }

    $copy = [ordered]@{}
    foreach ($prop in $Plan.PSObject.Properties) {
        if ($prop.Name -eq 'Items') {
            $copy['Items'] = @($keptItems)
        } else {
            $copy[$prop.Name] = $prop.Value
        }
    }
    if (-not $copy.Contains('Items')) {
        $copy['Items'] = @($keptItems)
    }
    $resultObj = [pscustomobject]$copy

    if (-not [string]::IsNullOrWhiteSpace($OutPath)) {
        $parent = Split-Path -Parent $OutPath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        $tmpPath = "$OutPath.tmp"
        $json = $resultObj | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($tmpPath, $json, [Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmpPath -Destination $OutPath -Force -Confirm:$false
    }

    return $resultObj
}

function Format-HardeningGuiCommandLine {
    param(
        [Parameter(Mandatory)][string]$Script,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Parameters
    )
    $leaf = Split-Path -Leaf $Script
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add("PS> .\$leaf")

    foreach ($k in $Parameters.Keys) {
        $v = $Parameters[$k]
        if ($null -eq $v) { continue }
        if ($v -is [bool]) {
            if ($v) { $parts.Add("-$k") }
            continue
        }
        if ($v -is [System.Collections.IEnumerable] -and -not ($v -is [string])) {
            $items = @($v | ForEach-Object {
                $s = "$_"
                if ($s -match '[\s''"`$;,|&()]') { "'" + ($s -replace "'", "''") + "'" } else { $s }
            })
            if ($items.Count -gt 0) {
                $parts.Add("-$k $($items -join ',')")
            }
            continue
        }
        $str = "$v"
        if ([string]::IsNullOrEmpty($str)) { continue }
        if ($str -match '[\s''"`$;,|&()]') {
            $quoted = "'" + ($str -replace "'", "''") + "'"
            $parts.Add("-$k $quoted")
        } else {
            $parts.Add("-$k $str")
        }
    }

    return ($parts -join ' ')
}

function Get-HardeningGuiJobParameter {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Review', 'ApplyPreview', 'Apply', 'Rollback', 'RemoteAudit', 'Compare', 'Merge', 'Export', 'InspectImport')]
        [string]$Action,
        [Parameter(Mandatory)][hashtable]$State,
        [string]$CommonDir = $script:CommonDir
    )
    $lang = if ($State.ContainsKey('Language') -and $State['Language'] -in 'en', 'bg') { "$($State['Language'])" } else { 'en' }
    $invokeScript = Join-Path $CommonDir 'Invoke-Hardening.ps1'
    $exportScript = Join-Path $CommonDir 'Export-HardeningReport.ps1'
    $importScript = Join-Path $CommonDir 'Import-HardeningResults.ps1'

    $p = [ordered]@{}

    switch ($Action) {
        'Review' {
            $p['Review'] = $true
            $p['NoPrompt'] = $true
            if ($State.ContainsKey('SavePlan') -and -not [string]::IsNullOrWhiteSpace("$($State['SavePlan'])")) {
                $p['SavePlan'] = "$($State['SavePlan'])"
            }
            if ($State.ContainsKey('ReportDir') -and -not [string]::IsNullOrWhiteSpace("$($State['ReportDir'])")) {
                $p['ReportDir'] = "$($State['ReportDir'])"
            }
            $formats = if ($State.ContainsKey('ReportFormat') -and @($State['ReportFormat']).Count -gt 0) {
                @($State['ReportFormat'])
            } else {
                @('Html', 'Json', 'Cklb')
            }
            $p['ReportFormat'] = $formats
            if ($State.ContainsKey('Profile') -and -not [string]::IsNullOrWhiteSpace("$($State['Profile'])")) {
                $p['Profile'] = "$($State['Profile'])"
            }
            if ($State.ContainsKey('ProfileFile') -and -not [string]::IsNullOrWhiteSpace("$($State['ProfileFile'])")) {
                $p['ProfileFile'] = "$($State['ProfileFile'])"
            }
            if ($State.ContainsKey('Baseline') -and @($State['Baseline']).Count -gt 0) {
                $p['Baseline'] = @($State['Baseline'])
            }
            if ($State.ContainsKey('Severity') -and @($State['Severity']).Count -gt 0) {
                $p['Severity'] = @($State['Severity'])
            }
            if ($State.ContainsKey('ExceptionFile') -and -not [string]::IsNullOrWhiteSpace("$($State['ExceptionFile'])")) {
                $p['ExceptionFile'] = "$($State['ExceptionFile'])"
            }
            if ($State.ContainsKey('Role') -and -not [string]::IsNullOrWhiteSpace("$($State['Role'])")) {
                $p['Role'] = "$($State['Role'])"
            }
            $p['Language'] = $lang

            $modeErr = Get-WrapperModeError `
                -Mode $(if ($State.ContainsKey('Mode') -and $State['Mode']) { "$($State['Mode'])" } else { 'Audit' }) `
                -Review:$true `
                -ApplyPlan $(if ($State.ContainsKey('ApplyPlan')) { "$($State['ApplyPlan'])" } else { '' }) `
                -SavePlan:($p.Contains('SavePlan')) `
                -NoPrompt:$true `
                -Language $lang
            if ($modeErr) { throw $modeErr }

            return [pscustomobject]@{ Script = $invokeScript; Parameters = $p }
        }

        { $_ -in 'ApplyPreview', 'Apply' } {
            $planPath = if ($State.ContainsKey('ApplyPlan')) { "$($State['ApplyPlan'])" } else { '' }
            if ([string]::IsNullOrWhiteSpace($planPath)) {
                $err = if ($lang -eq 'bg') { 'Липсва път към файла с план (ApplyPlan).' } else { 'Missing ApplyPlan file path.' }
                throw $err
            }
            $p['ApplyPlan'] = $planPath
            if ($Action -eq 'ApplyPreview') {
                $p['WhatIf'] = $true
            }
            if ($State.ContainsKey('ExceptionFile') -and -not [string]::IsNullOrWhiteSpace("$($State['ExceptionFile'])")) {
                $p['ExceptionFile'] = "$($State['ExceptionFile'])"
            }
            $p['Language'] = $lang

            $modeErr = Get-WrapperModeError `
                -Mode $(if ($State.ContainsKey('Mode') -and $State['Mode']) { "$($State['Mode'])" } else { 'Audit' }) `
                -Review:([bool]($State.ContainsKey('Review') -and $State['Review'])) `
                -ApplyPlan $planPath `
                -Language $lang
            if ($modeErr) { throw $modeErr }

            return [pscustomobject]@{ Script = $invokeScript; Parameters = $p }
        }

        'Rollback' {
            $engine = if ($State.ContainsKey('BackupEngine')) { "$($State['BackupEngine'])" } else { '' }
            $bkPath = if ($State.ContainsKey('BackupPath')) { "$($State['BackupPath'])" } else { '' }
            if ($engine -notin 'Registry', 'Policy', 'Modular') {
                $err = if ($lang -eq 'bg') { "Непознат архивен модул за Rollback: '$engine'." } else { "Unknown Rollback backup engine: '$engine'." }
                throw $err
            }
            if ([string]::IsNullOrWhiteSpace($bkPath)) {
                $err = if ($lang -eq 'bg') { 'Липсва път към архива за Rollback.' } else { 'Missing backup path for Rollback.' }
                throw $err
            }

            $p['Mode'] = 'Rollback'
            $isPolicy = $false
            $isModular = $false
            $bkFile = ''
            $bkDir = ''
            switch ($engine) {
                'Registry' {
                    $p['BackupFile'] = $bkPath
                    $bkFile = $bkPath
                }
                'Policy' {
                    $p['Policy'] = $true
                    $p['BackupDir'] = $bkPath
                    $isPolicy = $true
                    $bkDir = $bkPath
                }
                'Modular' {
                    $p['Modular'] = $true
                    $p['BackupDir'] = $bkPath
                    $isModular = $true
                    $bkDir = $bkPath
                }
            }
            $p['Language'] = $lang

            $modeErr = Get-WrapperModeError `
                -Mode 'Rollback' `
                -Review:([bool]($State.ContainsKey('Review') -and $State['Review'])) `
                -ApplyPlan $(if ($State.ContainsKey('ApplyPlan')) { "$($State['ApplyPlan'])" } else { '' }) `
                -Latest:([bool]($State.ContainsKey('Latest') -and $State['Latest'])) `
                -BackupFile $bkFile `
                -BackupDir $bkDir `
                -Policy:$isPolicy `
                -Modular:$isModular `
                -Language $lang
            if ($modeErr) { throw $modeErr }

            return [pscustomobject]@{ Script = $invokeScript; Parameters = $p }
        }

        'RemoteAudit' {
            $hosts = @($State['ComputerName'] | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            if ($hosts.Count -eq 0) {
                $err = if ($lang -eq 'bg') { 'Не са посочени отдалечени хостове.' } else { 'No remote hosts specified.' }
                throw $err
            }

            $reqMode = if ($State.ContainsKey('Mode') -and -not [string]::IsNullOrWhiteSpace("$($State['Mode'])")) { "$($State['Mode'])" } else { 'Audit' }
            $unsupported = [bool](
                ($State.ContainsKey('Review') -and $State['Review']) -or
                ($State.ContainsKey('ApplyPlan') -and -not [string]::IsNullOrWhiteSpace("$($State['ApplyPlan'])")) -or
                ($State.ContainsKey('ListBackups') -and $State['ListBackups'])
            )
            if (Get-Command 'Get-RemoteModeError' -ErrorAction SilentlyContinue) {
                $remErr = Get-RemoteModeError -Mode $reqMode -TargetCount $hosts.Count -Unsupported:$unsupported -Language $lang
                if ($remErr) { throw $remErr }
            } elseif ($unsupported) {
                $remErr = if ($lang -eq 'bg') {
                    'Отдалеченото изпълнение (-ComputerName/-Session) поддържа -Mode Audit, Apply (с -WhatIf) и Rollback. Използвайте -Review, -ApplyPlan, -ExportGpo, -ExportIntune, -ListBackups и -RemoveBackupsOlderThan локално.'
                } else {
                    'Remote execution (-ComputerName/-Session) supports -Mode Audit, Apply (with -WhatIf) and Rollback. Run -Review, -ApplyPlan, -ExportGpo, -ExportIntune, -ListBackups, and -RemoveBackupsOlderThan locally.'
                }
                throw $remErr
            }
            if ($reqMode -ne 'Audit') {
                $guiRemErr = if ($lang -eq 'bg') {
                    'В GUI отдалеченото изпълнение поддържа само -Mode Audit. За Apply/Rollback използвайте CLI.'
                } else {
                    'Remote execution in the GUI supports -Mode Audit only. Use the CLI for remote Apply or Rollback.'
                }
                throw $guiRemErr
            }

            $p['ComputerName'] = [string[]]$hosts
            $p['Mode'] = 'Audit'
            if ($State.ContainsKey('ReportDir') -and -not [string]::IsNullOrWhiteSpace("$($State['ReportDir'])")) {
                $p['ReportDir'] = "$($State['ReportDir'])"
            }
            if ($State.ContainsKey('ThrottleLimit') -and [int]$State['ThrottleLimit'] -gt 0) {
                $p['ThrottleLimit'] = [int]$State['ThrottleLimit']
            }
            if ($State.ContainsKey('Profile') -and -not [string]::IsNullOrWhiteSpace("$($State['Profile'])")) {
                $p['Profile'] = "$($State['Profile'])"
            }
            if ($State.ContainsKey('ProfileFile') -and -not [string]::IsNullOrWhiteSpace("$($State['ProfileFile'])")) {
                $p['ProfileFile'] = "$($State['ProfileFile'])"
            }
            if ($State.ContainsKey('Baseline') -and @($State['Baseline']).Count -gt 0) {
                $p['Baseline'] = @($State['Baseline'])
            }
            if ($State.ContainsKey('Severity') -and @($State['Severity']).Count -gt 0) {
                $p['Severity'] = @($State['Severity'])
            }
            if ($State.ContainsKey('ExceptionFile') -and -not [string]::IsNullOrWhiteSpace("$($State['ExceptionFile'])")) {
                $p['ExceptionFile'] = "$($State['ExceptionFile'])"
            }
            $p['Language'] = $lang

            return [pscustomobject]@{ Script = $invokeScript; Parameters = $p }
        }

        'Compare' {
            $inputRep = if ($State.ContainsKey('InputReport')) { "$($State['InputReport'])" } else { '' }
            $cmpWith  = if ($State.ContainsKey('CompareWith')) { "$($State['CompareWith'])" } else { '' }
            if ([string]::IsNullOrWhiteSpace($inputRep) -or [string]::IsNullOrWhiteSpace($cmpWith)) {
                $err = if ($lang -eq 'bg') { 'Сравнението изисква текущ отчет и файл за сравнение.' } else { 'Compare requires both a current report and a baseline file.' }
                throw $err
            }
            $p['InputReport'] = $inputRep
            $p['CompareWith'] = $cmpWith
            if ($State.ContainsKey('OutDir') -and -not [string]::IsNullOrWhiteSpace("$($State['OutDir'])")) {
                $p['OutDir'] = "$($State['OutDir'])"
            }
            $p['Format'] = if ($State.ContainsKey('Format') -and @($State['Format']).Count -gt 0) { @($State['Format']) } else { @('Html', 'Json', 'Cklb') }
            $p['Language'] = $lang
            return [pscustomobject]@{ Script = $exportScript; Parameters = $p }
        }

        'Merge' {
            $inputRep = if ($State.ContainsKey('InputReport')) { "$($State['InputReport'])" } else { '' }
            $extFiles = @($State['MergeExternal'] | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            if ([string]::IsNullOrWhiteSpace($inputRep) -or $extFiles.Count -eq 0) {
                $err = if ($lang -eq 'bg') { 'Обединяването изисква текущ отчет и поне един външен файл.' } else { 'Merge requires a current report and at least one external file.' }
                throw $err
            }
            $p['InputReport'] = $inputRep
            $p['MergeExternal'] = [string[]]$extFiles
            if ($State.ContainsKey('OutDir') -and -not [string]::IsNullOrWhiteSpace("$($State['OutDir'])")) {
                $p['OutDir'] = "$($State['OutDir'])"
            }
            $p['Format'] = if ($State.ContainsKey('Format') -and @($State['Format']).Count -gt 0) { @($State['Format']) } else { @('Html', 'Json', 'Cklb') }
            $p['Language'] = $lang
            return [pscustomobject]@{ Script = $exportScript; Parameters = $p }
        }

        'Export' {
            $inputRep = if ($State.ContainsKey('InputReport')) { "$($State['InputReport'])" } else { '' }
            $outDir   = if ($State.ContainsKey('OutDir')) { "$($State['OutDir'])" } else { '' }
            $formats  = @($State['Format'] | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })
            if ([string]::IsNullOrWhiteSpace($inputRep) -or [string]::IsNullOrWhiteSpace($outDir) -or $formats.Count -eq 0) {
                $err = if ($lang -eq 'bg') { 'Експортът изисква входен отчет, целева папка и поне един формат.' } else { 'Export requires an input report, destination folder, and at least one format.' }
                throw $err
            }
            $p['InputReport'] = $inputRep
            $p['OutDir'] = $outDir
            $p['Format'] = [string[]]$formats
            $p['Language'] = $lang
            return [pscustomobject]@{ Script = $exportScript; Parameters = $p }
        }

        'InspectImport' {
            $path = if ($State.ContainsKey('Path')) { "$($State['Path'])" } else { '' }
            if ([string]::IsNullOrWhiteSpace($path)) {
                $err = if ($lang -eq 'bg') { 'Липсва път към входен файл.' } else { 'Missing input file path.' }
                throw $err
            }
            $p['Path'] = $path
            $p['Format'] = @('Json')
            $p['WhatIf'] = $true
            $p['PassThru'] = $true
            $p['Language'] = $lang
            return [pscustomobject]@{ Script = $importScript; Parameters = $p }
        }
    }
}

function ConvertTo-HardeningGuiBackupRow {
    param(
        [AllowEmptyCollection()][object[]]$Backups,
        [Parameter(Mandatory)][hashtable]$Strings,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($b in @($Backups | Where-Object { $null -ne $_ })) {
        $tsText = if ($b.Timestamp -is [datetime]) { $b.Timestamp.ToString('yyyy-MM-dd HH:mm:ss') } else { "$($b.Timestamp)" }
        $entText = if ($null -eq $b.EntryCount) { '-' } else { "$($b.EntryCount)" }
        $szText = if (Get-Command 'Format-HardeningBackupSize' -ErrorAction SilentlyContinue) {
            Format-HardeningBackupSize -Bytes ([long]$b.SizeBytes)
        } else {
            "$($b.SizeBytes) B"
        }
        $problemsText = (@($b.Problems | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") }) -join '; ')
        $integrityText = if ([bool]$b.IsValid) {
            Get-HardeningGuiString -Strings $Strings -Language $Language -Key 'BackupValid'
        } else {
            Get-HardeningGuiString -Strings $Strings -Language $Language -Key 'BackupInvalid' -FormatArgs @($problemsText)
        }

        $rbParams = [ordered]@{ Mode = 'Rollback'; Language = $Language }
        switch ("$($b.Engine)") {
            'Registry' {
                $rbParams['BackupFile'] = "$($b.Path)"
            }
            'Policy' {
                $rbParams['Policy'] = $true
                $rbParams['BackupDir'] = "$($b.Path)"
            }
            'Modular' {
                $rbParams['Modular'] = $true
                $rbParams['BackupDir'] = "$($b.Path)"
            }
        }

        $rows.Add([pscustomobject]@{
            Engine             = "$($b.Engine)"
            Timestamp          = $b.Timestamp
            TimestampText      = $tsText
            Name               = "$($b.Name)"
            Path               = "$($b.Path)"
            Root               = "$($b.Root)"
            EntryCount         = $b.EntryCount
            EntryCountText     = $entText
            SizeBytes          = [long]$b.SizeBytes
            SizeText           = $szText
            IsValid            = [bool]$b.IsValid
            Problems           = @($b.Problems)
            IntegrityText      = $integrityText
            RollbackParameters = $rbParams
        })
    }
    return @($rows)
}

function ConvertTo-HardeningGuiRemoteRow {
    param(
        $RollupDocument,
        [AllowEmptyCollection()][string[]]$ExpectedHosts,
        [Parameter(Mandatory)][hashtable]$Strings,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $okLabel   = Get-HardeningGuiString -Strings $Strings -Language $Language -Key 'RemoteStatusOk'
    $failLabel = Get-HardeningGuiString -Strings $Strings -Language $Language -Key 'RemoteStatusFail'

    $byHost = @{}
    if ($null -ne $RollupDocument -and $RollupDocument.PSObject.Properties.Name -contains 'Summary' -and $null -ne $RollupDocument.Summary) {
        foreach ($m in @($RollupDocument.Summary.ByMachine | Where-Object { $null -ne $_ })) {
            $mName = "$($m.Machine)".Trim()
            if ([string]::IsNullOrWhiteSpace($mName)) { continue }
            $byHost[$mName.ToLowerInvariant()] = [pscustomobject]@{
                Host           = $mName
                Status         = 'OK'
                StatusText     = $okLabel
                ComplianceText = "$($m.CompliancePercent)%"
                Compliant      = [int]$m.Compliant
                NonCompliant   = [int]$m.NonCompliant
                Cat1Open       = [int]$m.Cat1Open
                Details        = ''
            }
        }
    }

    $rows = [System.Collections.Generic.List[object]]::new()
    $added = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($h in @($ExpectedHosts | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") })) {
        $hk = $h.Trim().ToLowerInvariant()
        if (-not $added.Add($h.Trim())) { continue }
        if ($byHost.ContainsKey($hk)) {
            $rows.Add($byHost[$hk])
        } else {
            $rows.Add([pscustomobject]@{
                Host           = $h.Trim()
                Status         = 'FAIL'
                StatusText     = $failLabel
                ComplianceText = '-'
                Compliant      = 0
                NonCompliant   = 0
                Cat1Open       = 0
                Details        = 'See log output'
            })
        }
    }
    foreach ($kv in $byHost.GetEnumerator()) {
        if ($added.Add($kv.Value.Host)) {
            $rows.Add($kv.Value)
        }
    }

    return @($rows)
}

function Get-HardeningGuiRollbackCommandLine {
    param(
        [AllowEmptyString()][string]$LogText
    )
    if ([string]::IsNullOrWhiteSpace($LogText)) { return @() }
    $found = [System.Collections.Generic.List[string]]::new()
    foreach ($line in @($LogText -split "`r?`n")) {
        $t = "$line".Trim()
        if ($t -match '-Mode\s+Rollback\b') {
            $found.Add($t)
        }
    }
    return @($found)
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests

# ---------- STA relaunch guard (WPF requires Single-Threaded Apartment) ----------

if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
    $exePath = (Get-Process -Id $PID).Path
    $relaunchArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', $PSCommandPath, '-Language', $Language)
    Start-Process -FilePath $exePath -ArgumentList $relaunchArgs
    return
}

# ---------- WPF runtime ----------

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms

$stringsPath = Join-Path $PSScriptRoot 'Strings.psd1'
$xamlPath    = Join-Path $PSScriptRoot 'MainWindow.xaml'
$jobLauncher = Join-Path $PSScriptRoot 'Invoke-GuiJob.ps1'

$script:Strings = Import-PowerShellDataFile -LiteralPath $stringsPath
$script:CurrentLanguage = $Language
$script:IsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:SessionDir = Join-Path $script:CommonDir ('gui-{0}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force -Path $script:SessionDir | Out-Null

# Load XAML
$xamlXml = [xml]([IO.File]::ReadAllText($xamlPath, [Text.UTF8Encoding]::UTF8))
$reader = [System.Xml.XmlNodeReader]::new($xamlXml)
$window = [System.Windows.Markup.XamlReader]::Load($reader)

function Get-GuiText {
    param(
        [Parameter(Mandatory)][string]$Key,
        [object[]]$FormatArgs
    )
    return (Get-HardeningGuiString -Strings $script:Strings -Language $script:CurrentLanguage -Key $Key -FormatArgs $FormatArgs)
}

# Resolve controls
$ctl = @{
    LblLanguage           = $window.FindName('LblLanguage')
    CmbLanguage           = $window.FindName('CmbLanguage')
    CbiLangEn             = $window.FindName('CbiLangEn')
    CbiLangBg             = $window.FindName('CbiLangBg')
    LblEnvHeader          = $window.FindName('LblEnvHeader')
    LblEnvOsTitle         = $window.FindName('LblEnvOsTitle')
    LblEnvOsValue         = $window.FindName('LblEnvOsValue')
    LblEnvBuildTitle      = $window.FindName('LblEnvBuildTitle')
    LblEnvBuildValue      = $window.FindName('LblEnvBuildValue')
    LblEnvJoinTitle       = $window.FindName('LblEnvJoinTitle')
    LblEnvJoinValue       = $window.FindName('LblEnvJoinValue')
    LblEnvElevTitle       = $window.FindName('LblEnvElevTitle')
    LblEnvElevValue       = $window.FindName('LblEnvElevValue')
    PnlNotAdminBanner     = $window.FindName('PnlNotAdminBanner')
    LblNotAdminBanner     = $window.FindName('LblNotAdminBanner')
    BtnRestartAdmin       = $window.FindName('BtnRestartAdmin')

    TcMain                = $window.FindName('TcMain')
    TabTarget             = $window.FindName('TabTarget')
    TabAudit              = $window.FindName('TabAudit')
    TabRollback           = $window.FindName('TabRollback')
    TabRemote             = $window.FindName('TabRemote')
    TabImport             = $window.FindName('TabImport')

    GrpTarget             = $window.FindName('GrpTarget')
    RbTargetLocal         = $window.FindName('RbTargetLocal')
    RbTargetHostList      = $window.FindName('RbTargetHostList')
    PnlHostList           = $window.FindName('PnlHostList')
    LblHostListHint       = $window.FindName('LblHostListHint')
    BtnImportHostFile     = $window.FindName('BtnImportHostFile')
    TxtHostList           = $window.FindName('TxtHostList')
    RbTargetAdOu          = $window.FindName('RbTargetAdOu')
    PnlAdOu               = $window.FindName('PnlAdOu')
    LblAdModuleHint       = $window.FindName('LblAdModuleHint')
    LblAdOu               = $window.FindName('LblAdOu')
    TxtAdOu               = $window.FindName('TxtAdOu')
    BtnResolveOu          = $window.FindName('BtnResolveOu')
    LblRemoteAuditOnlyNote = $window.FindName('LblRemoteAuditOnlyNote')
    LblResolvedHosts      = $window.FindName('LblResolvedHosts')
    TxtResolvedHosts      = $window.FindName('TxtResolvedHosts')
    LblInvalidHosts       = $window.FindName('LblInvalidHosts')

    GrpSettings           = $window.FindName('GrpSettings')
    LblProfile            = $window.FindName('LblProfile')
    CmbProfile            = $window.FindName('CmbProfile')
    LblProfileFile        = $window.FindName('LblProfileFile')
    TxtProfileFile        = $window.FindName('TxtProfileFile')
    BtnBrowseProfileFile  = $window.FindName('BtnBrowseProfileFile')
    BtnClearProfileFile   = $window.FindName('BtnClearProfileFile')
    LblBaselines          = $window.FindName('LblBaselines')
    RbBaselineAuto        = $window.FindName('RbBaselineAuto')
    RbBaselineNone        = $window.FindName('RbBaselineNone')
    RbBaselineCustom      = $window.FindName('RbBaselineCustom')
    IcBaselines           = $window.FindName('IcBaselines')
    LblSeverity           = $window.FindName('LblSeverity')
    ChkCat1               = $window.FindName('ChkCat1')
    ChkCat2               = $window.FindName('ChkCat2')
    ChkCat3               = $window.FindName('ChkCat3')
    LblExceptionFile      = $window.FindName('LblExceptionFile')
    TxtExceptionFile      = $window.FindName('TxtExceptionFile')
    BtnBrowseExceptionFile = $window.FindName('BtnBrowseExceptionFile')
    BtnClearExceptionFile = $window.FindName('BtnClearExceptionFile')
    LblRole               = $window.FindName('LblRole')
    CmbRole               = $window.FindName('CmbRole')

    BtnRunAudit           = $window.FindName('BtnRunAudit')
    BtnPreviewWhatIf      = $window.FindName('BtnPreviewWhatIf')
    BtnApplySelected      = $window.FindName('BtnApplySelected')
    BtnSelectAll          = $window.FindName('BtnSelectAll')
    BtnSelectNone         = $window.FindName('BtnSelectNone')
    BtnSelectLowRisk      = $window.FindName('BtnSelectLowRisk')
    BtnOpenHtml           = $window.FindName('BtnOpenHtml')
    BtnOpenFolder         = $window.FindName('BtnOpenFolder')
    BtnSaveReportsTo      = $window.FindName('BtnSaveReportsTo')
    LblSummaryTotal       = $window.FindName('LblSummaryTotal')
    LblSummarySelected    = $window.FindName('LblSummarySelected')
    LblSummaryCat         = $window.FindName('LblSummaryCat')
    LblSummaryStates      = $window.FindName('LblSummaryStates')
    LblFilterState        = $window.FindName('LblFilterState')
    CmbFilterState        = $window.FindName('CmbFilterState')
    LblFilterCat          = $window.FindName('LblFilterCat')
    CmbFilterCat          = $window.FindName('CmbFilterCat')
    LblFilterSet          = $window.FindName('LblFilterSet')
    CmbFilterSet          = $window.FindName('CmbFilterSet')
    LblFilterRisk         = $window.FindName('LblFilterRisk')
    CmbFilterRisk         = $window.FindName('CmbFilterRisk')
    LblFilterSearch       = $window.FindName('LblFilterSearch')
    TxtFilterSearch       = $window.FindName('TxtFilterSearch')
    DgAuditRows           = $window.FindName('DgAuditRows')
    ColAuditSelect        = $window.FindName('ColAuditSelect')
    ColAuditSet           = $window.FindName('ColAuditSet')
    ColAuditId            = $window.FindName('ColAuditId')
    ColAuditStigId        = $window.FindName('ColAuditStigId')
    ColAuditCat           = $window.FindName('ColAuditCat')
    ColAuditState         = $window.FindName('ColAuditState')
    ColAuditSetting       = $window.FindName('ColAuditSetting')
    ColAuditCurrent       = $window.FindName('ColAuditCurrent')
    ColAuditWanted        = $window.FindName('ColAuditWanted')
    ColAuditRisk          = $window.FindName('ColAuditRisk')
    PnlRollbackCmd        = $window.FindName('PnlRollbackCmd')
    LblRollbackCmdHeader  = $window.FindName('LblRollbackCmdHeader')
    TxtRollbackCmd        = $window.FindName('TxtRollbackCmd')

    LblRollbackExtraRoot  = $window.FindName('LblRollbackExtraRoot')
    TxtExtraBackupRoot    = $window.FindName('TxtExtraBackupRoot')
    BtnBrowseBackupRoot   = $window.FindName('BtnBrowseBackupRoot')
    BtnRefreshBackups     = $window.FindName('BtnRefreshBackups')
    BtnRollbackSelected   = $window.FindName('BtnRollbackSelected')
    DgBackups             = $window.FindName('DgBackups')
    ColBkEngine           = $window.FindName('ColBkEngine')
    ColBkTime             = $window.FindName('ColBkTime')
    ColBkName             = $window.FindName('ColBkName')
    ColBkEntries          = $window.FindName('ColBkEntries')
    ColBkSize             = $window.FindName('ColBkSize')
    ColBkIntegrity        = $window.FindName('ColBkIntegrity')
    ColBkPath             = $window.FindName('ColBkPath')

    LblRemoteTabNote      = $window.FindName('LblRemoteTabNote')
    LblRemoteHostsSummary = $window.FindName('LblRemoteHostsSummary')
    LblThrottleLimit      = $window.FindName('LblThrottleLimit')
    TxtThrottleLimit      = $window.FindName('TxtThrottleLimit')
    BtnRunRemoteAudit     = $window.FindName('BtnRunRemoteAudit')
    BtnOpenRollupHtml     = $window.FindName('BtnOpenRollupHtml')
    DgRemoteHosts         = $window.FindName('DgRemoteHosts')
    ColRemHost            = $window.FindName('ColRemHost')
    ColRemStatus          = $window.FindName('ColRemStatus')
    ColRemPct             = $window.FindName('ColRemPct')
    ColRemComp            = $window.FindName('ColRemComp')
    ColRemNonComp         = $window.FindName('ColRemNonComp')
    ColRemCat1            = $window.FindName('ColRemCat1')
    ColRemDetails         = $window.FindName('ColRemDetails')

    LblBaseReport         = $window.FindName('LblBaseReport')
    TxtBaseReport         = $window.FindName('TxtBaseReport')
    BtnPickBaseReport     = $window.FindName('BtnPickBaseReport')
    BrdDropZone           = $window.FindName('BrdDropZone')
    LblImportDropHint     = $window.FindName('LblImportDropHint')
    BtnPickExternalFiles  = $window.FindName('BtnPickExternalFiles')
    BtnClearExternalFiles = $window.FindName('BtnClearExternalFiles')
    BtnCompare            = $window.FindName('BtnCompare')
    BtnMerge              = $window.FindName('BtnMerge')
    DgExternalFiles       = $window.FindName('DgExternalFiles')
    ColExtFile            = $window.FindName('ColExtFile')
    ColExtFormat          = $window.FindName('ColExtFormat')
    ColExtRows            = $window.FindName('ColExtRows')
    TabCmpNewlyFailing    = $window.FindName('TabCmpNewlyFailing')
    TabCmpRemediated      = $window.FindName('TabCmpRemediated')
    TabCmpStillFailing    = $window.FindName('TabCmpStillFailing')
    TabCmpStatusChanged   = $window.FindName('TabCmpStatusChanged')
    TabCmpAdded           = $window.FindName('TabCmpAdded')
    TabCmpRemoved         = $window.FindName('TabCmpRemoved')
    TabCmpConflicts       = $window.FindName('TabCmpConflicts')
    DgCmpNewlyFailing     = $window.FindName('DgCmpNewlyFailing')
    DgCmpRemediated       = $window.FindName('DgCmpRemediated')
    DgCmpStillFailing     = $window.FindName('DgCmpStillFailing')
    DgCmpStatusChanged    = $window.FindName('DgCmpStatusChanged')
    DgCmpAdded            = $window.FindName('DgCmpAdded')
    DgCmpRemoved          = $window.FindName('DgCmpRemoved')
    DgCmpConflicts        = $window.FindName('DgCmpConflicts')

    LblLogHeader          = $window.FindName('LblLogHeader')
    BtnClearLog           = $window.FindName('BtnClearLog')
    TxtLog                = $window.FindName('TxtLog')
    LblStatus             = $window.FindName('LblStatus')
    PbJob                 = $window.FindName('PbJob')
    BtnCancelJob          = $window.FindName('BtnCancelJob')
}

# Session state
$script:AppState = @{
    EnvInfo              = $null
    TargetOS             = $null
    IsServer             = $false
    HasAdModule          = $false
    ResolvedRemoteHosts  = @()
    BaselineItems        = @()
    LastReportDir        = $null
    LastReportJsonPath   = $null
    LastReportHtmlPath   = $null
    LastPlanPath         = $null
    LastPlanDoc          = $null
    LastReportDoc        = $null
    AuditRows            = @()
    LastRemoteReportDir  = $null
    LastRollupHtmlPath   = $null
    ExternalFiles        = [System.Collections.ObjectModel.ObservableCollection[object]]::new()
    PendingInspectQueue  = [System.Collections.Generic.Queue[object]]::new()
    LastComparison       = $null
    LastConflicts        = @()
    ActiveJob            = $null
    JobCounter           = 0
}

function Write-GuiLog {
    param([AllowEmptyString()][string]$Line)
    if ($null -eq $Line) { return }
    $ctl.TxtLog.AppendText("$Line`r`n")
    $ctl.TxtLog.ScrollToEnd()
}

function Sync-GuiActionButton {
    param([bool]$Enabled)
    $ctl.BtnRunAudit.IsEnabled           = $Enabled
    $ctl.BtnPreviewWhatIf.IsEnabled      = $Enabled -and ($null -ne $script:AppState.LastPlanDoc)
    $ctl.BtnApplySelected.IsEnabled      = $Enabled -and $script:IsElevated -and ($null -ne $script:AppState.LastPlanDoc)
    $ctl.BtnRefreshBackups.IsEnabled     = $Enabled
    $ctl.BtnRollbackSelected.IsEnabled   = $Enabled -and $script:IsElevated
    $ctl.BtnRunRemoteAudit.IsEnabled     = $Enabled
    $ctl.BtnCompare.IsEnabled            = $Enabled
    $ctl.BtnMerge.IsEnabled              = $Enabled
    $ctl.BtnSaveReportsTo.IsEnabled      = $Enabled -and (-not [string]::IsNullOrWhiteSpace($script:AppState.LastReportJsonPath))
    $ctl.BtnOpenHtml.IsEnabled           = (-not [string]::IsNullOrWhiteSpace($script:AppState.LastReportHtmlPath)) -and (Test-Path -LiteralPath $script:AppState.LastReportHtmlPath)
    $ctl.BtnOpenFolder.IsEnabled         = (-not [string]::IsNullOrWhiteSpace($script:AppState.LastReportDir)) -and (Test-Path -LiteralPath $script:AppState.LastReportDir)
    $ctl.BtnOpenRollupHtml.IsEnabled     = (-not [string]::IsNullOrWhiteSpace($script:AppState.LastRollupHtmlPath)) -and (Test-Path -LiteralPath $script:AppState.LastRollupHtmlPath)
}

# Async child-process runner (UI-thread polling via DispatcherTimer; safe on PS 5.1 & 7)
$script:JobTimer = [System.Windows.Threading.DispatcherTimer]::new()
$script:JobTimer.Interval = [TimeSpan]::FromMilliseconds(100)

function Invoke-GuiChildJob {
    param(
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)]$JobSpec,
        [bool]$AllowCancel = $true,
        [string]$ResultPath = '',
        # OnCompleted runs later from the timer tick, where the caller's local variables no longer
        # exist (PowerShell scriptblocks are not closures). Pass everything it needs in Context;
        # it is handed back as the fourth callback argument.
        [scriptblock]$OnCompleted,
        [hashtable]$Context = @{}
    )
    if ($null -ne $script:AppState.ActiveJob) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'JobAlreadyRunning'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }

    $script:AppState.JobCounter++
    $jobFile = Join-Path $script:SessionDir ("job-{0:D3}.json" -f $script:AppState.JobCounter)
    $payload = [ordered]@{
        Script     = $JobSpec.Script
        Parameters = $JobSpec.Parameters
    }
    if (-not [string]::IsNullOrWhiteSpace($ResultPath)) {
        $payload['ResultPath'] = $ResultPath
    }
    [IO.File]::WriteAllText($jobFile, ($payload | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))

    $cliLine = Format-HardeningGuiCommandLine -Script $JobSpec.Script -Parameters $JobSpec.Parameters
    Write-GuiLog ''
    Write-GuiLog $cliLine

    $exePath = (Get-Process -Id $PID).Path
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $exePath
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$jobLauncher`" -JobFile `"$jobFile`""
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $psi.StandardErrorEncoding  = [System.Text.UTF8Encoding]::new($false)

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    [void]$proc.Start()

    $script:AppState.ActiveJob = @{
        Label       = $Label
        Process     = $proc
        StdoutTask  = $proc.StandardOutput.ReadLineAsync()
        StderrTask  = $proc.StandardError.ReadLineAsync()
        StdoutEof   = $false
        StderrEof   = $false
        StartedAt   = [datetime]::UtcNow
        LogBuffer   = [System.Text.StringBuilder]::new()
        AllowCancel = $AllowCancel
        Cancelled   = $false
        OnCompleted = $OnCompleted
        Context     = $Context
    }

    Sync-GuiActionButton -Enabled $false
    $ctl.BtnCancelJob.IsEnabled = $AllowCancel
    $ctl.PbJob.Visibility = 'Visible'
    $ctl.PbJob.IsIndeterminate = $true
    $ctl.LblStatus.Text = Get-GuiText 'StatusRunning' -FormatArgs @($Label, '00:00')
    $script:JobTimer.Start()
}

$script:JobTimer.Add_Tick({
    $job = $script:AppState.ActiveJob
    if ($null -eq $job) {
        $script:JobTimer.Stop()
        return
    }

    $linesRead = 0
    while (-not $job.StdoutEof -and $job.StdoutTask.IsCompleted -and $linesRead -lt 200) {
        $line = $job.StdoutTask.Result
        if ($null -eq $line) {
            $job.StdoutEof = $true
        } else {
            Write-GuiLog $line
            [void]$job.LogBuffer.AppendLine($line)
            $job.StdoutTask = $job.Process.StandardOutput.ReadLineAsync()
            $linesRead++
        }
    }
    while (-not $job.StderrEof -and $job.StderrTask.IsCompleted -and $linesRead -lt 250) {
        $errLine = $job.StderrTask.Result
        if ($null -eq $errLine) {
            $job.StderrEof = $true
        } else {
            Write-GuiLog "[ERR] $errLine"
            [void]$job.LogBuffer.AppendLine("[ERR] $errLine")
            $job.StderrTask = $job.Process.StandardError.ReadLineAsync()
            $linesRead++
        }
    }

    $elapsed = ([datetime]::UtcNow - $job.StartedAt)
    $elapsedStr = $elapsed.ToString('mm\:ss')
    $ctl.LblStatus.Text = Get-GuiText 'StatusRunning' -FormatArgs @($job.Label, $elapsedStr)

    if ($job.Process.HasExited -and $job.StdoutEof -and $job.StderrEof) {
        $script:JobTimer.Stop()
        $exitCode = $job.Process.ExitCode
        $cancelled = $job.Cancelled
        $logText = $job.LogBuffer.ToString()
        $callback = $job.OnCompleted
        $callbackContext = $job.Context
        try { $job.Process.Dispose() } catch { $null = $_ }
        $script:AppState.ActiveJob = $null

        $ctl.PbJob.IsIndeterminate = $false
        $ctl.PbJob.Visibility = 'Collapsed'
        $ctl.BtnCancelJob.IsEnabled = $false

        if ($cancelled) {
            $ctl.LblStatus.Text = Get-GuiText 'StatusCancelled'
        } elseif ($exitCode -eq 0) {
            $ctl.LblStatus.Text = Get-GuiText 'StatusFinishedOk' -FormatArgs @($elapsedStr)
        } else {
            $ctl.LblStatus.Text = Get-GuiText 'StatusFinishedError' -FormatArgs @($exitCode, $elapsedStr)
        }

        Sync-GuiActionButton -Enabled $true

        if ($null -ne $callback) {
            & $callback $exitCode $logText $cancelled $callbackContext
        }
        Invoke-NextPendingInspect
    }
})

function Sync-GuiAuditSummary {
    $all = @($script:AppState.AuditRows)
    $selCount = @($all | Where-Object { $_.IsSelectable -and $_.Selected }).Count
    $cat1 = @($all | Where-Object { $_.Severity -eq 'CAT1' -and $_.State -in 'DIFF', 'FAILED' }).Count
    $cat2 = @($all | Where-Object { $_.Severity -eq 'CAT2' -and $_.State -in 'DIFF', 'FAILED' }).Count
    $cat3 = @($all | Where-Object { $_.Severity -eq 'CAT3' -and $_.State -in 'DIFF', 'FAILED' }).Count

    $ctl.LblSummaryTotal.Text    = Get-GuiText 'SummaryTotal' -FormatArgs @($all.Count)
    $ctl.LblSummarySelected.Text = Get-GuiText 'SummarySelected' -FormatArgs @($selCount)
    $ctl.LblSummaryCat.Text      = Get-GuiText 'SummaryCatFormat' -FormatArgs @($cat1, $cat2, $cat3)

    $stateParts = [System.Collections.Generic.List[string]]::new()
    foreach ($st in @('OK', 'DIFF', 'FAILED', 'EXCEPTION', 'NOT_APPLICABLE', 'NOT_REVIEWED', 'SKIPPED', 'NEEDS_ADMIN', 'PENDING_REBOOT')) {
        $cnt = @($all | Where-Object { $_.State -eq $st }).Count
        if ($cnt -gt 0) {
            $style = Get-HardeningGuiStateStyle -State $st
            $lbl = Get-GuiText $style.LabelKey
            $stateParts.Add("${lbl}: $cnt")
        }
    }
    $ctl.LblSummaryStates.Text = ($stateParts -join ' | ')
}

function Sync-GuiAuditFilter {
    $all = @($script:AppState.AuditRows)
    $allLabel = Get-GuiText 'FilterAll'
    $stFilter   = if ($ctl.CmbFilterState.SelectedItem) { "$($ctl.CmbFilterState.SelectedItem)" } else { $allLabel }
    $catFilter  = if ($ctl.CmbFilterCat.SelectedItem)   { "$($ctl.CmbFilterCat.SelectedItem)" }   else { $allLabel }
    $setFilter  = if ($ctl.CmbFilterSet.SelectedItem)   { "$($ctl.CmbFilterSet.SelectedItem)" }   else { $allLabel }
    $riskFilter = if ($ctl.CmbFilterRisk.SelectedItem)  { "$($ctl.CmbFilterRisk.SelectedItem)" }  else { $allLabel }
    $search     = "$($ctl.TxtFilterSearch.Text)".Trim()

    $filtered = @($all | Where-Object {
        ($stFilter -eq $allLabel -or $_.State -eq $stFilter) -and
        ($catFilter -eq $allLabel -or $_.Severity -eq $catFilter) -and
        ($setFilter -eq $allLabel -or $_.Set -eq $setFilter) -and
        ($riskFilter -eq $allLabel -or $_.Risk -eq $riskFilter) -and
        ([string]::IsNullOrWhiteSpace($search) -or
            $_.Id -like "*$search*" -or
            $_.StigId -like "*$search*" -or
            $_.Setting -like "*$search*" -or
            $_.Description -like "*$search*")
    })

    $ctl.DgAuditRows.ItemsSource = $filtered
    Sync-GuiAuditSummary
}

function Sync-GuiFilterChoice {
    $allLabel = Get-GuiText 'FilterAll'
    $rows = @($script:AppState.AuditRows)

    $ctl.CmbFilterState.ItemsSource = @($allLabel) + @($rows | ForEach-Object { $_.State } | Where-Object { $_ } | Sort-Object -Unique)
    $ctl.CmbFilterState.SelectedIndex = 0

    $ctl.CmbFilterCat.ItemsSource = @($allLabel, 'CAT1', 'CAT2', 'CAT3')
    $ctl.CmbFilterCat.SelectedIndex = 0

    $ctl.CmbFilterSet.ItemsSource = @($allLabel) + @($rows | ForEach-Object { $_.Set } | Where-Object { $_ } | Sort-Object -Unique)
    $ctl.CmbFilterSet.SelectedIndex = 0

    $ctl.CmbFilterRisk.ItemsSource = @($allLabel, 'High', 'Medium', 'Low', '-')
    $ctl.CmbFilterRisk.SelectedIndex = 0
}

function Sync-GuiComparisonView {
    $cmp = $script:AppState.LastComparison
    $confs = @($script:AppState.LastConflicts)

    $nf = if ($cmp) { @($cmp.NewlyFailing) }  else { @() }
    $rm = if ($cmp) { @($cmp.Remediated) }    else { @() }
    $sf = if ($cmp) { @($cmp.StillFailing) }  else { @() }
    $sc = if ($cmp) { @($cmp.StatusChanged) } else { @() }
    $ad = if ($cmp) { @($cmp.Added) }         else { @() }
    $rv = if ($cmp) { @($cmp.Removed) }       else { @() }

    $ctl.TabCmpNewlyFailing.Header  = Get-GuiText 'CmpTabNewlyFailing'  -FormatArgs @($nf.Count)
    $ctl.TabCmpRemediated.Header    = Get-GuiText 'CmpTabRemediated'    -FormatArgs @($rm.Count)
    $ctl.TabCmpStillFailing.Header  = Get-GuiText 'CmpTabStillFailing'  -FormatArgs @($sf.Count)
    $ctl.TabCmpStatusChanged.Header = Get-GuiText 'CmpTabStatusChanged' -FormatArgs @($sc.Count)
    $ctl.TabCmpAdded.Header         = Get-GuiText 'CmpTabAdded'         -FormatArgs @($ad.Count)
    $ctl.TabCmpRemoved.Header       = Get-GuiText 'CmpTabRemoved'       -FormatArgs @($rv.Count)
    $ctl.TabCmpConflicts.Header     = Get-GuiText 'CmpTabConflicts'     -FormatArgs @($confs.Count)

    $ctl.DgCmpNewlyFailing.ItemsSource  = $nf
    $ctl.DgCmpRemediated.ItemsSource    = $rm
    $ctl.DgCmpStillFailing.ItemsSource  = $sf
    $ctl.DgCmpStatusChanged.ItemsSource = $sc
    $ctl.DgCmpAdded.ItemsSource         = $ad
    $ctl.DgCmpRemoved.ItemsSource       = $rv
    $ctl.DgCmpConflicts.ItemsSource     = $confs
}

function Sync-GuiResolvedHostsDisplay {
    $hosts = @($script:AppState.ResolvedRemoteHosts)
    $hdr = Get-GuiText 'ResolvedHostsLabel' -FormatArgs @($hosts.Count)
    $ctl.LblResolvedHosts.Text = $hdr
    $ctl.LblRemoteHostsSummary.Text = $hdr
    $ctl.TxtResolvedHosts.Text = ($hosts -join ', ')
}

function Sync-GuiBackupsList {
    $roots = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @(Get-HardeningBackupDefaultRoot -CommonDir $script:CommonDir)) {
        $roots.Add($r)
    }
    $extra = "$($ctl.TxtExtraBackupRoot.Text)".Trim()
    if (-not [string]::IsNullOrWhiteSpace($extra)) {
        $roots.Add($extra)
    }
    $rawBackups = @(Get-HardeningBackup -Root @($roots) -Language $script:CurrentLanguage -WarningAction SilentlyContinue)
    $rows = ConvertTo-HardeningGuiBackupRow -Backups $rawBackups -Strings $script:Strings -Language $script:CurrentLanguage
    $ctl.DgBackups.ItemsSource = $rows
}

function Sync-GuiProfilesList {
    $profFile = "$($ctl.TxtProfileFile.Text)".Trim()
    $cfgPath = if (-not [string]::IsNullOrWhiteSpace($profFile) -and (Test-Path -LiteralPath $profFile -PathType Leaf)) {
        $profFile
    } else {
        Join-Path $script:CommonDir 'profiles.psd1'
    }
    $items = [System.Collections.Generic.List[object]]::new()
    $items.Add([pscustomobject]@{ Name = ''; Display = (Get-GuiText 'ProfileNone') })
    try {
        $cfg = Import-HardeningProfileConfig -Path $cfgPath -Language $script:CurrentLanguage
        $orderedNames = @('Basic', 'Recommended', 'Maximum')
        foreach ($n in $orderedNames) {
            if ($cfg.Profiles.ContainsKey($n)) {
                $items.Add([pscustomobject]@{ Name = $n; Display = $n })
            }
        }
        foreach ($k in ($cfg.Profiles.Keys | Sort-Object)) {
            if ($k -notin $orderedNames) {
                $items.Add([pscustomobject]@{ Name = "$k"; Display = "$k" })
            }
        }
    } catch {
        Write-GuiLog "[WARN] $($_.Exception.Message)"
    }
    $prevSel = if ($ctl.CmbProfile.SelectedItem) { "$($ctl.CmbProfile.SelectedItem.Name)" } else { 'Recommended' }
    $ctl.CmbProfile.DisplayMemberPath = 'Display'
    $ctl.CmbProfile.ItemsSource = @($items)
    $idx = 0
    for ($i = 0; $i -lt $items.Count; $i++) {
        if ($items[$i].Name -ieq $prevSel) { $idx = $i; break }
    }
    $ctl.CmbProfile.SelectedIndex = $idx
}

function Sync-GuiBaselinesList {
    $avail = @(Get-AvailableBaseline -Language $script:CurrentLanguage)
    $prevSelected = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($bi in @($script:AppState.BaselineItems)) {
        if ($bi.IsSelected) { [void]$prevSelected.Add($bi.Name) }
    }
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($b in $avail) {
        $disp = if ($b.DisplayName -is [hashtable] -and $b.DisplayName.ContainsKey($script:CurrentLanguage)) {
            "$($b.DisplayName[$script:CurrentLanguage])"
        } elseif ($b.DisplayName -is [hashtable] -and $b.DisplayName.ContainsKey('en')) {
            "$($b.DisplayName['en'])"
        } else {
            "$($b.Name)"
        }
        $list.Add([pscustomobject]@{
            Name         = "$($b.Name)"
            DisplayLabel = "$($b.Name) - $disp"
            IsSelected   = $prevSelected.Contains("$($b.Name)")
        })
    }
    $script:AppState.BaselineItems = @($list)
    $ctl.IcBaselines.ItemsSource = $script:AppState.BaselineItems
}

function Sync-GuiLanguage {
    $window.Title                    = Get-GuiText 'WindowTitle'
    $ctl.LblLanguage.Text            = Get-GuiText 'LanguageLabel'
    $ctl.LblEnvHeader.Text           = Get-GuiText 'EnvHeader'
    $ctl.LblEnvOsTitle.Text          = Get-GuiText 'EnvOsLabel'
    $ctl.LblEnvBuildTitle.Text       = Get-GuiText 'EnvBuildLabel'
    $ctl.LblEnvJoinTitle.Text        = Get-GuiText 'EnvJoinLabel'
    $ctl.LblEnvElevTitle.Text        = Get-GuiText 'EnvElevationLabel'
    $ctl.LblEnvElevValue.Text        = if ($script:IsElevated) { Get-GuiText 'EnvElevatedYes' } else { Get-GuiText 'EnvElevatedNo' }
    $ctl.LblNotAdminBanner.Text      = Get-GuiText 'BannerNotAdmin'
    $ctl.BtnRestartAdmin.Content     = Get-GuiText 'BtnRestartAdmin'

    $ctl.TabTarget.Header            = Get-GuiText 'TabTarget'
    $ctl.TabAudit.Header             = Get-GuiText 'TabAudit'
    $ctl.TabRollback.Header          = Get-GuiText 'TabRollback'
    $ctl.TabRemote.Header            = Get-GuiText 'TabRemote'
    $ctl.TabImport.Header            = Get-GuiText 'TabImport'

    $ctl.GrpTarget.Header            = Get-GuiText 'TargetGroupHeader'
    $ctl.RbTargetLocal.Content       = Get-GuiText 'TargetLocal'
    $ctl.RbTargetHostList.Content    = Get-GuiText 'TargetHostList'
    $ctl.RbTargetAdOu.Content        = Get-GuiText 'TargetAdOu'
    $ctl.LblHostListHint.Text        = Get-GuiText 'HostListHint'
    $ctl.BtnImportHostFile.Content   = Get-GuiText 'BtnImportHostFile'
    $ctl.LblAdOu.Text                = Get-GuiText 'AdOuLabel'
    $ctl.BtnResolveOu.Content        = Get-GuiText 'BtnResolveOu'
    $ctl.LblAdModuleHint.Text        = Get-GuiText 'AdModuleMissingHint'
    $ctl.LblRemoteAuditOnlyNote.Text = Get-GuiText 'RemoteAuditOnlyNote'
    $ctl.LblRemoteTabNote.Text       = Get-GuiText 'RemoteAuditOnlyNote'

    $ctl.GrpSettings.Header          = Get-GuiText 'SettingsGroupHeader'
    $ctl.LblProfile.Text             = Get-GuiText 'ProfileLabel'
    $ctl.LblProfileFile.Text         = Get-GuiText 'ProfileFileLabel'
    $ctl.BtnBrowseProfileFile.Content = Get-GuiText 'BtnBrowse'
    $ctl.BtnClearProfileFile.Content  = Get-GuiText 'BtnClear'
    $ctl.LblBaselines.Text           = Get-GuiText 'BaselinesLabel'
    $ctl.RbBaselineAuto.Content      = Get-GuiText 'BaselineModeAuto'
    $ctl.RbBaselineNone.Content      = Get-GuiText 'BaselineModeNone'
    $ctl.RbBaselineCustom.Content    = Get-GuiText 'BaselineModeCustom'
    $ctl.LblSeverity.Text            = Get-GuiText 'SeverityLabel'
    $ctl.LblExceptionFile.Text       = Get-GuiText 'ExceptionFileLabel'
    $ctl.BtnBrowseExceptionFile.Content = Get-GuiText 'BtnBrowse'
    $ctl.BtnClearExceptionFile.Content  = Get-GuiText 'BtnClear'
    $ctl.LblRole.Text                = Get-GuiText 'RoleLabel'

    $ctl.BtnRunAudit.Content         = Get-GuiText 'BtnRunAudit'
    $ctl.BtnPreviewWhatIf.Content    = Get-GuiText 'BtnPreviewWhatIf'
    $ctl.BtnApplySelected.Content    = Get-GuiText 'BtnApplySelected'
    $ctl.BtnSelectAll.Content        = Get-GuiText 'BtnSelectAll'
    $ctl.BtnSelectNone.Content       = Get-GuiText 'BtnSelectNone'
    $ctl.BtnSelectLowRisk.Content    = Get-GuiText 'BtnSelectLowRisk'
    $ctl.BtnOpenHtml.Content         = Get-GuiText 'BtnOpenHtml'
    $ctl.BtnOpenFolder.Content       = Get-GuiText 'BtnOpenFolder'
    $ctl.BtnSaveReportsTo.Content    = Get-GuiText 'BtnSaveReportsTo'
    $ctl.LblFilterState.Text         = Get-GuiText 'FilterStateLabel'
    $ctl.LblFilterCat.Text           = Get-GuiText 'FilterCatLabel'
    $ctl.LblFilterSet.Text           = Get-GuiText 'FilterSetLabel'
    $ctl.LblFilterRisk.Text          = Get-GuiText 'FilterRiskLabel'
    $ctl.LblFilterSearch.Text        = Get-GuiText 'FilterSearchLabel'
    $ctl.LblRollbackCmdHeader.Text   = Get-GuiText 'AuditRollbackCmdHeader'

    $ctl.ColAuditSelect.Header       = Get-GuiText 'ColSelect'
    $ctl.ColAuditSet.Header          = Get-GuiText 'ColSet'
    $ctl.ColAuditId.Header           = Get-GuiText 'ColId'
    $ctl.ColAuditStigId.Header       = Get-GuiText 'ColStigId'
    $ctl.ColAuditCat.Header          = Get-GuiText 'ColCat'
    $ctl.ColAuditState.Header        = Get-GuiText 'ColState'
    $ctl.ColAuditSetting.Header      = Get-GuiText 'ColSetting'
    $ctl.ColAuditCurrent.Header      = Get-GuiText 'ColCurrent'
    $ctl.ColAuditWanted.Header       = Get-GuiText 'ColWanted'
    $ctl.ColAuditRisk.Header         = Get-GuiText 'ColRisk'

    $ctl.LblRollbackExtraRoot.Text   = Get-GuiText 'RollbackExtraRootLabel'
    $ctl.BtnBrowseBackupRoot.Content = Get-GuiText 'BtnBrowse'
    $ctl.BtnRefreshBackups.Content   = Get-GuiText 'BtnRefreshBackups'
    $ctl.BtnRollbackSelected.Content = Get-GuiText 'BtnRollbackSelected'
    $ctl.ColBkEngine.Header          = Get-GuiText 'ColBackupEngine'
    $ctl.ColBkTime.Header            = Get-GuiText 'ColBackupTime'
    $ctl.ColBkName.Header            = Get-GuiText 'ColBackupName'
    $ctl.ColBkEntries.Header         = Get-GuiText 'ColBackupEntries'
    $ctl.ColBkSize.Header            = Get-GuiText 'ColBackupSize'
    $ctl.ColBkIntegrity.Header       = Get-GuiText 'ColBackupIntegrity'
    $ctl.ColBkPath.Header            = Get-GuiText 'ColBackupPath'

    $ctl.LblThrottleLimit.Text       = Get-GuiText 'RemoteThrottleLabel'
    $ctl.BtnRunRemoteAudit.Content   = Get-GuiText 'BtnRunRemoteAudit'
    $ctl.BtnOpenRollupHtml.Content   = Get-GuiText 'BtnOpenRollupHtml'
    $ctl.ColRemHost.Header           = Get-GuiText 'ColRemoteHost'
    $ctl.ColRemStatus.Header         = Get-GuiText 'ColRemoteStatus'
    $ctl.ColRemPct.Header            = Get-GuiText 'ColRemoteCompliance'
    $ctl.ColRemComp.Header           = Get-GuiText 'ColRemoteCompliant'
    $ctl.ColRemNonComp.Header        = Get-GuiText 'ColRemoteNonCompliant'
    $ctl.ColRemCat1.Header           = Get-GuiText 'ColRemoteCat1Open'
    $ctl.ColRemDetails.Header        = Get-GuiText 'ColRemoteDetails'

    $ctl.LblBaseReport.Text          = Get-GuiText 'ImportBaseReportLabel'
    $ctl.BtnPickBaseReport.Content   = Get-GuiText 'BtnPickBaseReport'
    $ctl.LblImportDropHint.Text      = Get-GuiText 'ImportDropHint'
    $ctl.BtnPickExternalFiles.Content  = Get-GuiText 'BtnPickExternalFiles'
    $ctl.BtnClearExternalFiles.Content = Get-GuiText 'BtnClearExternalFiles'
    $ctl.BtnCompare.Content          = Get-GuiText 'BtnCompare'
    $ctl.BtnMerge.Content            = Get-GuiText 'BtnMerge'
    $ctl.ColExtFile.Header           = Get-GuiText 'ColExtFile'
    $ctl.ColExtFormat.Header         = Get-GuiText 'ColExtFormat'
    $ctl.ColExtRows.Header           = Get-GuiText 'ColExtRows'

    $cmpGrids = @($ctl.DgCmpNewlyFailing, $ctl.DgCmpRemediated, $ctl.DgCmpStillFailing, $ctl.DgCmpStatusChanged)
    foreach ($cg in $cmpGrids) {
        $cg.Columns[0].Header = Get-GuiText 'ColCmpId'
        $cg.Columns[1].Header = Get-GuiText 'ColCmpStigId'
        $cg.Columns[2].Header = Get-GuiText 'ColCmpSev'
        $cg.Columns[3].Header = Get-GuiText 'ColCmpSet'
        $cg.Columns[4].Header = Get-GuiText 'ColCmpBaseline'
        $cg.Columns[5].Header = Get-GuiText 'ColCmpCurrent'
        $cg.Columns[6].Header = Get-GuiText 'ColCmpDesc'
    }
    $ctl.DgCmpAdded.Columns[0].Header = Get-GuiText 'ColCmpId'
    $ctl.DgCmpAdded.Columns[1].Header = Get-GuiText 'ColCmpStigId'
    $ctl.DgCmpAdded.Columns[2].Header = Get-GuiText 'ColCmpSev'
    $ctl.DgCmpAdded.Columns[3].Header = Get-GuiText 'ColCmpSet'
    $ctl.DgCmpAdded.Columns[4].Header = Get-GuiText 'ColCmpCurrent'
    $ctl.DgCmpAdded.Columns[5].Header = Get-GuiText 'ColCmpDesc'

    $ctl.DgCmpRemoved.Columns[0].Header = Get-GuiText 'ColCmpId'
    $ctl.DgCmpRemoved.Columns[1].Header = Get-GuiText 'ColCmpStigId'
    $ctl.DgCmpRemoved.Columns[2].Header = Get-GuiText 'ColCmpSev'
    $ctl.DgCmpRemoved.Columns[3].Header = Get-GuiText 'ColCmpSet'
    $ctl.DgCmpRemoved.Columns[4].Header = Get-GuiText 'ColCmpBaseline'
    $ctl.DgCmpRemoved.Columns[5].Header = Get-GuiText 'ColCmpDesc'

    $ctl.DgCmpConflicts.Columns[0].Header = Get-GuiText 'ColCmpId'
    $ctl.DgCmpConflicts.Columns[1].Header = Get-GuiText 'ColCmpStigId'
    $ctl.DgCmpConflicts.Columns[2].Header = Get-GuiText 'ColCmpSev'
    $ctl.DgCmpConflicts.Columns[3].Header = Get-GuiText 'ColCmpSet'
    $ctl.DgCmpConflicts.Columns[4].Header = Get-GuiText 'ColConfLive'
    $ctl.DgCmpConflicts.Columns[5].Header = Get-GuiText 'ColConfExt'
    $ctl.DgCmpConflicts.Columns[6].Header = Get-GuiText 'ColConfSource'
    $ctl.DgCmpConflicts.Columns[7].Header = Get-GuiText 'ColConfComment'

    $ctl.LblLogHeader.Text           = Get-GuiText 'LogHeader'
    $ctl.BtnClearLog.Content         = Get-GuiText 'BtnClearLog'
    $ctl.BtnCancelJob.Content        = Get-GuiText 'BtnCancelJob'
    if ($null -eq $script:AppState.ActiveJob) {
        $ctl.LblStatus.Text = Get-GuiText 'StatusReady'
    }

    # Re-translate dynamic data
    Sync-GuiProfilesList
    Sync-GuiBaselinesList
    Sync-GuiResolvedHostsDisplay
    if ($null -ne $script:AppState.LastReportDoc) {
        $prevSel = @($script:AppState.AuditRows | Where-Object { $_.Selected } | ForEach-Object { $_.PlanKey })
        $planItems = if ($script:AppState.LastPlanDoc) { @($script:AppState.LastPlanDoc.Items) } else { @() }
        $script:AppState.AuditRows = Join-HardeningGuiReportPlan -ReportRows @($script:AppState.LastReportDoc.Rows) -PlanItems $planItems -Strings $script:Strings -Language $script:CurrentLanguage
        foreach ($row in @($script:AppState.AuditRows)) {
            if ($row.IsSelectable) { $row.Selected = ($row.PlanKey -in $prevSel) }
        }
        Sync-GuiFilterChoice
        Sync-GuiAuditFilter
    } else {
        Sync-GuiFilterChoice
        Sync-GuiAuditSummary
    }
    Sync-GuiComparisonView
    Sync-GuiBackupsList
}

function Get-GuiCurrentSettingsState {
    $st = @{ Language = $script:CurrentLanguage }
    if ($ctl.CmbProfile.SelectedItem -and -not [string]::IsNullOrWhiteSpace("$($ctl.CmbProfile.SelectedItem.Name)")) {
        $st['Profile'] = "$($ctl.CmbProfile.SelectedItem.Name)"
    }
    $pf = "$($ctl.TxtProfileFile.Text)".Trim()
    if (-not [string]::IsNullOrWhiteSpace($pf)) { $st['ProfileFile'] = $pf }

    if ($ctl.RbBaselineAuto.IsChecked) {
        $st['Baseline'] = @('Auto')
    } elseif ($ctl.RbBaselineNone.IsChecked) {
        $st['Baseline'] = @('None')
    } else {
        $chosenBl = @($script:AppState.BaselineItems | Where-Object { $_.IsSelected } | ForEach-Object { $_.Name })
        if ($chosenBl.Count -gt 0) { $st['Baseline'] = $chosenBl }
    }

    $sevs = [System.Collections.Generic.List[string]]::new()
    if ($ctl.ChkCat1.IsChecked) { $sevs.Add('CAT1') }
    if ($ctl.ChkCat2.IsChecked) { $sevs.Add('CAT2') }
    if ($ctl.ChkCat3.IsChecked) { $sevs.Add('CAT3') }
    if ($sevs.Count -gt 0 -and $sevs.Count -lt 3) {
        $st['Severity'] = @($sevs)
    }

    $ex = "$($ctl.TxtExceptionFile.Text)".Trim()
    if (-not [string]::IsNullOrWhiteSpace($ex)) { $st['ExceptionFile'] = $ex }

    if ($script:AppState.IsServer -and $ctl.CmbRole.SelectedItem) {
        $st['Role'] = "$($ctl.CmbRole.SelectedItem.Tag)"
    }
    return $st
}

function Invoke-GuiLocalAudit {
    $runDir = Join-Path $script:SessionDir ('audit-{0}' -f (Get-Date -Format 'HHmmss'))
    $planPath = Join-Path $runDir 'plan.json'
    $st = Get-GuiCurrentSettingsState
    $st['SavePlan'] = $planPath
    $st['ReportDir'] = $runDir
    $st['ReportFormat'] = @('Html', 'Json', 'Cklb')

    try {
        $spec = Get-HardeningGuiJobParameter -Action 'Review' -State $st -CommonDir $script:CommonDir
    } catch {
        [System.Windows.MessageBox]::Show($_.Exception.Message, (Get-GuiText 'WindowTitle'), 'OK', 'Error') | Out-Null
        return
    }

    Invoke-GuiChildJob -Label (Get-GuiText 'BtnRunAudit') -JobSpec $spec -AllowCancel:$true -Context @{ RunDir = $runDir; PlanPath = $planPath } -OnCompleted {
        param($exitCode, $logText, $cancelled, $jobContext)
        $null = $logText
        if ($cancelled -or $exitCode -ne 0) { return }
        $runDir = $jobContext.RunDir
        $planPath = $jobContext.PlanPath
        $repJson = Join-Path $runDir 'hardening-report.json'
        $repHtml = Join-Path $runDir 'hardening-report.html'
        $script:AppState.LastReportDir = $runDir
        $script:AppState.LastReportHtmlPath = if (Test-Path -LiteralPath $repHtml) { $repHtml } else { $null }
        $script:AppState.LastPlanPath = if (Test-Path -LiteralPath $planPath) { $planPath } else { $null }

        if (Test-Path -LiteralPath $repJson) {
            $script:AppState.LastReportJsonPath = $repJson
            $ctl.TxtBaseReport.Text = $repJson
            $script:AppState.LastReportDoc = [IO.File]::ReadAllText($repJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
        }
        if (Test-Path -LiteralPath $planPath) {
            $script:AppState.LastPlanDoc = [IO.File]::ReadAllText($planPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        } else {
            $script:AppState.LastPlanDoc = $null
        }

        $rows = if ($script:AppState.LastReportDoc) { @($script:AppState.LastReportDoc.Rows) } else { @() }
        $pItems = if ($script:AppState.LastPlanDoc) { @($script:AppState.LastPlanDoc.Items) } else { @() }
        $script:AppState.AuditRows = Join-HardeningGuiReportPlan -ReportRows $rows -PlanItems $pItems -Strings $script:Strings -Language $script:CurrentLanguage
        Sync-GuiFilterChoice
        Sync-GuiAuditFilter
        Sync-GuiActionButton -Enabled $true
    }
}

function Invoke-NextPendingInspect {
    if ($null -ne $script:AppState.ActiveJob) { return }
    if ($script:AppState.PendingInspectQueue.Count -eq 0) { return }
    $entry = $script:AppState.PendingInspectQueue.Dequeue()
    $resPath = Join-Path $script:SessionDir ("inspect-{0}.json" -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
    $spec = Get-HardeningGuiJobParameter -Action 'InspectImport' -State @{ Path = $entry.Path; Language = $script:CurrentLanguage } -CommonDir $script:CommonDir

    Invoke-GuiChildJob -Label 'Inspect' -JobSpec $spec -AllowCancel:$true -ResultPath $resPath -Context @{ ResPath = $resPath; Entry = $entry } -OnCompleted {
        param($exitCode, $logText, $cancelled, $jobContext)
        $null = $logText
        $resPath = $jobContext.ResPath
        $entry = $jobContext.Entry
        if (-not $cancelled -and $exitCode -eq 0 -and (Test-Path -LiteralPath $resPath)) {
            try {
                $obj = [IO.File]::ReadAllText($resPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
                $entry.Format = if ($obj.Source -and $obj.Source.Format) { "$($obj.Source.Format)" } else { 'Unknown' }
                $entry.RowCount = if ($obj.Source -and $obj.Source.Rows) { @($obj.Source.Rows).Count } else { 0 }
            } catch {
                $entry.Format = Get-GuiText 'ImportFormatError' -FormatArgs @($_.Exception.Message)
            }
        } elseif (-not $cancelled) {
            $entry.Format = Get-GuiText 'ImportFormatError' -FormatArgs @("exit $exitCode")
        }
        $ctl.DgExternalFiles.Items.Refresh()
    }
}

function Add-GuiExternalFile {
    param([string[]]$Paths)
    foreach ($fp in @($Paths)) {
        if ([string]::IsNullOrWhiteSpace($fp) -or -not (Test-Path -LiteralPath $fp -PathType Leaf)) { continue }
        $exists = @($script:AppState.ExternalFiles | Where-Object { $_.Path -ieq $fp }).Count -gt 0
        if ($exists) { continue }
        $entry = [pscustomobject]@{
            Path     = $fp
            Format   = Get-GuiText 'ImportFormatPending'
            RowCount = '-'
        }
        $script:AppState.ExternalFiles.Add($entry)
        $script:AppState.PendingInspectQueue.Enqueue($entry)
    }
    $ctl.DgExternalFiles.ItemsSource = $script:AppState.ExternalFiles
    Invoke-NextPendingInspect
}

# ---------- Initial detection ----------

if ($script:CurrentLanguage -eq 'bg') { $ctl.CmbLanguage.SelectedIndex = 1 } else { $ctl.CmbLanguage.SelectedIndex = 0 }

try {
    $envInfo = Get-HardeningEnvironment
    $script:AppState.EnvInfo = $envInfo
    $script:AppState.TargetOS = Resolve-TargetOsFromEnvironment -Environment $envInfo -Language $script:CurrentLanguage
    $script:AppState.IsServer = ("$($script:AppState.TargetOS)" -like 'Server*')

    $ctl.LblEnvOsValue.Text    = "$($envInfo.Caption) ($($script:AppState.TargetOS))"
    $ctl.LblEnvBuildValue.Text = "$($envInfo.FullBuild)"
    $ctl.LblEnvJoinValue.Text  = "$($envInfo.JoinType)"
    if ($script:AppState.IsServer) {
        $ctl.LblRole.Visibility = 'Visible'
        $ctl.CmbRole.Visibility = 'Visible'
        if ($envInfo.RoleName -eq 'DomainController') { $ctl.CmbRole.SelectedIndex = 1 }
    }
} catch {
    $ctl.LblEnvOsValue.Text = Get-GuiText 'EnvDetectFailed' -FormatArgs @($_.Exception.Message)
}

if (-not $script:IsElevated) {
    $ctl.PnlNotAdminBanner.Visibility = 'Visible'
    $ctl.LblEnvElevValue.Foreground = '#B26A00'
} else {
    $ctl.LblEnvElevValue.Foreground = '#2E7D32'
}

$script:AppState.HasAdModule = [bool](Get-Module -ListAvailable -Name 'ActiveDirectory' -ErrorAction SilentlyContinue)
if (-not $script:AppState.HasAdModule) {
    $ctl.RbTargetAdOu.IsEnabled = $false
    $ctl.TxtAdOu.IsEnabled = $false
    $ctl.BtnResolveOu.IsEnabled = $false
    $ctl.LblAdModuleHint.Visibility = 'Visible'
}

$ctl.DgExternalFiles.ItemsSource = $script:AppState.ExternalFiles
Sync-GuiLanguage
Sync-GuiActionButton -Enabled $true

# ---------- Event handlers ----------

$ctl.CmbLanguage.Add_SelectionChanged({
    if ($ctl.CmbLanguage.SelectedItem -and $ctl.CmbLanguage.SelectedItem.Tag) {
        $newLang = "$($ctl.CmbLanguage.SelectedItem.Tag)"
        if ($newLang -ne $script:CurrentLanguage) {
            $script:CurrentLanguage = $newLang
            Sync-GuiLanguage
        }
    }
})

$ctl.BtnRestartAdmin.Add_Click({
    $exePath = (Get-Process -Id $PID).Path
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', $PSCommandPath, '-Language', $script:CurrentLanguage)
    try {
        Start-Process -FilePath $exePath -ArgumentList $argList -Verb RunAs
        $window.Close()
    } catch {
        Write-GuiLog "[WARN] $($_.Exception.Message)"
    }
})

$ctl.TxtHostList.Add_TextChanged({
    if ($ctl.RbTargetHostList.IsChecked) {
        $parsed = Resolve-HardeningGuiTargetList -Text $ctl.TxtHostList.Text
        $script:AppState.ResolvedRemoteHosts = @($parsed.Hosts)
        Sync-GuiResolvedHostsDisplay
        if ($parsed.Invalid.Count -gt 0) {
            $ctl.LblInvalidHosts.Text = Get-GuiText 'InvalidHostsWarning' -FormatArgs @(($parsed.Invalid -join ', '))
            $ctl.LblInvalidHosts.Visibility = 'Visible'
        } else {
            $ctl.LblInvalidHosts.Visibility = 'Collapsed'
        }
    }
})

$ctl.RbTargetHostList.Add_Checked({
    $parsed = Resolve-HardeningGuiTargetList -Text $ctl.TxtHostList.Text
    $script:AppState.ResolvedRemoteHosts = @($parsed.Hosts)
    Sync-GuiResolvedHostsDisplay
})

$ctl.BtnImportHostFile.Add_Click({
    $dlg = [Microsoft.Win32.OpenFileDialog]::new()
    $dlg.Filter = 'Text files (*.txt)|*.txt|All files (*.*)|*.*'
    if ($dlg.ShowDialog() -eq $true) {
        $ctl.RbTargetHostList.IsChecked = $true
        $ctl.TxtHostList.Text = [IO.File]::ReadAllText($dlg.FileName, [Text.Encoding]::UTF8)
    }
})

$ctl.BtnResolveOu.Add_Click({
    $ou = "$($ctl.TxtAdOu.Text)".Trim()
    if ([string]::IsNullOrWhiteSpace($ou)) { return }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $comps = @(Get-ADComputer -SearchBase $ou -Filter 'Enabled -eq $true' -ErrorAction Stop | ForEach-Object { $_.Name } | Sort-Object -Unique)
        $script:AppState.ResolvedRemoteHosts = $comps
        Sync-GuiResolvedHostsDisplay
        Write-GuiLog (Get-GuiText 'AdOuResolvedCount' -FormatArgs @($comps.Count))
    } catch {
        [System.Windows.MessageBox]::Show((Get-GuiText 'AdOuResolveFailed' -FormatArgs @($_.Exception.Message)), (Get-GuiText 'WindowTitle'), 'OK', 'Error') | Out-Null
    }
})

$ctl.BtnBrowseProfileFile.Add_Click({
    $dlg = [Microsoft.Win32.OpenFileDialog]::new()
    $dlg.Filter = 'PowerShell data (*.psd1)|*.psd1|All files (*.*)|*.*'
    if ($dlg.ShowDialog() -eq $true) {
        $ctl.TxtProfileFile.Text = $dlg.FileName
        Sync-GuiProfilesList
    }
})
$ctl.BtnClearProfileFile.Add_Click({
    $ctl.TxtProfileFile.Text = ''
    Sync-GuiProfilesList
})

$ctl.BtnBrowseExceptionFile.Add_Click({
    $dlg = [Microsoft.Win32.OpenFileDialog]::new()
    $dlg.Filter = 'CSV files (*.csv)|*.csv|All files (*.*)|*.*'
    if ($dlg.ShowDialog() -eq $true) { $ctl.TxtExceptionFile.Text = $dlg.FileName }
})
$ctl.BtnClearExceptionFile.Add_Click({ $ctl.TxtExceptionFile.Text = '' })

# Audit & Review buttons
$ctl.BtnRunAudit.Add_Click({ Invoke-GuiLocalAudit })

$ctl.BtnSelectAll.Add_Click({
    foreach ($r in @($script:AppState.AuditRows)) { if ($r.IsSelectable) { $r.Selected = $true } }
    $ctl.DgAuditRows.Items.Refresh()
    Sync-GuiAuditSummary
})
$ctl.BtnSelectNone.Add_Click({
    foreach ($r in @($script:AppState.AuditRows)) { if ($r.IsSelectable) { $r.Selected = $false } }
    $ctl.DgAuditRows.Items.Refresh()
    Sync-GuiAuditSummary
})
$ctl.BtnSelectLowRisk.Add_Click({
    foreach ($r in @($script:AppState.AuditRows)) {
        if ($r.IsSelectable) { $r.Selected = ($r.Risk -eq 'Low') }
    }
    $ctl.DgAuditRows.Items.Refresh()
    Sync-GuiAuditSummary
})

$ctl.CmbFilterState.Add_SelectionChanged({ Sync-GuiAuditFilter })
$ctl.CmbFilterCat.Add_SelectionChanged({ Sync-GuiAuditFilter })
$ctl.CmbFilterSet.Add_SelectionChanged({ Sync-GuiAuditFilter })
$ctl.CmbFilterRisk.Add_SelectionChanged({ Sync-GuiAuditFilter })
$ctl.TxtFilterSearch.Add_TextChanged({ Sync-GuiAuditFilter })
$ctl.DgAuditRows.Add_CurrentCellChanged({ Sync-GuiAuditSummary })

$ctl.BtnPreviewWhatIf.Add_Click({
    if ($null -eq $script:AppState.LastPlanDoc) { return }
    $selKeys = @($script:AppState.AuditRows | Where-Object { $_.IsSelectable -and $_.Selected } | ForEach-Object { $_.PlanKey })
    if ($selKeys.Count -eq 0) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'AuditNoPlanItems'), (Get-GuiText 'WindowTitle'), 'OK', 'Information') | Out-Null
        return
    }
    $selPlanPath = Join-Path $script:SessionDir 'plan-selected.json'
    $filteredPlan = Select-HardeningGuiPlan -Plan $script:AppState.LastPlanDoc -SelectedKey $selKeys -OutPath $selPlanPath

    try {
        [void](Test-ApplyPlanElevationRequirement -Items @($filteredPlan.Items) -IsAdmin:$script:IsElevated -WhatIfMode:$true -Language $script:CurrentLanguage)
    } catch {
        [System.Windows.MessageBox]::Show($_.Exception.Message, (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }

    $st = @{ ApplyPlan = $selPlanPath; Language = $script:CurrentLanguage }
    $ex = "$($ctl.TxtExceptionFile.Text)".Trim()
    if (-not [string]::IsNullOrWhiteSpace($ex)) { $st['ExceptionFile'] = $ex }
    $spec = Get-HardeningGuiJobParameter -Action 'ApplyPreview' -State $st -CommonDir $script:CommonDir
    Invoke-GuiChildJob -Label (Get-GuiText 'BtnPreviewWhatIf') -JobSpec $spec -AllowCancel:$true
})

$ctl.BtnApplySelected.Add_Click({
    if (-not $script:IsElevated) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'AuditAdminRequiredApply'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    if ($null -eq $script:AppState.LastPlanDoc) { return }
    $selKeys = @($script:AppState.AuditRows | Where-Object { $_.IsSelectable -and $_.Selected } | ForEach-Object { $_.PlanKey })
    if ($selKeys.Count -eq 0) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'AuditNoPlanItems'), (Get-GuiText 'WindowTitle'), 'OK', 'Information') | Out-Null
        return
    }
    $selPlanPath = Join-Path $script:SessionDir 'plan-selected.json'
    $filteredPlan = Select-HardeningGuiPlan -Plan $script:AppState.LastPlanDoc -SelectedKey $selKeys -OutPath $selPlanPath
    $items = @($filteredPlan.Items)
    $highCnt = @($items | Where-Object { $_.Risk -eq 'High' }).Count
    $medCnt  = @($items | Where-Object { $_.Risk -eq 'Medium' }).Count
    $lowCnt  = @($items | Where-Object { $_.Risk -eq 'Low' }).Count
    $engParts = @($items | Group-Object Engine | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '

    $body = Get-GuiText 'ConfirmApplyBody' -FormatArgs @($items.Count, $highCnt, $medCnt, $lowCnt, $engParts)
    # Default button is No
    $confirm = [System.Windows.MessageBox]::Show($body, (Get-GuiText 'ConfirmApplyTitle'), 'YesNo', 'Warning', 'No')
    if ($confirm -ne [System.Windows.MessageBoxResult]::Yes) { return }

    $st = @{ ApplyPlan = $selPlanPath; Language = $script:CurrentLanguage }
    $ex = "$($ctl.TxtExceptionFile.Text)".Trim()
    if (-not [string]::IsNullOrWhiteSpace($ex)) { $st['ExceptionFile'] = $ex }
    $spec = Get-HardeningGuiJobParameter -Action 'Apply' -State $st -CommonDir $script:CommonDir

    Invoke-GuiChildJob -Label (Get-GuiText 'BtnApplySelected') -JobSpec $spec -AllowCancel:$false -OnCompleted {
        param($exitCode, $logText, $cancelled)
        $null = $cancelled
        $rbLines = @(Get-HardeningGuiRollbackCommandLine -LogText $logText)
        if ($rbLines.Count -gt 0) {
            $ctl.TxtRollbackCmd.Text = ($rbLines -join "`r`n")
            $ctl.PnlRollbackCmd.Visibility = 'Visible'
        }
        Sync-GuiBackupsList
        if ($exitCode -eq 0) {
            Write-GuiLog (Get-GuiText 'AuditRefreshingAfterApply')
            Invoke-GuiLocalAudit
        }
    }
})

# Reports buttons
$ctl.BtnOpenHtml.Add_Click({
    if ($script:AppState.LastReportHtmlPath -and (Test-Path -LiteralPath $script:AppState.LastReportHtmlPath)) {
        Start-Process -FilePath $script:AppState.LastReportHtmlPath
    }
})
$ctl.BtnOpenFolder.Add_Click({
    if ($script:AppState.LastReportDir -and (Test-Path -LiteralPath $script:AppState.LastReportDir)) {
        Start-Process -FilePath 'explorer.exe' -ArgumentList $script:AppState.LastReportDir
    }
})
$ctl.BtnSaveReportsTo.Add_Click({
    if ([string]::IsNullOrWhiteSpace($script:AppState.LastReportJsonPath) -or -not (Test-Path -LiteralPath $script:AppState.LastReportJsonPath)) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'ExportNeedReport'), (Get-GuiText 'WindowTitle'), 'OK', 'Information') | Out-Null
        return
    }
    $fbd = [System.Windows.Forms.FolderBrowserDialog]::new()
    $fbd.Description = Get-GuiText 'SaveReportsFolderLabel'
    if ($fbd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $chosenDir = $fbd.SelectedPath

    # Small format picker dialog
    $fmtWin = [System.Windows.Window]::new()
    $fmtWin.Title = Get-GuiText 'SaveReportsTitle'
    $fmtWin.Width = 340
    $fmtWin.Height = 190
    $fmtWin.WindowStartupLocation = 'CenterOwner'
    $fmtWin.Owner = $window
    $fmtWin.ResizeMode = 'NoResize'
    $sp = [System.Windows.Controls.StackPanel]::new()
    $sp.Margin = [System.Windows.Thickness]::new(14)
    $lbl = [System.Windows.Controls.TextBlock]::new()
    $lbl.Text = Get-GuiText 'SaveReportsFormatLabel'
    $lbl.FontWeight = 'SemiBold'
    $lbl.Margin = [System.Windows.Thickness]::new(0, 0, 0, 8)
    $cbHtml = [System.Windows.Controls.CheckBox]::new(); $cbHtml.Content = 'HTML'; $cbHtml.IsChecked = $true; $cbHtml.Margin = [System.Windows.Thickness]::new(0, 0, 0, 4)
    $cbJson = [System.Windows.Controls.CheckBox]::new(); $cbJson.Content = 'JSON'; $cbJson.IsChecked = $true; $cbJson.Margin = [System.Windows.Thickness]::new(0, 0, 0, 4)
    $cbCklb = [System.Windows.Controls.CheckBox]::new(); $cbCklb.Content = 'STIG Viewer (.cklb)'; $cbCklb.IsChecked = $true; $cbCklb.Margin = [System.Windows.Thickness]::new(0, 0, 0, 12)
    $btnRow = [System.Windows.Controls.StackPanel]::new(); $btnRow.Orientation = 'Horizontal'; $btnRow.HorizontalAlignment = 'Right'
    $btnOk = [System.Windows.Controls.Button]::new(); $btnOk.Content = Get-GuiText 'BtnSave'; $btnOk.MinWidth = 80; $btnOk.Margin = [System.Windows.Thickness]::new(0, 0, 8, 0)
    $btnNo = [System.Windows.Controls.Button]::new(); $btnNo.Content = Get-GuiText 'BtnCancelDialog'; $btnNo.MinWidth = 80
    $btnOk.Add_Click({ $fmtWin.DialogResult = $true; $fmtWin.Close() })
    $btnNo.Add_Click({ $fmtWin.DialogResult = $false; $fmtWin.Close() })
    [void]$btnRow.Children.Add($btnOk); [void]$btnRow.Children.Add($btnNo)
    [void]$sp.Children.Add($lbl); [void]$sp.Children.Add($cbHtml); [void]$sp.Children.Add($cbJson); [void]$sp.Children.Add($cbCklb); [void]$sp.Children.Add($btnRow)
    $fmtWin.Content = $sp
    if ($fmtWin.ShowDialog() -ne $true) { return }

    $fmts = [System.Collections.Generic.List[string]]::new()
    if ($cbHtml.IsChecked) { $fmts.Add('Html') }
    if ($cbJson.IsChecked) { $fmts.Add('Json') }
    if ($cbCklb.IsChecked) { $fmts.Add('Cklb') }
    if ($fmts.Count -eq 0) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'ExportNeedFormat'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    $spec = Get-HardeningGuiJobParameter -Action 'Export' -State @{
        InputReport = $script:AppState.LastReportJsonPath
        OutDir      = $chosenDir
        Format      = @($fmts)
        Language    = $script:CurrentLanguage
    } -CommonDir $script:CommonDir
    Invoke-GuiChildJob -Label (Get-GuiText 'BtnSaveReportsTo') -JobSpec $spec -AllowCancel:$true
})

# Rollback tab
$ctl.BtnBrowseBackupRoot.Add_Click({
    $fbd = [System.Windows.Forms.FolderBrowserDialog]::new()
    if ($fbd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $ctl.TxtExtraBackupRoot.Text = $fbd.SelectedPath
        Sync-GuiBackupsList
    }
})
$ctl.BtnRefreshBackups.Add_Click({ Sync-GuiBackupsList })
$ctl.BtnRollbackSelected.Add_Click({
    if (-not $script:IsElevated) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'AuditAdminRequiredApply'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    $sel = $ctl.DgBackups.SelectedItem
    if ($null -eq $sel) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'RollbackNoSelection'), (Get-GuiText 'WindowTitle'), 'OK', 'Information') | Out-Null
        return
    }
    if (-not $sel.IsValid) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'RollbackInvalidSelected'), (Get-GuiText 'WindowTitle'), 'OK', 'Error') | Out-Null
        return
    }
    $body = Get-GuiText 'ConfirmRollbackBody' -FormatArgs @($sel.Engine, $sel.TimestampText, $sel.Path)
    $confirm = [System.Windows.MessageBox]::Show($body, (Get-GuiText 'ConfirmRollbackTitle'), 'YesNo', 'Warning', 'No')
    if ($confirm -ne [System.Windows.MessageBoxResult]::Yes) { return }

    $spec = Get-HardeningGuiJobParameter -Action 'Rollback' -State @{
        BackupEngine = $sel.Engine
        BackupPath   = $sel.Path
        Language     = $script:CurrentLanguage
    } -CommonDir $script:CommonDir

    Invoke-GuiChildJob -Label (Get-GuiText 'BtnRollbackSelected') -JobSpec $spec -AllowCancel:$false -OnCompleted {
        param($exitCode, $logText, $cancelled)
        $null = $cancelled
        if ($exitCode -eq 0 -and $logText -notmatch 'Rollback INCOMPLETE') {
            [System.Windows.MessageBox]::Show((Get-GuiText 'RollbackSucceededMsg'), (Get-GuiText 'WindowTitle'), 'OK', 'Information') | Out-Null
        } else {
            [System.Windows.MessageBox]::Show((Get-GuiText 'RollbackIncompleteMsg'), (Get-GuiText 'WindowTitle'), 'OK', 'Error') | Out-Null
        }
    }
})

# Remote tab
$ctl.BtnRunRemoteAudit.Add_Click({
    $hosts = @($script:AppState.ResolvedRemoteHosts)
    if ($hosts.Count -eq 0) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'RemoteNoHosts'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    $throttle = 8
    [void][int]::TryParse("$($ctl.TxtThrottleLimit.Text)".Trim(), [ref]$throttle)
    if ($throttle -lt 1) { $throttle = 8 }

    $remDir = Join-Path $script:SessionDir ('remote-{0}' -f (Get-Date -Format 'HHmmss'))
    $st = Get-GuiCurrentSettingsState
    $st['ComputerName'] = $hosts
    $st['ReportDir'] = $remDir
    $st['ThrottleLimit'] = $throttle

    try {
        $spec = Get-HardeningGuiJobParameter -Action 'RemoteAudit' -State $st -CommonDir $script:CommonDir
    } catch {
        [System.Windows.MessageBox]::Show($_.Exception.Message, (Get-GuiText 'WindowTitle'), 'OK', 'Error') | Out-Null
        return
    }

    Invoke-GuiChildJob -Label (Get-GuiText 'BtnRunRemoteAudit') -JobSpec $spec -AllowCancel:$true -Context @{ RemDir = $remDir; Hosts = $hosts } -OnCompleted {
        param($exitCode, $logText, $cancelled, $jobContext)
        $null = $exitCode; $null = $logText
        if ($cancelled) { return }
        $remDir = $jobContext.RemDir
        $hosts = @($jobContext.Hosts)
        $script:AppState.LastRemoteReportDir = $remDir
        $rollJson = Join-Path $remDir 'rollup-report.json'
        $rollHtml = Join-Path $remDir 'rollup-report.html'
        $script:AppState.LastRollupHtmlPath = if (Test-Path -LiteralPath $rollHtml) { $rollHtml } else { $null }
        $rollDoc = if (Test-Path -LiteralPath $rollJson) {
            [IO.File]::ReadAllText($rollJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
        } else { $null }
        $ctl.DgRemoteHosts.ItemsSource = ConvertTo-HardeningGuiRemoteRow -RollupDocument $rollDoc -ExpectedHosts $hosts -Strings $script:Strings -Language $script:CurrentLanguage
        Sync-GuiActionButton -Enabled $true
    }
})
$ctl.BtnOpenRollupHtml.Add_Click({
    if ($script:AppState.LastRollupHtmlPath -and (Test-Path -LiteralPath $script:AppState.LastRollupHtmlPath)) {
        Start-Process -FilePath $script:AppState.LastRollupHtmlPath
    }
})

# Import / Compare / Merge tab
$ctl.BtnPickBaseReport.Add_Click({
    $dlg = [Microsoft.Win32.OpenFileDialog]::new()
    $dlg.Filter = 'JSON reports (*.json)|*.json|All files (*.*)|*.*'
    if ($dlg.ShowDialog() -eq $true) {
        $ctl.TxtBaseReport.Text = $dlg.FileName
    }
})
$ctl.BtnPickExternalFiles.Add_Click({
    $dlg = [Microsoft.Win32.OpenFileDialog]::new()
    $dlg.Multiselect = $true
    $dlg.Filter = 'Scan results (*.xml;*.ckl;*.cklb;*.json)|*.xml;*.ckl;*.cklb;*.json|All files (*.*)|*.*'
    if ($dlg.ShowDialog() -eq $true) {
        Add-GuiExternalFile -Paths @($dlg.FileNames)
    }
})
$ctl.BtnClearExternalFiles.Add_Click({
    $script:AppState.ExternalFiles.Clear()
    $script:AppState.PendingInspectQueue.Clear()
    $script:AppState.LastComparison = $null
    $script:AppState.LastConflicts = @()
    Sync-GuiComparisonView
})
$ctl.BrdDropZone.Add_DragOver({
    param($src, $e)
    $null = $src
    if ($e.Data.GetDataPresent([System.Windows.DataFormats]::FileDrop)) {
        $e.Effects = [System.Windows.DragDropEffects]::Copy
    } else {
        $e.Effects = [System.Windows.DragDropEffects]::None
    }
    $e.Handled = $true
})
$ctl.BrdDropZone.Add_Drop({
    param($src, $e)
    $null = $src
    if ($e.Data.GetDataPresent([System.Windows.DataFormats]::FileDrop)) {
        $files = @($e.Data.GetData([System.Windows.DataFormats]::FileDrop))
        Add-GuiExternalFile -Paths $files
    }
    $e.Handled = $true
})

$ctl.BtnCompare.Add_Click({
    $baseRep = "$($ctl.TxtBaseReport.Text)".Trim()
    if ([string]::IsNullOrWhiteSpace($baseRep) -or -not (Test-Path -LiteralPath $baseRep -PathType Leaf)) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'ImportNeedCurrentReport'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    if ($script:AppState.ExternalFiles.Count -eq 0) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'ImportNeedExternalFile'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    $cmpFile = $script:AppState.ExternalFiles[0].Path
    if ($script:AppState.ExternalFiles.Count -gt 1) {
        Write-GuiLog (Get-GuiText 'ImportCompareOneOnly' -FormatArgs @($cmpFile))
    }
    $cmpDir = Join-Path $script:SessionDir ('compare-{0}' -f (Get-Date -Format 'HHmmss'))
    $spec = Get-HardeningGuiJobParameter -Action 'Compare' -State @{
        InputReport = $baseRep
        CompareWith = $cmpFile
        OutDir      = $cmpDir
        Format      = @('Html', 'Json', 'Cklb')
        Language    = $script:CurrentLanguage
    } -CommonDir $script:CommonDir

    Invoke-GuiChildJob -Label (Get-GuiText 'BtnCompare') -JobSpec $spec -AllowCancel:$true -Context @{ CmpDir = $cmpDir } -OnCompleted {
        param($exitCode, $logText, $cancelled, $jobContext)
        $null = $logText
        if ($cancelled -or $exitCode -ne 0) { return }
        $cmpDir = $jobContext.CmpDir
        $repJson = Join-Path $cmpDir 'hardening-report.json'
        $repHtml = Join-Path $cmpDir 'hardening-report.html'
        $script:AppState.LastReportDir = $cmpDir
        $script:AppState.LastReportHtmlPath = if (Test-Path -LiteralPath $repHtml) { $repHtml } else { $null }
        if (Test-Path -LiteralPath $repJson) {
            $doc = [IO.File]::ReadAllText($repJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $script:AppState.LastComparison = if ($doc.PSObject.Properties.Name -contains 'Comparison') { $doc.Comparison } else { $null }
            Sync-GuiComparisonView
        }
        Sync-GuiActionButton -Enabled $true
    }
})

$ctl.BtnMerge.Add_Click({
    $baseRep = "$($ctl.TxtBaseReport.Text)".Trim()
    if ([string]::IsNullOrWhiteSpace($baseRep) -or -not (Test-Path -LiteralPath $baseRep -PathType Leaf)) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'ImportNeedCurrentReport'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    if ($script:AppState.ExternalFiles.Count -eq 0) {
        [System.Windows.MessageBox]::Show((Get-GuiText 'ImportNeedExternalFile'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    $extPaths = @($script:AppState.ExternalFiles | ForEach-Object { $_.Path })
    $mrgDir = Join-Path $script:SessionDir ('merge-{0}' -f (Get-Date -Format 'HHmmss'))
    $spec = Get-HardeningGuiJobParameter -Action 'Merge' -State @{
        InputReport   = $baseRep
        MergeExternal = $extPaths
        OutDir        = $mrgDir
        Format        = @('Html', 'Json', 'Cklb')
        Language      = $script:CurrentLanguage
    } -CommonDir $script:CommonDir

    Invoke-GuiChildJob -Label (Get-GuiText 'BtnMerge') -JobSpec $spec -AllowCancel:$true -Context @{ MrgDir = $mrgDir } -OnCompleted {
        param($exitCode, $logText, $cancelled, $jobContext)
        $null = $logText
        if ($cancelled -or $exitCode -ne 0) { return }
        $mrgDir = $jobContext.MrgDir
        $repJson = Join-Path $mrgDir 'hardening-report.json'
        $repHtml = Join-Path $mrgDir 'hardening-report.html'
        $script:AppState.LastReportDir = $mrgDir
        $script:AppState.LastReportHtmlPath = if (Test-Path -LiteralPath $repHtml) { $repHtml } else { $null }
        if (Test-Path -LiteralPath $repJson) {
            $doc = [IO.File]::ReadAllText($repJson, [Text.Encoding]::UTF8) | ConvertFrom-Json
            $script:AppState.LastConflicts = if ($doc.PSObject.Properties.Name -contains 'Conflicts') { @($doc.Conflicts) } else { @() }
            Sync-GuiComparisonView
        }
        Sync-GuiActionButton -Enabled $true
    }
})

# Log & Cancel
$ctl.BtnClearLog.Add_Click({ $ctl.TxtLog.Clear() })
$ctl.BtnCancelJob.Add_Click({
    $job = $script:AppState.ActiveJob
    if ($null -ne $job -and $job.AllowCancel) {
        $job.Cancelled = $true
        try {
            if (-not $job.Process.HasExited) { $job.Process.Kill() }
        } catch {
            $null = $_
        }
    }
})

$window.Add_Closing({
    param($closingSender, $closingArgs)
    $null = $closingSender
    $job = $script:AppState.ActiveJob
    if ($null -ne $job -and -not $job.AllowCancel -and -not $job.Process.HasExited) {
        # Apply/Rollback must not lose its stdout pipe half-way through a change.
        $closingArgs.Cancel = $true
        [System.Windows.MessageBox]::Show((Get-GuiText 'JobBlocksClose'), (Get-GuiText 'WindowTitle'), 'OK', 'Warning') | Out-Null
        return
    }
    if ($null -ne $job -and $job.AllowCancel) {
        try {
            if (-not $job.Process.HasExited) { $job.Process.Kill() }
        } catch {
            $null = $_
        }
    }
})

[void]$window.ShowDialog()
