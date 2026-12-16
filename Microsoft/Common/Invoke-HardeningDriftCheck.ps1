<#
.SYNOPSIS
  Read-only scheduled drift detection for Windows STIG hardening with Windows Event Log output.
.DESCRIPTION
  Runs the OS Run-Hardening.ps1 wrapper in Audit mode for the selected engines (Registry, Policy,
  Modular), compares the current rule states against the previous snapshot stored in
  <StateDir>\drift-state.json, and writes structured English events to the Windows Event Log
  (Event IDs 4100-4104). Also registers/unregisters the \Hardening\DriftCheck scheduled task.
.EXAMPLE
  .\Invoke-HardeningDriftCheck.ps1 -NoEventLog -Engine Registry
  .\Invoke-HardeningDriftCheck.ps1 -Profile Recommended -Language bg
  .\Invoke-HardeningDriftCheck.ps1 -Register -Profile Recommended -Time 03:00
  .\Invoke-HardeningDriftCheck.ps1 -Register -EveryHours 6 -WhatIf
  .\Invoke-HardeningDriftCheck.ps1 -Unregister
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Windows10', 'Windows11', 'Server2016', 'Server2019', 'Server2022', 'Server2025')]
    [string]$TargetOS,
    [Alias('Profile')]
    [string]$HardeningProfile,
    [string]$ProfileFile,
    [string[]]$Baseline,
    [string]$ExceptionFile,
    # no [ValidateSet] here: the scheduled task (powershell.exe -File) passes 'Registry,Policy' as one
    # string, so values are split and validated by Resolve-HardeningDriftEngineList instead
    [string[]]$Engine = @('Registry', 'Policy', 'Modular'),
    [string]$StateDir,
    [string]$EventSource = 'Hardening',
    [string]$LogName = 'Application',
    [int]$MaxRuleEvents = 50,
    [switch]$ReportAllDiff,
    [switch]$NoEventLog,
    [ValidateSet('en', 'bg')]
    [string]$Language = 'en',
    [switch]$Register,
    [switch]$Unregister,
    [string]$Time = '03:00',
    [int]$EveryHours,
    [switch]$PassThru
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Get-SystemEnvironment.ps1')

# ---------- pure & mockable helpers (unit-testable; dot-source guard below) ----------

$script:DriftTaskPath = '\Hardening\'
$script:DriftTaskName = 'DriftCheck'
$script:DriftStateSchemaVersion = 1

function Test-HardeningDriftElevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($id)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Resolve-HardeningDriftPath {
    param([Parameter(Mandatory)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    if ([IO.Path]::IsPathRooted($Path)) {
        return [IO.Path]::GetFullPath($Path)
    }
    $base = $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath
    return [IO.Path]::GetFullPath((Join-Path $base $Path))
}

function Get-HardeningDriftDefaultStateDir {
    $progData = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
    return (Join-Path $progData 'Hardening\Drift')
}

function ConvertTo-HardeningDriftList {
    <#
      powershell.exe -File (how the scheduled task runs this script) does not split 'A,B' into an array:
      the script receives one string. Split every value on commas, trim, drop empties and duplicates.
    #>
    param([string[]]$Value)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Value)) {
        foreach ($part in ("$v" -split ',')) {
            $p = $part.Trim().Trim('"').Trim("'").Trim()
            if (-not [string]::IsNullOrWhiteSpace($p) -and $seen.Add($p)) { $out.Add($p) }
        }
    }
    return @($out)
}

function Resolve-HardeningDriftEngineList {
    param(
        [string[]]$Engine,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $valid = @('Registry', 'Policy', 'Modular')
    $list = @(ConvertTo-HardeningDriftList -Value $Engine)
    if ($list.Count -eq 0) { return $valid }
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($e in $list) {
        $match = @($valid | Where-Object { $_ -ieq $e })
        if ($match.Count -eq 0) {
            $errMsg = if ($Language -eq 'bg') {
                "Невалиден двигател '$e' за -Engine. Допустими: Registry, Policy, Modular."
            } else {
                "Invalid -Engine value '$e'. Allowed: Registry, Policy, Modular."
            }
            throw $errMsg
        }
        if (-not $out.Contains($match[0])) { $out.Add($match[0]) }
    }
    return @($out)
}

function Get-DriftCheckParameterError {
    param(
        [bool]$Register = $false,
        [bool]$Unregister = $false,
        [bool]$HasTime = $false,
        [string]$Time = '03:00',
        [bool]$HasEveryHours = $false,
        [int]$EveryHours = 0,
        [int]$MaxRuleEvents = 50,
        [string]$EventSource = 'Hardening',
        [string]$LogName = 'Application',
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    if ($Register -and $Unregister) {
        if ($bg) { return '-Register и -Unregister не могат да се използват заедно.' }
        return '-Register and -Unregister cannot be used together.'
    }
    if ($HasEveryHours -and $HasTime) {
        if ($bg) { return 'Използвайте -Time или -EveryHours, не и двете заедно.' }
        return 'Specify either -Time or -EveryHours, not both.'
    }
    if ($HasEveryHours -and $EveryHours -lt 1) {
        if ($bg) { return '-EveryHours трябва да е поне 1.' }
        return '-EveryHours must be at least 1.'
    }
    if (-not $HasEveryHours) {
        if ([string]::IsNullOrWhiteSpace($Time) -or $Time -notmatch '^(?<h>\d{1,2}):(?<m>\d{2})$') {
            if ($bg) { return "Невалиден формат за -Time '$Time'. Използвайте HH:mm (напр. 03:00)." }
            return "Invalid -Time value '$Time'. Use 24-hour HH:mm format (for example 03:00)."
        }
        $hh = [int]$Matches['h']
        $mm = [int]$Matches['m']
        if ($hh -lt 0 -or $hh -gt 23 -or $mm -lt 0 -or $mm -gt 59) {
            if ($bg) { return "Невалиден час за -Time '$Time'. Допустими стойности: 00:00 до 23:59." }
            return "Invalid -Time value '$Time'. Valid range is 00:00 to 23:59."
        }
    }
    if ($MaxRuleEvents -lt 1) {
        if ($bg) { return '-MaxRuleEvents трябва да е поне 1.' }
        return '-MaxRuleEvents must be at least 1.'
    }
    if ([string]::IsNullOrWhiteSpace($EventSource)) {
        if ($bg) { return '-EventSource не може да бъде празен.' }
        return '-EventSource cannot be empty.'
    }
    if ([string]::IsNullOrWhiteSpace($LogName)) {
        if ($bg) { return '-LogName не може да бъде празен.' }
        return '-LogName cannot be empty.'
    }
    return $null
}

function Get-HardeningDriftRuleKey {
    param([Parameter(Mandatory)]$Row)
    $eng = if ($Row.PSObject.Properties.Name -contains 'Engine' -and $null -ne $Row.Engine) { "$($Row.Engine)".Trim() } else { '' }
    $set = if ($Row.PSObject.Properties.Name -contains 'Set' -and $null -ne $Row.Set) { "$($Row.Set)".Trim() } else { 'OS' }
    $id  = if ($Row.PSObject.Properties.Name -contains 'Id' -and $null -ne $Row.Id) { "$($Row.Id)".Trim() } else { '' }
    $stg = if ($Row.PSObject.Properties.Name -contains 'Setting' -and $null -ne $Row.Setting) { "$($Row.Setting)".Trim() } else { '' }
    return ('{0}|{1}|{2}|{3}' -f $eng, $set, $id, $stg)
}

function ConvertTo-HardeningDriftStateDocument {
    param(
        [object[]]$Rows,
        [string]$Machine = $env:COMPUTERNAME,
        [string]$TargetOS = '',
        [string]$ProfileName = '',
        [string[]]$Engines = @(),
        [datetime]$GeneratedAt = (Get-Date)
    )
    $rules = [ordered]@{}
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $key = Get-HardeningDriftRuleKey -Row $r
        $eng = if ($r.PSObject.Properties.Name -contains 'Engine' -and $null -ne $r.Engine) { "$($r.Engine)".Trim() } else { '' }
        $set = if ($r.PSObject.Properties.Name -contains 'Set' -and $null -ne $r.Set) { "$($r.Set)".Trim() } else { 'OS' }
        $id  = if ($r.PSObject.Properties.Name -contains 'Id' -and $null -ne $r.Id) { "$($r.Id)".Trim() } else { '' }
        $stigId = if ($r.PSObject.Properties.Name -contains 'StigId' -and $null -ne $r.StigId) { "$($r.StigId)".Trim() } else { '' }
        $sev = if ($r.PSObject.Properties.Name -contains 'Severity' -and $null -ne $r.Severity) { "$($r.Severity)".Trim().ToUpperInvariant() } else { '' }
        $st  = if ($r.PSObject.Properties.Name -contains 'State' -and $null -ne $r.State) { "$($r.State)".Trim().ToUpperInvariant() } else { '' }
        $stg = if ($r.PSObject.Properties.Name -contains 'Setting' -and $null -ne $r.Setting) { "$($r.Setting)".Trim() } else { '' }
        $cur = if ($r.PSObject.Properties.Name -contains 'Current' -and $null -ne $r.Current) { "$($r.Current)" } else { '' }
        $wan = if ($r.PSObject.Properties.Name -contains 'Wanted' -and $null -ne $r.Wanted) { "$($r.Wanted)" } else { '' }

        $rules[$key] = [pscustomobject]@{
            Engine   = $eng
            Set      = $set
            Id       = $id
            StigId   = $stigId
            Severity = $sev
            State    = $st
            Setting  = $stg
            Current  = $cur
            Wanted   = $wan
        }
    }

    return [pscustomobject]@{
        SchemaVersion = $script:DriftStateSchemaVersion
        GeneratedAt   = $GeneratedAt.ToString('o')
        Machine       = $Machine
        TargetOS      = $TargetOS
        Profile       = $ProfileName
        Engines       = @($Engines)
        Rules         = $rules
    }
}

function ConvertTo-DriftRuleLookup {
    param($StateOrRules)
    $map = [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $StateOrRules) { return $map }

    $raw = if ($StateOrRules -isnot [System.Collections.IDictionary] -and $StateOrRules.PSObject.Properties.Name -contains 'Rules') {
        $StateOrRules.Rules
    } elseif ($StateOrRules -is [System.Collections.IDictionary] -and $StateOrRules.Contains('Rules') -and $StateOrRules.Contains('SchemaVersion')) {
        $StateOrRules['Rules']
    } else {
        $StateOrRules
    }

    if ($null -eq $raw) { return $map }

    if ($raw -is [System.Collections.IDictionary]) {
        foreach ($k in $raw.Keys) {
            $map["$k"] = $raw[$k]
        }
    } else {
        foreach ($p in $raw.PSObject.Properties) {
            if ($p.MemberType -eq 'NoteProperty') {
                $map[$p.Name] = $p.Value
            }
        }
    }
    return $map
}

function Get-HardeningDriftDocumentField {
    param($Document, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Document -or $Document -is [System.Collections.IDictionary]) { return $null }
    if ($Document.PSObject.Properties.Name -contains $Name) { return $Document.$Name }
    return $null
}

function Compare-HardeningDriftState {
    param(
        $Previous,
        [Parameter(Mandatory)]$Current,
        [switch]$ReportAllDiff
    )
    $isFirstRun = ($null -eq $Previous)
    $prevMap = if ($isFirstRun) { [hashtable]::new([System.StringComparer]::OrdinalIgnoreCase) } else { ConvertTo-DriftRuleLookup -StateOrRules $Previous }
    $currMap = ConvertTo-DriftRuleLookup -StateOrRules $Current

    # A different TargetOS or profile is a different rule set, not drift: start over from this run.
    $scopeChanged = $false
    $scopeReasons = [System.Collections.Generic.List[string]]::new()
    if (-not $isFirstRun) {
        foreach ($field in @('TargetOS', 'Profile')) {
            $pv = Get-HardeningDriftDocumentField -Document $Previous -Name $field
            $cv = Get-HardeningDriftDocumentField -Document $Current -Name $field
            if ($null -ne $pv -and $null -ne $cv -and "$pv".Trim() -ine "$cv".Trim()) {
                $scopeChanged = $true
                $pvTxt = if ([string]::IsNullOrWhiteSpace("$pv")) { 'Default' } else { "$pv" }
                $cvTxt = if ([string]::IsNullOrWhiteSpace("$cv")) { 'Default' } else { "$cv" }
                $scopeReasons.Add("$field $pvTxt -> $cvTxt")
            }
        }
    }
    # Engine|Set pairs the previous run covered. A rule of a pair it never saw (an engine skipped last
    # time, e.g. Policy without elevation, or a baseline that just became applicable) is a new starting
    # point, not drift. A new rule inside a covered pair (STIG update, expired waiver) still is drift.
    $prevScopes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pv in $prevMap.Values) {
        if ($null -eq $pv) { continue }
        $pe = if ($pv.PSObject.Properties.Name -contains 'Engine') { "$($pv.Engine)".Trim() } else { '' }
        $ps = if ($pv.PSObject.Properties.Name -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($pv.Set)")) { "$($pv.Set)".Trim() } else { 'OS' }
        $null = $prevScopes.Add("$pe|$ps")
    }
    $newScopeCount = 0

    $newDrift = [System.Collections.Generic.List[object]]::new()
    $resolved = [System.Collections.Generic.List[object]]::new()
    $stillDrifted = [System.Collections.Generic.List[object]]::new()
    $allDiff = [System.Collections.Generic.List[object]]::new()

    $totalCount = 0
    $okCount = 0
    $diffCount = 0
    $exceptedCount = 0
    $naCount = 0
    $otherCount = 0

    $sortedKeys = @($currMap.Keys | Sort-Object)
    foreach ($key in $sortedKeys) {
        $c = $currMap[$key]
        if ($null -eq $c) { continue }
        $totalCount++

        $currState = if ($c.PSObject.Properties.Name -contains 'State' -and $null -ne $c.State) { "$($c.State)".Trim().ToUpperInvariant() } else { '' }
        $currNonCompliant = $currState -in @('DIFF', 'FAILED')

        if ($currState -in @('OK', 'APPLIED')) { $okCount++ }
        elseif ($currNonCompliant) { $diffCount++ }
        elseif ($currState -eq 'EXCEPTION') { $exceptedCount++ }
        elseif ($currState -eq 'NOT_APPLICABLE') { $naCount++ }
        else { $otherCount++ }

        $hasPrev = (-not $isFirstRun) -and $prevMap.ContainsKey($key)
        $prevState = if ($hasPrev -and $null -ne $prevMap[$key] -and $prevMap[$key].PSObject.Properties.Name -contains 'State') {
            "$($prevMap[$key].State)".Trim().ToUpperInvariant()
        } else {
            'NONE'
        }

        $item = [pscustomobject]@{
            Key           = $key
            Engine        = if ($c.PSObject.Properties.Name -contains 'Engine') { "$($c.Engine)" } else { '' }
            Set           = if ($c.PSObject.Properties.Name -contains 'Set') { "$($c.Set)" } else { 'OS' }
            Id            = if ($c.PSObject.Properties.Name -contains 'Id') { "$($c.Id)" } else { '' }
            StigId        = if ($c.PSObject.Properties.Name -contains 'StigId') { "$($c.StigId)" } else { '' }
            Severity      = if ($c.PSObject.Properties.Name -contains 'Severity') { "$($c.Severity)".Trim().ToUpperInvariant() } else { '' }
            Setting       = if ($c.PSObject.Properties.Name -contains 'Setting') { "$($c.Setting)" } else { '' }
            PreviousState = $prevState
            CurrentState  = $currState
            Current       = if ($c.PSObject.Properties.Name -contains 'Current') { "$($c.Current)" } else { '' }
            Wanted        = if ($c.PSObject.Properties.Name -contains 'Wanted') { "$($c.Wanted)" } else { '' }
        }

        if ($currNonCompliant) {
            $allDiff.Add($item)
        }

        if ($isFirstRun -or $scopeChanged) { continue }

        if (-not $hasPrev -and -not $prevScopes.Contains("$($item.Engine.Trim())|$($item.Set.Trim())")) {
            $newScopeCount++
            continue
        }

        $prevNonCompliant = $prevState -in @('DIFF', 'FAILED')
        $prevCompliantOrNeutral = (-not $hasPrev) -or ($prevState -in @('OK', 'APPLIED', 'EXCEPTION', 'NOT_APPLICABLE'))

        if ($currNonCompliant) {
            if ($prevNonCompliant) {
                $stillDrifted.Add($item)
            } elseif ($prevCompliantOrNeutral) {
                $newDrift.Add($item)
            }
        } elseif ($currState -eq 'OK' -and $prevNonCompliant) {
            $resolved.Add($item)
        }
    }

    $driftEvents = if ($ReportAllDiff) { @($allDiff) } else { @($newDrift) }

    return [pscustomobject]@{
        IsFirstRun         = $isFirstRun
        ScopeChanged       = $scopeChanged
        ScopeChangeReason  = ($scopeReasons -join '; ')
        NewScopeCount      = $newScopeCount
        ReportAllDiff      = [bool]$ReportAllDiff
        NewDrift           = @($newDrift)
        Resolved           = @($resolved)
        StillDrifted       = @($stillDrifted)
        AllDiff            = @($allDiff)
        DriftEvents        = @($driftEvents)
        TotalCount         = $totalCount
        OkCount            = $okCount
        DiffCount          = $diffCount
        ExceptedCount      = $exceptedCount
        NotApplicableCount = $naCount
        OtherCount         = $otherCount
    }
}

function Read-HardeningDriftState {
    param(
        [Parameter(Mandatory)][string]$StatePath,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if (-not (Test-Path -LiteralPath $StatePath)) {
        return [pscustomobject]@{
            State         = $null
            IsFirstRun    = $true
            Corrupted     = $false
            BackupBadPath = $null
            Warning       = $null
        }
    }

    $corruptReason = $null
    $parsed = $null
    try {
        $raw = Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) {
            $corruptReason = 'empty file'
        } else {
            $parsed = $raw | ConvertFrom-Json
            if ($null -eq $parsed -or -not ($parsed.PSObject.Properties.Name -contains 'SchemaVersion')) {
                $corruptReason = 'missing SchemaVersion'
            } elseif ([int]$parsed.SchemaVersion -ne $script:DriftStateSchemaVersion) {
                $corruptReason = "unsupported SchemaVersion '$($parsed.SchemaVersion)'"
            } elseif (-not ($parsed.PSObject.Properties.Name -contains 'Rules') -or $null -eq $parsed.Rules) {
                $corruptReason = 'missing Rules object'
            }
        }
    } catch {
        $corruptReason = $_.Exception.Message
    }

    if ($corruptReason) {
        $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
        $badPath = "$StatePath.bad-$stamp"
        if (Test-Path -LiteralPath $badPath) {
            $badPath = "$StatePath.bad-$stamp-$([guid]::NewGuid().ToString('N').Substring(0, 6))"
        }
        Move-Item -LiteralPath $StatePath -Destination $badPath -Force
        $warn = if ($Language -eq 'bg') {
            "Файлът със състоянието '$StatePath' е повреден или несъвместим ($corruptReason). Запазен е като '$badPath' и текущото изпълнение ще се третира като първо."
        } else {
            "Drift state file '$StatePath' is corrupt or incompatible ($corruptReason). Kept as '$badPath' and treating this run as a first run."
        }
        return [pscustomobject]@{
            State         = $null
            IsFirstRun    = $true
            Corrupted     = $true
            BackupBadPath = $badPath
            Warning       = $warn
        }
    }

    return [pscustomobject]@{
        State         = $parsed
        IsFirstRun    = $false
        Corrupted     = $false
        BackupBadPath = $null
        Warning       = $null
    }
}

function Protect-HardeningDriftDirectory {
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-HardeningDriftElevated)) { return }
    $null = & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
    if ($LASTEXITCODE -ne 0) {
        throw "icacls $Path failed (exit $LASTEXITCODE)"
    }
}

function Save-HardeningDriftState {
    param(
        [Parameter(Mandatory)]$StateDocument,
        [Parameter(Mandatory)][string]$StatePath,
        [switch]$ProtectDirectory
    )
    $dir = Split-Path -Parent $StatePath
    if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
    }
    if ($ProtectDirectory -and -not [string]::IsNullOrWhiteSpace($dir)) {
        Protect-HardeningDriftDirectory -Path $dir
    }

    $tmpPath = "$StatePath.tmp.$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    $json = $StateDocument | ConvertTo-Json -Depth 10
    try {
        [IO.File]::WriteAllText($tmpPath, $json, [Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmpPath -Destination $StatePath -Force
    } catch {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Get-HardeningDriftRuleEventType {
    param([string]$Severity)
    if ("$Severity".Trim().ToUpperInvariant() -eq 'CAT1') { return 'Error' }
    return 'Warning'
}

function Format-HardeningDriftSummaryMessage {
    param(
        [Parameter(Mandatory)]$Comparison,
        [string]$Machine = $env:COMPUTERNAME,
        [string]$TargetOS = '',
        [string]$ProfileName = '',
        [string[]]$Engines = @(),
        [string]$StatePath = ''
    )
    $prof = if ([string]::IsNullOrWhiteSpace($ProfileName)) { 'Default' } else { $ProfileName }
    $engStr = (@($Engines) -join ', ')
    $newCount = @($Comparison.NewDrift).Count
    $resCount = @($Comparison.Resolved).Count
    $stillCount = @($Comparison.StillDrifted).Count

    $lines = @(
        "Hardening drift check completed for $Machine ($TargetOS): $newCount new drift, $resCount resolved, $stillCount still drifted."
        "Machine: $Machine"
        "TargetOS: $TargetOS"
        "Profile: $prof"
        "Engines: $engStr"
        "FirstRun: $($Comparison.IsFirstRun)"
        "ScopeChanged: $([bool]$Comparison.ScopeChanged)"
        "ScopeChangeReason: $($Comparison.ScopeChangeReason)"
        "NewScopeRules: $([int]$Comparison.NewScopeCount)"
        "Total: $($Comparison.TotalCount)"
        "OK: $($Comparison.OkCount)"
        "DIFF: $($Comparison.DiffCount)"
        "NewDrift: $newCount"
        "Resolved: $resCount"
        "StillDrifted: $stillCount"
        "Excepted: $($Comparison.ExceptedCount)"
        "StateFile: $StatePath"
    )
    return ($lines -join "`r`n")
}

function Format-HardeningDriftRuleEventMessage {
    param([Parameter(Mandatory)]$Item)
    $sevLabel = if ([string]::IsNullOrWhiteSpace($Item.Severity)) { 'UNKNOWN' } else { $Item.Severity }
    $lines = @(
        "Hardening drift detected: $($Item.Id) ($sevLabel) is now $($Item.CurrentState)."
        "Id: $($Item.Id)"
        "StigId: $($Item.StigId)"
        "Severity: $($Item.Severity)"
        "Engine: $($Item.Engine)"
        "Set: $($Item.Set)"
        "Setting: $($Item.Setting)"
        "PreviousState: $($Item.PreviousState)"
        "CurrentState: $($Item.CurrentState)"
        "CurrentValue: $($Item.Current)"
        "WantedValue: $($Item.Wanted)"
    )
    return ($lines -join "`r`n")
}

function Format-HardeningDriftResolvedMessage {
    param([Parameter(Mandatory)]$Item)
    $sevLabel = if ([string]::IsNullOrWhiteSpace($Item.Severity)) { 'UNKNOWN' } else { $Item.Severity }
    $lines = @(
        "Hardening drift resolved: $($Item.Id) ($sevLabel) is now $($Item.CurrentState)."
        "Id: $($Item.Id)"
        "StigId: $($Item.StigId)"
        "Severity: $($Item.Severity)"
        "Engine: $($Item.Engine)"
        "Set: $($Item.Set)"
        "Setting: $($Item.Setting)"
        "PreviousState: $($Item.PreviousState)"
        "CurrentState: $($Item.CurrentState)"
        "CurrentValue: $($Item.Current)"
        "WantedValue: $($Item.Wanted)"
    )
    return ($lines -join "`r`n")
}

function Format-HardeningDriftErrorMessage {
    param(
        [string]$Machine = $env:COMPUTERNAME,
        [string]$Engine = 'Run',
        [Parameter(Mandatory)][string]$ErrorMessage
    )
    $lines = @(
        "Hardening drift check error ($Engine): $ErrorMessage"
        "Machine: $Machine"
        "Engine: $Engine"
        "Error: $ErrorMessage"
    )
    return ($lines -join "`r`n")
}

function Format-HardeningDriftTruncatedMessage {
    param(
        [int]$TotalRuleEvents,
        [int]$EmittedRuleEvents,
        [int]$OmittedRuleEvents,
        [int]$MaxRuleEvents
    )
    $lines = @(
        "Hardening drift check truncated per-rule events: $OmittedRuleEvents event(s) omitted (limit $MaxRuleEvents)."
        "TotalRuleEvents: $TotalRuleEvents"
        "EmittedRuleEvents: $EmittedRuleEvents"
        "OmittedRuleEvents: $OmittedRuleEvents"
        "MaxRuleEvents: $MaxRuleEvents"
    )
    return ($lines -join "`r`n")
}

function Get-HardeningDriftEventBatch {
    param(
        [Parameter(Mandatory)]$Comparison,
        [string]$Machine = $env:COMPUTERNAME,
        [string]$TargetOS = '',
        [string]$ProfileName = '',
        [string[]]$Engines = @(),
        [string]$StatePath = '',
        [object[]]$EngineErrors = @(),
        [int]$MaxRuleEvents = 50
    )
    $events = [System.Collections.Generic.List[object]]::new()

    foreach ($err in @($EngineErrors | Where-Object { $null -ne $_ })) {
        $errEng = if ($err.PSObject.Properties.Name -contains 'Engine') { "$($err.Engine)" } else { 'Run' }
        $errMsg = if ($err.PSObject.Properties.Name -contains 'Message') { "$($err.Message)" } else { "$err" }
        $events.Add([pscustomobject]@{
            EventId   = 4103
            EntryType = 'Error'
            Message   = (Format-HardeningDriftErrorMessage -Machine $Machine -Engine $errEng -ErrorMessage $errMsg)
        })
    }

    $events.Add([pscustomobject]@{
        EventId   = 4100
        EntryType = 'Information'
        Message   = (Format-HardeningDriftSummaryMessage -Comparison $Comparison -Machine $Machine -TargetOS $TargetOS -ProfileName $ProfileName -Engines $Engines -StatePath $StatePath)
    })

    $ruleEvents = [System.Collections.Generic.List[object]]::new()
    foreach ($d in @($Comparison.DriftEvents)) {
        $ruleEvents.Add([pscustomobject]@{
            EventId   = 4101
            EntryType = (Get-HardeningDriftRuleEventType -Severity $d.Severity)
            Message   = (Format-HardeningDriftRuleEventMessage -Item $d)
        })
    }
    foreach ($r in @($Comparison.Resolved)) {
        $ruleEvents.Add([pscustomobject]@{
            EventId   = 4102
            EntryType = 'Information'
            Message   = (Format-HardeningDriftResolvedMessage -Item $r)
        })
    }

    $totalRule = $ruleEvents.Count
    $emitted = 0
    foreach ($re in $ruleEvents) {
        if ($emitted -ge $MaxRuleEvents) { break }
        $events.Add($re)
        $emitted++
    }
    if ($totalRule -gt $MaxRuleEvents) {
        $omitted = $totalRule - $emitted
        $events.Add([pscustomobject]@{
            EventId   = 4104
            EntryType = 'Warning'
            Message   = (Format-HardeningDriftTruncatedMessage -TotalRuleEvents $totalRule -EmittedRuleEvents $emitted -OmittedRuleEvents $omitted -MaxRuleEvents $MaxRuleEvents)
        })
    }

    return @($events)
}

function Get-HardeningDriftExitCode {
    param(
        [bool]$HasError = $false,
        [int]$NewDriftCount = 0
    )
    if ($HasError) { return 2 }
    if ($NewDriftCount -gt 0) { return 1 }
    return 0
}

function Test-HardeningEventSource {
    param([Parameter(Mandatory)][string]$EventSource)
    try {
        return [System.Diagnostics.EventLog]::SourceExists($EventSource)
    } catch [System.Security.SecurityException] {
        return $null
    } catch {
        return $null
    }
}

function Invoke-HardeningEventSourceCreate {
    param(
        [Parameter(Mandatory)][string]$EventSource,
        [Parameter(Mandatory)][string]$LogName
    )
    [System.Diagnostics.EventLog]::CreateEventSource($EventSource, $LogName)
}

function Register-HardeningEventSource {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$EventSource,
        [string]$LogName = 'Application',
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $exists = Test-HardeningEventSource -EventSource $EventSource
    if ($exists -eq $true) { return $true }

    if (-not $WhatIfPreference -and -not (Test-HardeningDriftElevated)) {
        $msg = if ($Language -eq 'bg') {
            "Източникът за Event Log '$EventSource' не съществува (или не може да бъде проверен без администраторски права). Стартирайте -Register веднъж като администратор."
        } else {
            "Event Log source '$EventSource' does not exist (or cannot be checked without Administrator privileges). Run -Register once as Administrator."
        }
        throw $msg
    }

    $action = if ($Language -eq 'bg') {
        "Създаване на източник '$EventSource' в Windows Event Log '$LogName'"
    } else {
        "Create Windows Event Log source '$EventSource' in log '$LogName'"
    }
    if ($PSCmdlet.ShouldProcess("$LogName/$EventSource", $action)) {
        Invoke-HardeningEventSourceCreate -EventSource $EventSource -LogName $LogName
        return $true
    }
    return $false
}

function Write-HardeningDriftEvent {
    param(
        [Parameter(Mandatory)][string]$EventSource,
        [Parameter(Mandatory)][int]$EventId,
        [Parameter(Mandatory)][ValidateSet('Information', 'Warning', 'Error')][string]$EntryType,
        [Parameter(Mandatory)][string]$Message
    )
    $enumType = [System.Diagnostics.EventLogEntryType]::$EntryType
    [System.Diagnostics.EventLog]::WriteEntry($EventSource, $Message, $enumType, $EventId)
}

function Format-PowerShellCliArg {
    param([Parameter(Mandatory)][string]$Value)
    $escaped = $Value.Replace('"', '\"')
    # powershell.exe -File only splits on whitespace and quotes; no PowerShell parsing of ,;'`() happens
    if ($escaped -match '[\s"]') {
        return ('"{0}"' -f $escaped)
    }
    return $escaped
}

function New-HardeningDriftTaskDefinition {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Pure object builder; does not change system state.')]
    param(
        [Parameter(Mandatory)][string]$ScriptPath,
        [string]$TargetOS,
        [string]$HardeningProfile,
        [string]$ProfileFile,
        [string[]]$Baseline,
        [string]$ExceptionFile,
        [string[]]$Engine = @('Registry', 'Policy', 'Modular'),
        [string]$StateDir,
        [string]$EventSource = 'Hardening',
        [string]$LogName = 'Application',
        [int]$MaxRuleEvents = 50,
        [switch]$ReportAllDiff,
        [ValidateSet('en', 'bg')][string]$Language = 'en',
        [string]$Time = '03:00',
        [int]$EveryHours = 0
    )
    $argsList = [System.Collections.Generic.List[string]]::new()
    $argsList.Add('-NoProfile')
    $argsList.Add('-NonInteractive')
    $argsList.Add('-ExecutionPolicy')
    $argsList.Add('Bypass')
    $argsList.Add('-File')
    $argsList.Add(('"{0}"' -f $ScriptPath.Replace('"', '\"')))

    if (-not [string]::IsNullOrWhiteSpace($TargetOS)) {
        $argsList.Add('-TargetOS')
        $argsList.Add((Format-PowerShellCliArg -Value $TargetOS))
    }
    if (-not [string]::IsNullOrWhiteSpace($HardeningProfile)) {
        $argsList.Add('-Profile')
        $argsList.Add((Format-PowerShellCliArg -Value $HardeningProfile))
    }
    if (-not [string]::IsNullOrWhiteSpace($ProfileFile)) {
        $argsList.Add('-ProfileFile')
        $argsList.Add((Format-PowerShellCliArg -Value $ProfileFile))
    }
    $cleanBaselines = @($Baseline | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($cleanBaselines.Count -gt 0) {
        $argsList.Add('-Baseline')
        # one comma-joined argument; the script splits it again (powershell.exe -File passes it as one string)
        $argsList.Add((Format-PowerShellCliArg -Value ($cleanBaselines -join ',')))
    }
    if (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) {
        $argsList.Add('-ExceptionFile')
        $argsList.Add((Format-PowerShellCliArg -Value $ExceptionFile))
    }
    $cleanEngines = @($Engine | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($cleanEngines.Count -gt 0) {
        $argsList.Add('-Engine')
        $argsList.Add(($cleanEngines -join ','))
    }
    if (-not [string]::IsNullOrWhiteSpace($StateDir)) {
        $argsList.Add('-StateDir')
        $argsList.Add((Format-PowerShellCliArg -Value $StateDir))
    }
    if (-not [string]::IsNullOrWhiteSpace($EventSource)) {
        $argsList.Add('-EventSource')
        $argsList.Add((Format-PowerShellCliArg -Value $EventSource))
    }
    if (-not [string]::IsNullOrWhiteSpace($LogName) -and $LogName -ne 'Application') {
        $argsList.Add('-LogName')
        $argsList.Add((Format-PowerShellCliArg -Value $LogName))
    }
    if ($MaxRuleEvents -ne 50) {
        $argsList.Add('-MaxRuleEvents')
        $argsList.Add("$MaxRuleEvents")
    }
    if ($ReportAllDiff) {
        $argsList.Add('-ReportAllDiff')
    }
    $argsList.Add('-Language')
    $argsList.Add($Language)

    $trigger = if ($EveryHours -gt 0) {
        [pscustomobject]@{
            Type       = 'EveryHours'
            EveryHours = $EveryHours
            At         = $null
        }
    } else {
        [pscustomobject]@{
            Type       = 'Daily'
            EveryHours = $null
            At         = $Time
        }
    }

    return [pscustomobject]@{
        TaskPath  = $script:DriftTaskPath
        TaskName  = $script:DriftTaskName
        Execute   = 'powershell.exe'
        Argument  = ($argsList -join ' ')
        Trigger   = $trigger
        Principal = [pscustomobject]@{
            UserId    = 'SYSTEM'
            LogonType = 'ServiceAccount'
            RunLevel  = 'Highest'
        }
        Settings  = [pscustomobject]@{
            StartWhenAvailable      = $true
            ExecutionTimeLimitHours = 2
            MultipleInstances       = 'IgnoreNew'
        }
    }
}

function Register-HardeningDriftTask {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$TaskDefinition,
        [string]$EventSource = 'Hardening',
        [string]$LogName = 'Application',
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if (-not $WhatIfPreference -and -not (Test-HardeningDriftElevated)) {
        $msg = if ($Language -eq 'bg') {
            'Регистрирането на планираната задача (-Register) изисква администраторски права.'
        } else {
            'Registering the scheduled task (-Register) requires Administrator privileges.'
        }
        throw $msg
    }

    $null = Register-HardeningEventSource -EventSource $EventSource -LogName $LogName -Language $Language -WhatIf:$WhatIfPreference

    $fullTaskName = "$($TaskDefinition.TaskPath)$($TaskDefinition.TaskName)"
    $schedDesc = if ($TaskDefinition.Trigger.Type -eq 'EveryHours') {
        "every $($TaskDefinition.Trigger.EveryHours)h"
    } else {
        "daily at $($TaskDefinition.Trigger.At)"
    }
    $actionText = if ($Language -eq 'bg') {
        "Регистриране на планирана задача ($schedDesc): $($TaskDefinition.Execute) $($TaskDefinition.Argument)"
    } else {
        "Register scheduled task ($schedDesc): $($TaskDefinition.Execute) $($TaskDefinition.Argument)"
    }

    if ($PSCmdlet.ShouldProcess($fullTaskName, $actionText)) {
        $action = New-ScheduledTaskAction -Execute $TaskDefinition.Execute -Argument $TaskDefinition.Argument
        $trigger = if ($TaskDefinition.Trigger.Type -eq 'EveryHours') {
            New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Hours $TaskDefinition.Trigger.EveryHours)
        } else {
            New-ScheduledTaskTrigger -Daily -At $TaskDefinition.Trigger.At
        }
        $principal = New-ScheduledTaskPrincipal `
            -UserId $TaskDefinition.Principal.UserId `
            -LogonType $TaskDefinition.Principal.LogonType `
            -RunLevel $TaskDefinition.Principal.RunLevel
        $settings = New-ScheduledTaskSettingsSet `
            -StartWhenAvailable `
            -ExecutionTimeLimit (New-TimeSpan -Hours $TaskDefinition.Settings.ExecutionTimeLimitHours) `
            -MultipleInstances $TaskDefinition.Settings.MultipleInstances

        $null = Register-ScheduledTask `
            -TaskPath $TaskDefinition.TaskPath `
            -TaskName $TaskDefinition.TaskName `
            -Action $action `
            -Trigger $trigger `
            -Principal $principal `
            -Settings $settings `
            -Force
        return $true
    }
    return $false
}

function Unregister-HardeningDriftTask {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$EventSource = 'Hardening',
        [string]$StateDir = (Get-HardeningDriftDefaultStateDir),
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if (-not $WhatIfPreference -and -not (Test-HardeningDriftElevated)) {
        $msg = if ($Language -eq 'bg') {
            'Премахването на планираната задача (-Unregister) изисква администраторски права.'
        } else {
            'Removing the scheduled task (-Unregister) requires Administrator privileges.'
        }
        throw $msg
    }

    $fullTaskName = "$script:DriftTaskPath$script:DriftTaskName"
    $existing = Get-ScheduledTask -TaskPath $script:DriftTaskPath -TaskName $script:DriftTaskName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        $notFound = if ($Language -eq 'bg') {
            "Планираната задача $fullTaskName не е намерена."
        } else {
            "Scheduled task $fullTaskName was not found."
        }
        Write-Host $notFound -ForegroundColor Yellow
        return $false
    }

    $actionText = if ($Language -eq 'bg') {
        'Премахване на планираната задача'
    } else {
        'Remove scheduled task'
    }
    if ($PSCmdlet.ShouldProcess($fullTaskName, $actionText)) {
        Unregister-ScheduledTask -TaskPath $script:DriftTaskPath -TaskName $script:DriftTaskName -Confirm:$false
        $doneMsg = if ($Language -eq 'bg') {
            "Премахната задача: $fullTaskName"
        } else {
            "Removed scheduled task: $fullTaskName"
        }
        Write-Host $doneMsg -ForegroundColor Green
        $cleanupNote = if ($Language -eq 'bg') {
            "Забележка: Източникът за Event Log ('$EventSource') и папката със състоянието ('$StateDir') са запазени. За ръчно изтриване: [System.Diagnostics.EventLog]::DeleteEventSource('$EventSource') и Remove-Item -Recurse -Force '$StateDir'"
        } else {
            "Note: Event Log source ('$EventSource') and state folder ('$StateDir') were kept. To remove manually: [System.Diagnostics.EventLog]::DeleteEventSource('$EventSource') and Remove-Item -Recurse -Force '$StateDir'"
        }
        Write-Host $cleanupNote -ForegroundColor Cyan
        return $true
    }
    return $false
}

function Write-HardeningDriftConsoleSummary {
    param(
        [Parameter(Mandatory)]$Comparison,
        [string]$TargetOS = '',
        [string[]]$Engines = @(),
        [string]$StatePath = '',
        [object[]]$EngineErrors = @(),
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    $newCount = @($Comparison.NewDrift).Count
    $resCount = @($Comparison.Resolved).Count
    $stillCount = @($Comparison.StillDrifted).Count

    $header = if ($bg) {
        "Проверка за отклонение (Drift) [$TargetOS] | Двигатели: $($Engines -join ', ')"
    } else {
        "Drift Check [$TargetOS] | Engines: $($Engines -join ', ')"
    }
    Write-Host $header -ForegroundColor Cyan

    if ($Comparison.IsFirstRun) {
        $firstMsg = if ($bg) {
            "  Първо изпълнение: текущото състояние е базово (няма нови отклонения). Общо: $($Comparison.TotalCount) | OK: $($Comparison.OkCount) | DIFF: $($Comparison.DiffCount) | Изключения: $($Comparison.ExceptedCount)"
        } else {
            "  First run: current state saved as baseline (no new drift). Total: $($Comparison.TotalCount) | OK: $($Comparison.OkCount) | DIFF: $($Comparison.DiffCount) | Excepted: $($Comparison.ExceptedCount)"
        }
        Write-Host $firstMsg -ForegroundColor Cyan
    } elseif ($Comparison.ScopeChanged) {
        $scopeMsg = if ($bg) {
            "  Обхватът е променен ($($Comparison.ScopeChangeReason)): текущото състояние е новата отправна точка (няма нови отклонения). Общо: $($Comparison.TotalCount) | OK: $($Comparison.OkCount) | DIFF: $($Comparison.DiffCount)"
        } else {
            "  Scope changed ($($Comparison.ScopeChangeReason)): current state saved as the new starting point (no new drift). Total: $($Comparison.TotalCount) | OK: $($Comparison.OkCount) | DIFF: $($Comparison.DiffCount)"
        }
        Write-Host $scopeMsg -ForegroundColor Cyan
    } else {
        $sumMsg = if ($bg) {
            "  Общо: $($Comparison.TotalCount) | OK: $($Comparison.OkCount) | DIFF: $($Comparison.DiffCount) | Нови отклонения: $newCount | Оправени: $resCount | Все още с разлика: $stillCount | Изключения: $($Comparison.ExceptedCount)"
        } else {
            "  Total: $($Comparison.TotalCount) | OK: $($Comparison.OkCount) | DIFF: $($Comparison.DiffCount) | NewDrift: $newCount | Resolved: $resCount | StillDrifted: $stillCount | Excepted: $($Comparison.ExceptedCount)"
        }
        $sumColor = if ($newCount -gt 0) { 'Yellow' } else { 'Green' }
        Write-Host $sumMsg -ForegroundColor $sumColor
        if ([int]$Comparison.NewScopeCount -gt 0) {
            $nsMsg = if ($bg) {
                "  $($Comparison.NewScopeCount) правила от двигател или набор, който не е проверяван миналия път, са записани като отправна точка (не се отчитат като отклонение)."
            } else {
                "  $($Comparison.NewScopeCount) rules from an engine or set not checked last time were recorded as a starting point (not reported as drift)."
            }
            Write-Host $nsMsg -ForegroundColor Cyan
        }
    }

    if ($newCount -gt 0) {
        $lbl = if ($bg) { 'Нови отклонения (NewDrift):' } else { 'New drift:' }
        Write-Host "  $lbl" -ForegroundColor Yellow
        foreach ($d in @($Comparison.NewDrift)) {
            $col = if ($d.Severity -eq 'CAT1') { 'Red' } else { 'Yellow' }
            Write-Host ("    [{0}] {1} ({2}/{3}) {4}: {5} -> {6} (Current={7}, Wanted={8})" -f $d.Severity, $d.Id, $d.Engine, $d.Set, $d.Setting, $d.PreviousState, $d.CurrentState, $d.Current, $d.Wanted) -ForegroundColor $col
        }
    }

    if ($resCount -gt 0) {
        $lbl = if ($bg) { 'Оправени правила (Resolved):' } else { 'Resolved:' }
        Write-Host "  $lbl" -ForegroundColor Green
        foreach ($r in @($Comparison.Resolved)) {
            Write-Host ("    [{0}] {1} ({2}/{3}) {4}: {5} -> {6}" -f $r.Severity, $r.Id, $r.Engine, $r.Set, $r.Setting, $r.PreviousState, $r.CurrentState) -ForegroundColor Green
        }
    }

    foreach ($err in @($EngineErrors | Where-Object { $null -ne $_ })) {
        Write-Host ("  [ERROR] {0}: {1}" -f $err.Engine, $err.Message) -ForegroundColor Red
    }

    if (-not [string]::IsNullOrWhiteSpace($StatePath)) {
        $stLbl = if ($bg) { 'Файл със състояние' } else { 'State file' }
        Write-Host "  ${stLbl}: $StatePath" -ForegroundColor Gray
    }
}

function Invoke-HardeningDriftCheckCore {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [object[]]$Rows = @(),
        [object[]]$EngineErrors = @(),
        [string[]]$ExecutedEngines = @(),
        [string[]]$SelectedEngines = @(),
        [Parameter(Mandatory)][string]$StatePath,
        [string]$Machine = $env:COMPUTERNAME,
        [string]$TargetOS = '',
        [string]$ProfileName = '',
        [string]$EventSource = 'Hardening',
        [string]$LogName = 'Application',
        [int]$MaxRuleEvents = 50,
        [switch]$ReportAllDiff,
        [switch]$NoEventLog,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if (-not $NoEventLog) {
        $null = Register-HardeningEventSource -EventSource $EventSource -LogName $LogName -Language $Language -WhatIf:$WhatIfPreference
    }

    $prevLoad = Read-HardeningDriftState -StatePath $StatePath -Language $Language
    if ($prevLoad.Warning) {
        Write-Warning $prevLoad.Warning
    }

    $currentDoc = ConvertTo-HardeningDriftStateDocument `
        -Rows @($Rows) `
        -Machine $Machine `
        -TargetOS $TargetOS `
        -ProfileName $ProfileName `
        -Engines @($SelectedEngines)

    $comparison = Compare-HardeningDriftState `
        -Previous $prevLoad.State `
        -Current $currentDoc `
        -ReportAllDiff:$ReportAllDiff.IsPresent

    $eventBatch = @(Get-HardeningDriftEventBatch `
        -Comparison $comparison `
        -Machine $Machine `
        -TargetOS $TargetOS `
        -ProfileName $ProfileName `
        -Engines @($SelectedEngines) `
        -StatePath $StatePath `
        -EngineErrors @($EngineErrors) `
        -MaxRuleEvents $MaxRuleEvents)

    $eventsWritten = 0
    if (-not $NoEventLog -and -not $WhatIfPreference) {
        foreach ($ev in $eventBatch) {
            if ($PSCmdlet.ShouldProcess("$LogName/$EventSource", "Write Event ID $($ev.EventId) ($($ev.EntryType))")) {
                Write-HardeningDriftEvent `
                    -EventSource $EventSource `
                    -EventId $ev.EventId `
                    -EntryType $ev.EntryType `
                    -Message $ev.Message
                $eventsWritten++
            }
        }
    }

    $stateSaved = $false
    $errList = @($EngineErrors | Where-Object { $null -ne $_ })
    $execList = @($ExecutedEngines | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($errList.Count -eq 0 -and $execList.Count -gt 0 -and -not $WhatIfPreference) {
        Save-HardeningDriftState -StateDocument $currentDoc -StatePath $StatePath -ProtectDirectory
        $stateSaved = $true
    } elseif ($errList.Count -gt 0) {
        $notSavedWarn = if ($Language -eq 'bg') {
            'Поне един двигател завърши с грешка; файлът със състоянието НЕ беше обновен, за да не се отчетат липсващи правила като оправени.'
        } else {
            'One or more engines failed; the drift state file was NOT updated so missing rules are not falsely marked resolved.'
        }
        Write-Warning $notSavedWarn
    }

    $exitCode = Get-HardeningDriftExitCode -HasError ($errList.Count -gt 0) -NewDriftCount @($comparison.NewDrift).Count

    return [pscustomobject]@{
        TargetOS      = $TargetOS
        Engines       = @($SelectedEngines)
        Comparison    = $comparison
        Events        = @($eventBatch)
        EventsWritten = $eventsWritten
        EngineErrors  = @($errList)
        StatePath     = $StatePath
        StateSaved    = $stateSaved
        PreviousLoad  = $prevLoad
        ExitCode      = $exitCode
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests

# ---------- MAIN EXECUTION ----------

$paramErr = Get-DriftCheckParameterError `
    -Register:$Register.IsPresent `
    -Unregister:$Unregister.IsPresent `
    -HasTime ($PSBoundParameters.ContainsKey('Time')) `
    -Time $Time `
    -HasEveryHours ($PSBoundParameters.ContainsKey('EveryHours')) `
    -EveryHours $EveryHours `
    -MaxRuleEvents $MaxRuleEvents `
    -EventSource $EventSource `
    -LogName $LogName `
    -Language $Language
if ($paramErr) { throw $paramErr }

# normalise comma lists (the scheduled task passes them as one string)
$Engine = @(Resolve-HardeningDriftEngineList -Engine $Engine -Language $Language)
$Baseline = @(ConvertTo-HardeningDriftList -Value $Baseline)

$effectiveStateDir = if ([string]::IsNullOrWhiteSpace($StateDir)) {
    Get-HardeningDriftDefaultStateDir
} else {
    Resolve-HardeningDriftPath -Path $StateDir
}

if ($Register) {
    $resolvedProfileFile = if (-not [string]::IsNullOrWhiteSpace($ProfileFile)) { Resolve-HardeningDriftPath -Path $ProfileFile } else { $null }
    $resolvedExceptionFile = if (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) { Resolve-HardeningDriftPath -Path $ExceptionFile } else { $null }
    $taskDef = New-HardeningDriftTaskDefinition `
        -ScriptPath $PSCommandPath `
        -TargetOS $TargetOS `
        -HardeningProfile $HardeningProfile `
        -ProfileFile $resolvedProfileFile `
        -Baseline $Baseline `
        -ExceptionFile $resolvedExceptionFile `
        -Engine $Engine `
        -StateDir $effectiveStateDir `
        -EventSource $EventSource `
        -LogName $LogName `
        -MaxRuleEvents $MaxRuleEvents `
        -ReportAllDiff:$ReportAllDiff.IsPresent `
        -Language $Language `
        -Time $Time `
        -EveryHours $EveryHours

    $registered = Register-HardeningDriftTask -TaskDefinition $taskDef -EventSource $EventSource -LogName $LogName -Language $Language -WhatIf:$WhatIfPreference
    if ($registered) {
        $okMsg = if ($Language -eq 'bg') {
            "Регистрирана задача $($taskDef.TaskPath)$($taskDef.TaskName). Внимание: задачата сочи към '$PSCommandPath' — при преместване на папката стартирайте -Register отново."
        } else {
            "Registered task $($taskDef.TaskPath)$($taskDef.TaskName). Note: the task points to '$PSCommandPath' - re-run -Register if you move this folder."
        }
        Write-Host $okMsg -ForegroundColor Green
    }
    return
}

if ($Unregister) {
    $null = Unregister-HardeningDriftTask -EventSource $EventSource -StateDir $effectiveStateDir -Language $Language -WhatIf:$WhatIfPreference
    return
}

# Resolve target OS and wrapper path
$microsoftRoot = Split-Path -Parent $PSScriptRoot
$resolvedOs = if (-not [string]::IsNullOrWhiteSpace($TargetOS)) {
    [pscustomobject]@{
        TargetOS     = $TargetOS
        OsFolderName = (Resolve-TargetOsFolderName -TargetOS $TargetOS)
        Supported    = $true
        Reason       = ''
    }
} else {
    $envInfo = Get-HardeningEnvironment
    Resolve-TargetOsFromEnvironment -Environment $envInfo -Language $Language
}
if (-not $resolvedOs.Supported) {
    throw $resolvedOs.Reason
}

$wrapperPath = Join-Path (Join-Path $microsoftRoot $resolvedOs.OsFolderName) 'Run-Hardening.ps1'
if (-not (Test-Path -LiteralPath $wrapperPath)) {
    throw "OS wrapper not found: $wrapperPath"
}

# Determine engines to run (Policy requires elevation even to read)
$isElevated = Test-HardeningDriftElevated
$selectedEngines = [System.Collections.Generic.List[string]]::new()
foreach ($eng in @($Engine | Select-Object -Unique)) {
    if ($eng -eq 'Policy' -and -not $isElevated) {
        $skipMsg = if ($Language -eq 'bg') {
            'Двигателят Policy изисква администраторски права дори за Audit и се пропуска в това изпълнение.'
        } else {
            'Policy engine requires Administrator privileges even for Audit and is skipped for this run.'
        }
        Write-Warning $skipMsg
        continue
    }
    $selectedEngines.Add($eng)
}

if ($selectedEngines.Count -eq 0) {
    $noEngMsg = if ($Language -eq 'bg') {
        'Няма останали двигатели за изпълнение. Стартирайте като администратор за Policy или изберете -Engine Registry,Modular.'
    } else {
        'No engines left to run. Run as Administrator for Policy or select -Engine Registry,Modular.'
    }
    throw $noEngMsg
}

if (-not $NoEventLog) {
    $null = Register-HardeningEventSource -EventSource $EventSource -LogName $LogName -Language $Language -WhatIf:$WhatIfPreference
}

# Run each selected engine in read-only Audit mode and collect normalized rows
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("HardeningDrift_{0}" -f [guid]::NewGuid().ToString('N'))
$allRows = [System.Collections.Generic.List[object]]::new()
$engineErrors = [System.Collections.Generic.List[object]]::new()
$executedEngines = [System.Collections.Generic.List[string]]::new()

try {
    New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
    foreach ($eng in $selectedEngines) {
        $engReportDir = Join-Path $tempRoot $eng
        New-Item -ItemType Directory -Force -Path $engReportDir | Out-Null

        $splat = @{
            Mode         = 'Audit'
            ReportDir    = $engReportDir
            ReportFormat = @('Json')
            Language     = $Language
        }
        if (-not [string]::IsNullOrWhiteSpace($HardeningProfile)) { $splat.HardeningProfile = $HardeningProfile }
        if (-not [string]::IsNullOrWhiteSpace($ProfileFile))      { $splat.ProfileFile = $ProfileFile }
        if ($PSBoundParameters.ContainsKey('Baseline') -and $Baseline -and $Baseline.Count -gt 0) { $splat.Baseline = $Baseline }
        if (-not [string]::IsNullOrWhiteSpace($ExceptionFile))    { $splat.ExceptionFile = $ExceptionFile }
        if ($eng -eq 'Policy')  { $splat.Policy = $true }
        if ($eng -eq 'Modular') { $splat.Modular = $true }

        try {
            & $wrapperPath @splat 6>$null | Out-Null
            $jsonPath = Join-Path $engReportDir 'hardening-report.json'
            if (-not (Test-Path -LiteralPath $jsonPath)) {
                throw "Expected report file not produced: $jsonPath"
            }
            $doc = (Get-Content -LiteralPath $jsonPath -Raw -Encoding UTF8) | ConvertFrom-Json
            foreach ($row in @($doc.Rows | Where-Object { $null -ne $_ })) {
                $allRows.Add($row)
            }
            $executedEngines.Add($eng)
        } catch {
            $engineErrors.Add([pscustomobject]@{
                Engine  = $eng
                Message = $_.Exception.Message
            })
        }
    }
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$statePath = Join-Path $effectiveStateDir 'drift-state.json'
$runResult = Invoke-HardeningDriftCheckCore `
    -Rows @($allRows) `
    -EngineErrors @($engineErrors) `
    -ExecutedEngines @($executedEngines) `
    -SelectedEngines @($selectedEngines) `
    -StatePath $statePath `
    -Machine $env:COMPUTERNAME `
    -TargetOS $resolvedOs.TargetOS `
    -ProfileName $HardeningProfile `
    -EventSource $EventSource `
    -LogName $LogName `
    -MaxRuleEvents $MaxRuleEvents `
    -ReportAllDiff:$ReportAllDiff.IsPresent `
    -NoEventLog:$NoEventLog.IsPresent `
    -Language $Language `
    -WhatIf:$WhatIfPreference

Write-HardeningDriftConsoleSummary `
    -Comparison $runResult.Comparison `
    -TargetOS $resolvedOs.TargetOS `
    -Engines @($selectedEngines) `
    -StatePath $statePath `
    -EngineErrors @($engineErrors) `
    -Language $Language

if ($PassThru) {
    return $runResult
}

exit $runResult.ExitCode
