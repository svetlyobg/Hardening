<#
.SYNOPSIS
  Live Apply / Rollback round-trip verification for a disposable test VM (issue #4).
.DESCRIPTION
  For every selected engine (Registry, Policy, Modular) this script runs the matching
  Microsoft\<OS>\Run-Hardening.ps1 wrapper five times:

    1. Audit            -> <OutDir>\<Engine>\1-before\hardening-report.json
    2. Apply            -> <OutDir>\<Engine>\2-apply\hardening-report.json
    3. Audit            -> <OutDir>\<Engine>\3-after-apply\hardening-report.json
    4. Rollback         (with the backup file/folder that step 2 just created)
    5. Audit            -> <OutDir>\<Engine>\4-after-rollback\hardening-report.json

  It then compares step 1 with step 5 row by row (State and Current value) and step 1
  with step 3 (how many DIFF rows Apply fixed, how many FAILED), and writes
  roundtrip-summary.json + roundtrip-summary.md + transcript.txt to -OutDir.

  Verdict per engine:
    PASS  Apply and Rollback ran, and every row after Rollback equals the original row.
    WARN  Round trip is exact, but Apply left FAILED rows (review them in 3-after-apply).
    FAIL  Apply or Rollback threw, no backup was found although Apply changed something,
          or at least one row after Rollback differs from the original.

  The script CHANGES THE SYSTEM. It refuses to run unless it is elevated and the host is a
  virtual machine (override with -AllowPhysicalHost, never on a production or dev host).
  With -WhatIf it only runs the read-only "before" Audit and shows what it would do.
.EXAMPLE
  # Windows 11 VM: OS STIG + Basic profile, registry engine only
  .\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry -Profile Basic
.EXAMPLE
  # Windows Server 2025 VM: all three engines with the Recommended profile, Bulgarian output
  .\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Policy,Modular -Profile Recommended -Language bg
.EXAMPLE
  # IIS / SQL Server / MySQL / Exchange VM: only the modular provider rules of that baseline
  .\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Modular -Baseline IIS
.EXAMPLE
  # Dry run on any machine (read-only Audit, no Apply / Rollback)
  .\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry -Profile Basic -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Registry', 'Policy', 'Modular')][string[]]$Engine = @('Registry'),
    [Alias('Profile')][string]$HardeningProfile,
    [string[]]$Baseline,
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [string[]]$RuleType,
    [ValidateSet('Audit', 'Account', 'Right')][string[]]$PolicyType,
    [ValidateSet('Member', 'DC')][string]$Role = 'Member',
    [ValidateSet('Windows10', 'Windows11', 'Server2016', 'Server2019', 'Server2022', 'Server2025')][string]$TargetOS,
    [string[]]$IgnoreId = @(),
    [string]$OutDir,
    [switch]$SkipRestorePoint,
    [switch]$AllowPhysicalHost,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

# ---------- pure helpers (unit-testable; dot-source guard below) ----------

$script:RoundTripOsFolder = @{
    Windows10  = 'Windows 10'
    Windows11  = 'Windows 11'
    Server2016 = 'Windows Server 2016'
    Server2019 = 'Windows Server 2019'
    Server2022 = 'Windows Server 2022'
    Server2025 = 'Windows Server 2025'
}

function Test-RoundTripHostAllowed {
    <# Decides whether a live Apply/Rollback round trip may run on this host. #>
    param(
        [bool]$IsVirtual,
        [bool]$IsElevated,
        [bool]$AllowPhysicalHost,
        [bool]$WhatIfMode,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($WhatIfMode) { return [pscustomobject]@{ Allowed = $true; Reason = '' } }
    if (-not $IsElevated) {
        $reason = if ($Language -eq 'bg') {
            'Нужни са администраторски права: стартирайте PowerShell като администратор (или използвайте -WhatIf за сух опит).'
        } else {
            'Administrator rights are required: start PowerShell as Administrator (or use -WhatIf for a dry run).'
        }
        return [pscustomobject]@{ Allowed = $false; Reason = $reason }
    }
    if (-not $IsVirtual -and -not $AllowPhysicalHost) {
        $reason = if ($Language -eq 'bg') {
            'Тази машина не изглежда виртуална. Тестът променя системата и е предназначен само за еднократни тестови VM. Добавете -AllowPhysicalHost само ако сте сигурни.'
        } else {
            'This host does not look like a virtual machine. The round trip changes the system and is meant only for disposable test VMs. Add -AllowPhysicalHost only if you are sure.'
        }
        return [pscustomobject]@{ Allowed = $false; Reason = $reason }
    }
    return [pscustomobject]@{ Allowed = $true; Reason = '' }
}

function Get-RoundTripRowKey {
    <# Stable key for one report row: Engine|Set|Id|Setting (case-insensitive). #>
    param([Parameter(Mandatory)]$Row)
    $parts = foreach ($p in 'Engine', 'Set', 'Id', 'Setting') {
        if ($Row.PSObject.Properties.Name -contains $p) { "$($Row.$p)".Trim() } else { '' }
    }
    return ($parts -join '|').ToLowerInvariant()
}

function ConvertTo-RoundTripRowMap {
    <# Builds an ordered Key -> Row map; repeated keys get a #2, #3 ... suffix so nothing is lost. #>
    param([object[]]$Rows, [string[]]$IgnoreId = @())
    $map = [ordered]@{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        if ($IgnoreId -contains "$($r.Id)") { continue }
        $key = Get-RoundTripRowKey -Row $r
        $n = 1
        $unique = $key
        while ($map.Contains($unique)) { $n++; $unique = "$key#$n" }
        $map[$unique] = $r
    }
    return $map
}

function Compare-RoundTripState {
    <#
      Compares the original Audit rows with the rows after Rollback.
      Returns one object per difference: Kind = Changed | Missing | Added.
    #>
    param(
        [object[]]$Before,
        [object[]]$After,
        [string[]]$IgnoreId = @()
    )
    $b = ConvertTo-RoundTripRowMap -Rows $Before -IgnoreId $IgnoreId
    $a = ConvertTo-RoundTripRowMap -Rows $After -IgnoreId $IgnoreId
    $diffs = [System.Collections.Generic.List[object]]::new()
    foreach ($k in $b.Keys) {
        $br = $b[$k]
        if (-not $a.Contains($k)) {
            $diffs.Add([pscustomobject]@{
                Kind = 'Missing'; Id = "$($br.Id)"; Set = "$($br.Set)"; Setting = "$($br.Setting)"
                BeforeState = "$($br.State)"; AfterState = ''; BeforeCurrent = "$($br.Current)"; AfterCurrent = ''
            })
            continue
        }
        $ar = $a[$k]
        if ("$($br.State)" -ne "$($ar.State)" -or "$($br.Current)" -cne "$($ar.Current)") {
            $diffs.Add([pscustomobject]@{
                Kind = 'Changed'; Id = "$($br.Id)"; Set = "$($br.Set)"; Setting = "$($br.Setting)"
                BeforeState = "$($br.State)"; AfterState = "$($ar.State)"; BeforeCurrent = "$($br.Current)"; AfterCurrent = "$($ar.Current)"
            })
        }
    }
    foreach ($k in $a.Keys) {
        if ($b.Contains($k)) { continue }
        $ar = $a[$k]
        $diffs.Add([pscustomobject]@{
            Kind = 'Added'; Id = "$($ar.Id)"; Set = "$($ar.Set)"; Setting = "$($ar.Setting)"
            BeforeState = ''; AfterState = "$($ar.State)"; BeforeCurrent = ''; AfterCurrent = "$($ar.Current)"
        })
    }
    return $diffs.ToArray()   # callers wrap in @() (a single result unrolls to one object)
}

function Get-RoundTripApplyStat {
    <# Counts what Apply achieved: DIFF rows before, how many became OK, how many failed. #>
    param(
        [object[]]$Before,
        [object[]]$ApplyRows,
        [object[]]$AfterApply,
        [string[]]$IgnoreId = @()
    )
    $b = ConvertTo-RoundTripRowMap -Rows $Before -IgnoreId $IgnoreId
    $a = ConvertTo-RoundTripRowMap -Rows $AfterApply -IgnoreId $IgnoreId
    $diffBefore = 0; $fixed = 0; $stillDiff = 0
    foreach ($k in $b.Keys) {
        if ("$($b[$k].State)" -ne 'DIFF') { continue }
        $diffBefore++
        if ($a.Contains($k) -and "$($a[$k].State)" -eq 'OK') { $fixed++ } else { $stillDiff++ }
    }
    $applied = @($ApplyRows | Where-Object { $null -ne $_ -and "$($_.State)" -eq 'APPLIED' -and $IgnoreId -notcontains "$($_.Id)" }).Count
    $failedIds = @($ApplyRows | Where-Object { $null -ne $_ -and "$($_.State)" -eq 'FAILED' -and $IgnoreId -notcontains "$($_.Id)" } | ForEach-Object { "$($_.Id)" })
    return [pscustomobject]@{
        RowsBefore = $b.Count
        DiffBefore = $diffBefore
        Applied    = $applied
        Fixed      = $fixed
        StillDiff  = $stillDiff
        Failed     = $failedIds.Count
        FailedIds  = $failedIds
    }
}

function Find-NewHardeningBackup {
    <#
      Returns the full path of the newest backup an engine created during Apply, or $null.
      Registry: backup-*.json file; Policy: policy-backup-* folder; Modular: modular-backup-* folder.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('Registry', 'Policy', 'Modular')][string]$Engine,
        [string[]]$BeforeNames = @(),
        [object[]]$AfterItems = @()
    )
    $pattern = switch ($Engine) {
        'Registry' { '^backup-\d{8}-\d{6}\.json$' }
        'Policy'   { '^policy-backup-\d{8}-\d{6}$' }
        'Modular'  { '^modular-backup-\d{8}-\d{6}$' }
    }
    $new = @($AfterItems | Where-Object {
        $null -ne $_ -and "$($_.Name)" -match $pattern -and $BeforeNames -notcontains "$($_.Name)"
    } | Sort-Object -Property Name -Descending)
    if ($new.Count -eq 0) { return $null }
    return "$($new[0].FullName)"
}

function Compare-RoundTripFileState {
    <#
      Compares config-file snapshots (Path, Exists, Hash) taken before Apply and after Rollback.
      Returns one object per difference: Kind = Changed | Created | Deleted.
      Catches what row-by-row comparison cannot see, such as a setting moved to a file where
      the server can no longer read it, or a web.config left behind by Apply.
    #>
    param(
        [object[]]$Before = @(),
        [object[]]$After = @()
    )
    $a = @{}
    foreach ($f in @($After | Where-Object { $_ })) { $a["$($f.Path)".ToLowerInvariant()] = $f }
    $diffs = [System.Collections.Generic.List[object]]::new()
    foreach ($b in @($Before | Where-Object { $_ })) {
        $k = "$($b.Path)".ToLowerInvariant()
        $af = if ($a.ContainsKey($k)) { $a[$k] } else { $null }
        $bEx = [bool]$b.Exists
        $aEx = ($null -ne $af -and [bool]$af.Exists)
        $kind = if ($bEx -and -not $aEx) { 'Deleted' }
                elseif (-not $bEx -and $aEx) { 'Created' }
                elseif ($bEx -and $aEx -and "$($b.Hash)" -ne "$($af.Hash)") { 'Changed' }
                else { $null }
        if ($kind) { $diffs.Add([pscustomobject]@{ Kind = $kind; Path = "$($b.Path)" }) }
    }
    return $diffs.ToArray()   # callers wrap in @()
}

function Get-RoundTripVerdict {
    <# PASS / WARN / FAIL with human-readable reasons. #>
    param(
        [string]$ApplyError,
        [string]$RollbackError,
        [bool]$BackupFound,
        $Stat,
        [object[]]$Differences = @(),
        [object[]]$FileDifferences = @(),
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    $fail = [System.Collections.Generic.List[string]]::new()
    $warn = [System.Collections.Generic.List[string]]::new()
    $changedSomething = ($null -ne $Stat -and [int]$Stat.Applied -gt 0)

    if (-not [string]::IsNullOrWhiteSpace($ApplyError)) {
        $fail.Add($(if ($bg) { "Apply се провали: $ApplyError" } else { "Apply threw: $ApplyError" }))
    }
    if (-not [string]::IsNullOrWhiteSpace($RollbackError)) {
        $fail.Add($(if ($bg) { "Rollback се провали: $RollbackError" } else { "Rollback threw: $RollbackError" }))
    }
    if ($changedSomething -and -not $BackupFound) {
        $fail.Add($(if ($bg) { 'Apply промени настройки, но не беше намерен нов backup.' } else { 'Apply changed settings but no new backup was found.' }))
    }
    $diffCount = @($Differences | Where-Object { $null -ne $_ }).Count
    if ($diffCount -gt 0) {
        $fail.Add($(if ($bg) { "$diffCount ред(а) след Rollback се различават от началното състояние." } else { "$diffCount row(s) after Rollback differ from the original state." }))
    }
    $fileDiffs = @($FileDifferences | Where-Object { $null -ne $_ })
    if ($fileDiffs.Count -gt 0) {
        $list = ($fileDiffs | ForEach-Object { "$($_.Kind) $($_.Path)" }) -join '; '
        $fail.Add($(if ($bg) { "$($fileDiffs.Count) конфигурационен(ни) файл(а) не са върнати точно след Rollback: $list" } else { "$($fileDiffs.Count) config file(s) not restored exactly after Rollback: $list" }))
    }
    if ($null -ne $Stat -and [int]$Stat.Failed -gt 0) {
        $warn.Add($(if ($bg) { "Apply остави $($Stat.Failed) ред(а) със състояние FAILED: $($Stat.FailedIds -join ', ')" } else { "Apply left $($Stat.Failed) FAILED row(s): $($Stat.FailedIds -join ', ')" }))
    }
    if ($null -ne $Stat -and [int]$Stat.DiffBefore -eq 0) {
        $warn.Add($(if ($bg) { 'Нямаше DIFF редове преди Apply, затова Rollback не беше изпробван реално.' } else { 'There were no DIFF rows before Apply, so Rollback was not really exercised.' }))
    }

    $verdict = if ($fail.Count -gt 0) { 'FAIL' } elseif ($warn.Count -gt 0) { 'WARN' } else { 'PASS' }
    return [pscustomobject]@{
        Verdict  = $verdict
        Failures = $fail.ToArray()
        Warnings = $warn.ToArray()
    }
}

function ConvertTo-RoundTripMarkdown {
    <# Renders the round-trip results as a Markdown report (for the issue / PR comment). #>
    param(
        [Parameter(Mandatory)]$Run,
        [object[]]$Results = @()
    )
    $nl = [Environment]::NewLine
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("# Hardening VM round trip - $($Run.ComputerName)$nl$nl")
    [void]$sb.Append("| Field | Value |$nl|---|---|$nl")
    foreach ($f in 'StartedAt', 'TargetOS', 'Caption', 'FullBuild', 'Platform', 'Profile', 'Baseline', 'Commit', 'PowerShell') {
        $v = if ($Run.PSObject.Properties.Name -contains $f) { "$($Run.$f)" } else { '' }
        [void]$sb.Append("| $f | $($v -replace '\|', '/') |$nl")
    }
    [void]$sb.Append("$nl## Results$nl$nl")
    [void]$sb.Append("| Engine | Verdict | Rows | DIFF before | Applied | Fixed | Still DIFF | FAILED | Rollback diffs |$nl")
    [void]$sb.Append("|---|---|---:|---:|---:|---:|---:|---:|---:|$nl")
    foreach ($r in @($Results)) {
        $s = $r.ApplyStat
        $cells = if ($null -ne $s) { "$($s.RowsBefore) | $($s.DiffBefore) | $($s.Applied) | $($s.Fixed) | $($s.StillDiff) | $($s.Failed)" } else { '- | - | - | - | - | -' }
        [void]$sb.Append("| $($r.Engine) | **$($r.Verdict)** | $cells | $(@($r.Differences).Count) |$nl")
    }
    foreach ($r in @($Results)) {
        $fileDiffs = @(if ($r.PSObject.Properties.Name -contains 'FileDifferences') { $r.FileDifferences | Where-Object { $_ } })
        if (@($r.Failures).Count -eq 0 -and @($r.Warnings).Count -eq 0 -and @($r.Differences).Count -eq 0 -and $fileDiffs.Count -eq 0) { continue }
        [void]$sb.Append("$nl### $($r.Engine)$nl$nl")
        foreach ($m in @($r.Failures)) { [void]$sb.Append("- FAIL: $m$nl") }
        foreach ($m in @($r.Warnings)) { [void]$sb.Append("- WARN: $m$nl") }
        if ($fileDiffs.Count -gt 0) {
            [void]$sb.Append("$nl| Config file | Change after rollback |$nl|---|---|$nl")
            foreach ($fd in $fileDiffs) { [void]$sb.Append("| $($fd.Path -replace '\|', '/') | $($fd.Kind) |$nl") }
        }
        if (@($r.Differences).Count -gt 0) {
            [void]$sb.Append("$nl| Kind | Set | Id | Setting | Before | After rollback |$nl|---|---|---|---|---|---|$nl")
            foreach ($d in @($r.Differences) | Select-Object -First 200) {
                $before = ("$($d.BeforeState) $($d.BeforeCurrent)".Trim()) -replace '\|', '/'
                $after = ("$($d.AfterState) $($d.AfterCurrent)".Trim()) -replace '\|', '/'
                [void]$sb.Append("| $($d.Kind) | $($d.Set) | $($d.Id) | $("$($d.Setting)" -replace '\|', '/') | $before | $after |$nl")
            }
        }
    }
    return $sb.ToString()
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests

# ---------- live run ----------

$bg = ($Language -eq 'bg')
# -WhatIf means "dry run": remember it once, then switch WhatIf off so that the read-only work
# (module loading, Audit, reports, transcript) runs normally. Apply/Rollback are gated by $dryRun below.
$dryRun = [bool]$WhatIfPreference
$WhatIfPreference = $false
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$commonDir = Join-Path $repoRoot 'Microsoft\Common'
. (Join-Path $commonDir 'Get-SystemEnvironment.ps1')

$hostEnv = Get-HardeningEnvironment
if (-not $TargetOS) {
    # Invoke-Hardening.ps1 has its own param() block, so load it in a child scope:
    # dot-sourcing it here would reset $Baseline, $Language, ... to its defaults.
    $osInfo = & {
        param($EnvObj, $Lang, $Path)
        . $Path
        Resolve-TargetOsFromEnvironment -Environment $EnvObj -Language $Lang
    } $hostEnv $Language (Join-Path $commonDir 'Invoke-Hardening.ps1')
    if (-not $osInfo.Supported) { throw $osInfo.Reason }
    $TargetOS = $osInfo.TargetOS
}
$wrapper = Join-Path $repoRoot ("Microsoft\{0}\Run-Hardening.ps1" -f $script:RoundTripOsFolder[$TargetOS])
if (-not (Test-Path -LiteralPath $wrapper)) { throw "Run-Hardening.ps1 not found: $wrapper" }
$isServerWrapper = $TargetOS -like 'Server*'

# Rule selection passed to every Audit/Apply step (not to Rollback, which works from the backup).
$selection = @{
    Profile    = $HardeningProfile
    Baseline   = @($Baseline | Where-Object { $_ })
    Severity   = @($Severity | Where-Object { $_ })
    RuleType   = @($RuleType | Where-Object { $_ })
    PolicyType = @($PolicyType | Where-Object { $_ })
    Role       = $Role
}

$isElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$gate = Test-RoundTripHostAllowed -IsVirtual ([bool]$hostEnv.IsVirtual) -IsElevated $isElevated -AllowPhysicalHost $AllowPhysicalHost.IsPresent -WhatIfMode $dryRun -Language $Language
if (-not $gate.Allowed) { throw $gate.Reason }

if (-not $OutDir) { $OutDir = Join-Path $commonDir ('vm-roundtrip-{0:yyyyMMdd-HHmmss}' -f (Get-Date)) }
# Output folder, transcript, reports and Audit steps are read-only for the system, so they also run under -WhatIf.
$null = New-Item -ItemType Directory -Path $OutDir -Force -WhatIf:$false
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path

$commit = ''
try { $commit = "$(& git -C $repoRoot rev-parse --short HEAD 2>$null)".Trim() } catch { $commit = '' }

$run = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    StartedAt    = (Get-Date).ToString('s')
    TargetOS     = $TargetOS
    Caption      = "$($hostEnv.Caption)"
    FullBuild    = "$($hostEnv.FullBuild)"
    Platform     = "$($hostEnv.Platform)"
    Profile      = "$HardeningProfile"
    Baseline     = (@($Baseline) -join ',')
    Engines      = (@($Engine) -join ',')
    Commit       = $commit
    PowerShell   = "$($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))"
    WhatIf       = $dryRun
}

function Invoke-RoundTripStep {
    <# Runs the OS wrapper once in this process with the engine flags and returns the JSON report rows. #>
    param(
        [Parameter(Mandatory)][string]$EngineName,
        [Parameter(Mandatory)][ValidateSet('Audit', 'Apply', 'Rollback')][string]$StepMode,
        [string]$ReportPath,
        [string]$BackupPath,
        [bool]$NoRestorePoint
    )
    $splat = @{ Mode = $StepMode; Language = $Language }
    if ($StepMode -eq 'Audit') { $splat.WhatIf = $false }   # Audit is read-only: keep its reports under -WhatIf
    if ($EngineName -eq 'Policy') { $splat.Policy = $true }
    if ($EngineName -eq 'Modular') { $splat.Modular = $true }
    if ($isServerWrapper -and $EngineName -eq 'Policy') { $splat.Role = $selection.Role }
    if ($StepMode -ne 'Rollback') {
        if ($selection.Profile) { $splat.HardeningProfile = $selection.Profile }
        if ($selection.Baseline.Count -gt 0) { $splat.Baseline = $selection.Baseline }
        if ($selection.Severity.Count -gt 0) { $splat.Severity = $selection.Severity }
        if ($selection.RuleType.Count -gt 0 -and $EngineName -eq 'Modular') { $splat.RuleType = $selection.RuleType }
        if ($selection.PolicyType.Count -gt 0 -and $EngineName -eq 'Policy') { $splat.PolicyType = $selection.PolicyType }
    }
    if ($StepMode -eq 'Rollback') {
        if ($EngineName -eq 'Registry') { $splat.BackupFile = $BackupPath } else { $splat.BackupDir = $BackupPath }
    }
    if ($StepMode -ne 'Audit' -and $NoRestorePoint) { $splat.SkipRestorePoint = $true }
    if ($ReportPath) {
        $splat.ReportDir = $ReportPath
        $splat.ReportFormat = @('Json', 'Html')
    }
    $null = & $wrapper @splat
    if (-not $ReportPath) { return @() }
    $json = Join-Path $ReportPath 'hardening-report.json'
    if (-not (Test-Path -LiteralPath $json)) { return @() }
    $doc = Get-Content -LiteralPath $json -Raw -Encoding UTF8 | ConvertFrom-Json
    return , @($doc.Rows)
}

function Get-BackupItemSnapshot {
    @(Get-ChildItem -LiteralPath $commonDir -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(backup-\d{8}-\d{6}\.json|policy-backup-\d{8}-\d{6}|modular-backup-\d{8}-\d{6})$' })
}

function Get-RoundTripWatchedFileState {
    <# Path/Exists/Hash of the IIS config files and the MySQL my.ini an Apply can write; empty when neither is installed. #>
    $paths = @()
    if (@($hostEnv.InstalledRoles) -contains 'IIS') {
        . (Join-Path $commonDir 'Providers\IIS.ps1')
        $sitePaths = @()
        if (Get-Module -ListAvailable -Name WebAdministration) {
            Import-Module WebAdministration -ErrorAction SilentlyContinue
            $sitePaths = @(Get-Website -ErrorAction SilentlyContinue | ForEach-Object { [Environment]::ExpandEnvironmentVariables("$($_.physicalPath)") })
        }
        $paths += @(Get-IisConfigFileList -SystemRoot $env:SystemRoot -SitePhysicalPaths $sitePaths)
    }
    if (@($hostEnv.InstalledRoles) -contains 'MySQL') {
        . (Join-Path $commonDir 'Providers\MySQL.ps1')
        $myIni = Find-MySqlConfigPath
        if (-not [string]::IsNullOrWhiteSpace($myIni)) { $paths += $myIni }
    }
    @(foreach ($p in $paths) {
        $exists = Test-Path -LiteralPath $p -PathType Leaf
        [pscustomobject]@{ Path = $p; Exists = $exists; Hash = if ($exists) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash } else { $null } }
    })
}

$transcript = Join-Path $OutDir 'transcript.txt'
Start-Transcript -LiteralPath $transcript -Force -WhatIf:$false | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
$restorePointTried = $SkipRestorePoint.IsPresent
try {
    Write-Host ''
    Write-Host ($(if ($bg) { "VM тест (Apply/Rollback) на $($run.ComputerName) | $TargetOS | $($run.Platform) | двигатели: $($run.Engines)" } else { "VM round trip on $($run.ComputerName) | $TargetOS | $($run.Platform) | engines: $($run.Engines)" })) -ForegroundColor Cyan
    Write-Host ($(if ($bg) { "Резултати: $OutDir" } else { "Results: $OutDir" })) -ForegroundColor Cyan

    foreach ($eng in $Engine) {
        $engDir = Join-Path $OutDir $eng
        $res = [ordered]@{
            Engine = $eng; Verdict = 'FAIL'; BackupPath = $null; ApplyStat = $null
            Differences = @(); FileDifferences = @(); Failures = @(); Warnings = @(); ApplyError = ''; RollbackError = ''
        }
        Write-Host ''
        Write-Host "===== $eng =====" -ForegroundColor Cyan

        Write-Host ($(if ($bg) { '[1/5] Audit (начално състояние)' } else { '[1/5] Audit (original state)' })) -ForegroundColor Cyan
        $before = Invoke-RoundTripStep -EngineName $eng -StepMode Audit -ReportPath (Join-Path $engDir '1-before')

        $target = "$($run.ComputerName) [$eng]"
        $action = 'Apply hardening, then Rollback with the new backup'
        if ($dryRun) { Write-Host "What if: Performing the operation `"$action`" on target `"$target`"." }
        if ($dryRun -or -not $PSCmdlet.ShouldProcess($target, $action)) {
            $res.Verdict = 'WHATIF'
            $res.Warnings = @($(if ($bg) { "Сух опит: $(@($before).Count) реда одитирани; Apply и Rollback не бяха изпълнени." } else { "Dry run: audited $(@($before).Count) rows; Apply and Rollback were not run." }))
            $results.Add([pscustomobject]$res)
            continue
        }

        $beforeNames = @(Get-BackupItemSnapshot | ForEach-Object { $_.Name })
        $beforeFiles = @(Get-RoundTripWatchedFileState)
        Write-Host '[2/5] Apply' -ForegroundColor Cyan
        $applyRows = @()
        try {
            $applyRows = Invoke-RoundTripStep -EngineName $eng -StepMode Apply -ReportPath (Join-Path $engDir '2-apply') -NoRestorePoint $restorePointTried
        } catch {
            $res.ApplyError = "$($_.Exception.Message)"
            Write-Warning $res.ApplyError
        }
        $restorePointTried = $true

        Write-Host ($(if ($bg) { '[3/5] Audit (след Apply)' } else { '[3/5] Audit (after Apply)' })) -ForegroundColor Cyan
        $afterApply = Invoke-RoundTripStep -EngineName $eng -StepMode Audit -ReportPath (Join-Path $engDir '3-after-apply')
        $res.ApplyStat = Get-RoundTripApplyStat -Before $before -ApplyRows $applyRows -AfterApply $afterApply -IgnoreId $IgnoreId

        $res.BackupPath = Find-NewHardeningBackup -Engine $eng -BeforeNames $beforeNames -AfterItems (Get-BackupItemSnapshot)
        if ($res.BackupPath) {
            Write-Host ("[4/5] Rollback <- $($res.BackupPath)") -ForegroundColor Cyan
            try {
                $null = Invoke-RoundTripStep -EngineName $eng -StepMode Rollback -BackupPath $res.BackupPath -NoRestorePoint $true
            } catch {
                $res.RollbackError = "$($_.Exception.Message)"
                Write-Warning $res.RollbackError
            }
        } else {
            Write-Host ($(if ($bg) { '[4/5] Rollback пропуснат: Apply не създаде backup.' } else { '[4/5] Rollback skipped: Apply created no backup.' })) -ForegroundColor Yellow
        }

        Write-Host ($(if ($bg) { '[5/5] Audit (след Rollback)' } else { '[5/5] Audit (after Rollback)' })) -ForegroundColor Cyan
        $afterRollback = Invoke-RoundTripStep -EngineName $eng -StepMode Audit -ReportPath (Join-Path $engDir '4-after-rollback')
        $res.Differences = @(Compare-RoundTripState -Before $before -After $afterRollback -IgnoreId $IgnoreId)
        $res.FileDifferences = @(Compare-RoundTripFileState -Before $beforeFiles -After @(Get-RoundTripWatchedFileState))

        $v = Get-RoundTripVerdict -ApplyError $res.ApplyError -RollbackError $res.RollbackError -BackupFound ([bool]$res.BackupPath) -Stat $res.ApplyStat -Differences $res.Differences -FileDifferences $res.FileDifferences -Language $Language
        $res.Verdict = $v.Verdict
        $res.Failures = $v.Failures
        $res.Warnings = $v.Warnings
        $color = switch ($v.Verdict) { 'PASS' { 'Green' } 'WARN' { 'Yellow' } default { 'Red' } }
        Write-Host ("{0}: {1}" -f $eng, $v.Verdict) -ForegroundColor $color
        foreach ($m in $v.Failures + $v.Warnings) { Write-Host "  - $m" -ForegroundColor $color }
        $results.Add([pscustomobject]$res)
    }
} finally {
    $run | Add-Member -NotePropertyName FinishedAt -NotePropertyValue (Get-Date).ToString('s') -Force
    $summary = [pscustomobject]@{ SchemaVersion = 1; Run = $run; Results = $results.ToArray() }
    $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $OutDir 'roundtrip-summary.json') -Encoding UTF8 -WhatIf:$false
    ConvertTo-RoundTripMarkdown -Run $run -Results $results.ToArray() | Set-Content -LiteralPath (Join-Path $OutDir 'roundtrip-summary.md') -Encoding UTF8 -WhatIf:$false
    Stop-Transcript | Out-Null
}

Write-Host ''
$overall = if (@($results | Where-Object Verdict -eq 'FAIL').Count) { 'FAIL' } elseif (@($results | Where-Object Verdict -eq 'WARN').Count) { 'WARN' } elseif (@($results | Where-Object Verdict -eq 'WHATIF').Count) { 'WHATIF' } else { 'PASS' }
$overallColor = switch ($overall) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'Yellow' } }
Write-Host ($(if ($bg) { "Общ резултат: $overall | обобщение: $(Join-Path $OutDir 'roundtrip-summary.md')" } else { "Overall: $overall | summary: $(Join-Path $OutDir 'roundtrip-summary.md')" })) -ForegroundColor $overallColor
if ($overall -eq 'FAIL') { exit 1 }
