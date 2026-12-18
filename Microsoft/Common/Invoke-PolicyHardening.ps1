<#
.SYNOPSIS
  Applies / audits the non-registry STIG rules: advanced audit policy (auditpol), account & password policy and
  user rights (secedit). Works on Windows Home too (auditpol and secedit ship with every edition).
.PARAMETER PolicyFile
  policy-settings.csv produced by Convert-StigPolicyToCsv.ps1
.PARAMETER Mode
  Audit (default) report only | Apply | Rollback (needs -BackupDir)
.PARAMETER Type
  Audit, Account, Right. Default: Audit,Account.  Right is OFF by default because a wrong user-right change can lock
  people out of network shares / RDP / local logon - request it explicitly with -Type Right.
.PARAMETER Role
  Server STIGs split rules by role. Member (default) = member/standalone server + client, DC = domain controller.
.PARAMETER Language
  Output language: en (default) or bg.
.NOTES
  Needs an elevated prompt for every mode (auditpol/secedit refuse otherwise).
  Subcategory names are the English auditpol names.
.EXAMPLE
  .\Invoke-PolicyHardening.ps1 -PolicyFile '..\Windows 11\policy-settings.csv'
  .\Invoke-PolicyHardening.ps1 -PolicyFile '..\Windows 11\policy-settings.csv' -Language bg
  .\Invoke-PolicyHardening.ps1 -PolicyFile ... -Mode Apply -Type Audit -WhatIf
  .\Invoke-PolicyHardening.ps1 -PolicyFile ... -Mode Rollback -BackupDir .\policy-backup-20260101-120000
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$PolicyFile,
    [ValidateSet('Audit', 'Apply', 'Rollback')][string]$Mode = 'Audit',
    [ValidateSet('Audit', 'Account', 'Right')][string[]]$Type = @('Audit', 'Account'),
    [ValidateSet('Member', 'DC')][string]$Role = 'Member',
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [string[]]$IncludeId,
    [object[]]$PlanItems,
    [string]$ExceptionFile,
    [object[]]$Exceptions,
    [string]$BackupDir,
    [switch]$SkipRestorePoint,
    [switch]$Quiet,
    [switch]$PassThru,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Get-HardeningProfile.ps1')
. (Join-Path $PSScriptRoot 'Get-HardeningString.ps1')

# ---------- pure helpers (no system access, unit-testable) ----------
function Test-Compliant {
    param([string]$Op, $Current, $Wanted)
    if ($null -eq $Current -or "$Current" -eq '') { return $false }
    $c = [int64]$Current; $w = [int64]$Wanted
    switch ($Op) {
        'eq'     { $c -eq $w }
        'ge'     { $c -ge $w }
        'le'     { $c -le $w }
        'le_nz'  { $c -ge 1 -and $c -le $w }     # "N or less, 0 is unacceptable" (0 and -1 mean "never")
        'ge_or0' { $c -ge $w -or $c -eq 0 -or $c -eq -1 }   # "N or greater, 0 also acceptable" (-1 = until admin unlocks)
        default  { throw "Unknown op $Op" }
    }
}
function ConvertTo-SidSet {
    # "*S-1-5-32-544,*S-1-5-19" or "Administrators,*S-1-5-19" -> sorted unique SIDs ('*' stripped)
    param([string]$List)
    $set = foreach ($t in ($List -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $t = $t.TrimStart('*')
        if ($t -notmatch '^S-1-') {
            # an account that does not resolve here (e.g. a domain group on a workgroup machine) is kept by name
            try { $t = ([Security.Principal.NTAccount]$t).Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { Write-Verbose "Could not resolve '$t' to a SID, comparing it by name: $($_.Exception.Message)" }
        }
        $t
    }
    @($set | Sort-Object -Unique)
}
function Test-AuditCompliant {
    param([string]$Current, [string]$Wanted)   # Current: "No Auditing"|"Success"|"Failure"|"Success and Failure"
    $needS = $Wanted -match 'Success'; $needF = $Wanted -match 'Failure'
    $hasS = $Current -match 'Success'; $hasF = $Current -match 'Failure'
    (-not $needS -or $hasS) -and (-not $needF -or $hasF)
}
function Get-SecPolicyDifference {
    # keys ("Section|Name") where the current security policy does not match a backup
    param([hashtable]$Backup, [hashtable]$Current)
    foreach ($k in $Backup.Keys) {
        if ($k -like 'System Access|*' -and "$($Current[$k])" -ne "$($Backup[$k])") { $k }
    }
    # a right nobody held is missing from an export, so look at the keys of both sides
    $rights = @($Backup.Keys) + @($Current.Keys) | Where-Object { $_ -like 'Privilege Rights|*' } | Sort-Object -Unique
    foreach ($k in $rights) {
        if (((ConvertTo-SidSet $Backup[$k]) -join ';') -ne ((ConvertTo-SidSet $Current[$k]) -join ';')) { $k }
    }
}

function Select-PolicyRow {
    param(
        [object[]]$Rows,
        [string[]]$Types,
        [string]$TargetRole = 'Member',
        [string[]]$Severities,
        [string[]]$FilterIds
    )
    $out = @($Rows)
    if ($Types -and $Types.Count -gt 0) {
        $out = @($out | Where-Object { $Types -contains $_.Type })
    }
    $out = @($out | Where-Object { if ($TargetRole -eq 'DC') { $_.Role -in 'All', 'DC' } else { $_.Role -in 'All', 'MS', $null, '' } })
    if ($Severities -and $Severities.Count -gt 0) {
        $out = @($out | Where-Object { $Severities -contains $_.Severity })
    }
    return (Select-FilteredHardeningRow -Rows $out -IncludeId $FilterIds)
}

function ConvertTo-SecPolicyInfContent {
    param(
        [System.Collections.IDictionary]$AccountSet,
        [System.Collections.IDictionary]$RightSet
    )
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('[Unicode]').AppendLine('Unicode=yes').AppendLine('[Version]').AppendLine('signature="$CHICAGO$"').AppendLine('Revision=1')
    if ($AccountSet -and $AccountSet.Count -gt 0) {
        [void]$sb.AppendLine('[System Access]')
        foreach ($k in $AccountSet.Keys) { [void]$sb.AppendLine("$k = $($AccountSet[$k])") }
    }
    if ($RightSet -and $RightSet.Count -gt 0) {
        [void]$sb.AppendLine('[Privilege Rights]')
        foreach ($k in $RightSet.Keys) { [void]$sb.AppendLine("$k = " + ($RightSet[$k] -replace ';', ',')) }
    }
    $sb.ToString()
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests: stop after defining helpers

$text = Get-HardeningStringTable -Name 'Policy' -Language $Language

# ---------- system access ----------
function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
if (-not (Test-Admin)) { throw $text.NeedAdmin }

function Export-SecPolicy([string]$Path) {
    & secedit.exe /export /cfg $Path /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw ($text.SecExportFail -f $LASTEXITCODE) }
}
function Read-Ini([string]$Path) {
    $h = @{}; $sec = ''
    foreach ($l in Get-Content -LiteralPath $Path) {
        if ($l -match '^\[(.+)\]$') { $sec = $Matches[1]; continue }
        if ($l -match '^\s*([^=]+?)\s*=\s*(.*)$') { $h["$sec|$($Matches[1])"] = $Matches[2].Trim() }
    }
    $h
}
$script:AuditTable = $null
function Get-AuditSetting([string]$Sub) {
    # one call for every subcategory; CSV columns: Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
    if (-not $script:AuditTable) {
        $script:AuditTable = @{}
        $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $lines = & auditpol.exe /get /category:* /r 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match ',' }
        $ErrorActionPreference = $old
        if ($LASTEXITCODE -ne 0 -or -not $lines) { throw ($text.AuditGetFail -f $LASTEXITCODE) }
        foreach ($l in ($lines | Select-Object -Skip 1)) {
            $f = $l -split ','
            if ($f.Count -ge 5) { $script:AuditTable[$f[2].Trim()] = $f[4].Trim() }
        }
    }
    $script:AuditTable[$Sub]   # $null when auditpol does not know the name (e.g. non-English Windows)
}
function Invoke-SecEditConfigure([string]$Inf) {
    # a fresh database every time: secedit merges a template into an existing one, which would replay old settings
    $db = Join-Path $env:TEMP ("hardening-{0}.sdb" -f [guid]::NewGuid())
    & secedit.exe /configure /db $db /cfg $Inf /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
    $code = $LASTEXITCODE
    Remove-Item -LiteralPath $db, ([IO.Path]::ChangeExtension($db, 'jfm')) -ErrorAction SilentlyContinue -Confirm:$false
    $code
}
function Get-RowResult($Row, [hashtable]$Ini) {
    switch ($Row.Type) {
        'Audit' {
            $cur = Get-AuditSetting $Row.Key
            @{ Ok = ($null -ne $cur -and (Test-AuditCompliant $cur $Row.Value)); Current = $cur; Wanted = $Row.Value }
        }
        'Account' {
            $cur = $Ini["System Access|$($Row.Key)"]
            @{ Ok = (Test-Compliant $Row.Op $cur $Row.Value); Current = $cur; Wanted = "$($Row.Op) $($Row.Value)" }
        }
        'Right' {
            $have = @(ConvertTo-SidSet $Ini["Privilege Rights|$($Row.Key)"]); $want = @(ConvertTo-SidSet $Row.Value)
            @{ Ok = (($have -join ';') -eq ($want -join ';')); Current = ($have -join ','); Wanted = ($want -join ',') }
        }
    }
}

if ($Mode -eq 'Rollback') {
    if (-not $BackupDir -or -not (Test-Path $BackupDir)) { throw $text.NeedBackupDir }
    $auditFile = Join-Path $BackupDir 'audit.csv'
    $secFile = Join-Path $BackupDir 'secpol.inf'
    $done = @(); $failed = @()

    if (-not (Test-Path -LiteralPath $auditFile)) { $failed += $text.MissingAuditCsv }
    elseif ($PSCmdlet.ShouldProcess($text.AuditPolicy, $text.Restore)) {
        & auditpol.exe /restore /file:"$auditFile" | Out-Null
        if ($LASTEXITCODE -ne 0) { $failed += ($text.AuditRestoreFail -f $LASTEXITCODE) } else { $done += $text.AuditPolicy }
    }

    if (-not (Test-Path -LiteralPath $secFile)) { $failed += $text.MissingSecInf }
    elseif ($PSCmdlet.ShouldProcess($text.SecAndRights, $text.Restore)) {
        $code = Invoke-SecEditConfigure $secFile
        # read the policy back: exit code 0 alone does not prove that every setting returned
        $now = Join-Path $env:TEMP ("secpol-{0}.inf" -f [guid]::NewGuid())
        Export-SecPolicy $now
        $diff = @(Get-SecPolicyDifference (Read-Ini $secFile) (Read-Ini $now))
        Remove-Item -LiteralPath $now -ErrorAction SilentlyContinue -Confirm:$false
        if ($code -ne 0) { $failed += ($text.SecConfigFail -f $code) }
        if ($diff) { $failed += ($text.SecStillDiffers -f (($diff | Sort-Object) -join ', ')) }
        if ($code -eq 0 -and -not $diff) { $done += $text.SecAndRights }
    }

    if ($done) { Write-Host ($text.Restored -f ($done -join ', ')) -ForegroundColor Green }
    if ($failed) { throw ($text.RollbackFailed -f ($failed -join "`n - ")) }
    if (-not $done) { Write-Host $text.NothingRestored -ForegroundColor Yellow }
    return
}

$planById = @{}
if ($PlanItems -and $PlanItems.Count -gt 0) {
    foreach ($pi in $PlanItems) { $planById["$($pi.Id)"] = $pi }
    if (-not $IncludeId -or $IncludeId.Count -eq 0) {
        $IncludeId = @($PlanItems | ForEach-Object { "$($_.Id)" })
    }
}
$rows = Select-PolicyRow -Rows @(Import-Csv $PolicyFile) -Types $Type -TargetRole $Role -Severities $Severity -FilterIds $IncludeId

$loadedExceptions = @()
if ($Exceptions -and $Exceptions.Count -gt 0) {
    $loadedExceptions = @($Exceptions)
} elseif (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) {
    $loadedExceptions = @(Import-HardeningException -Path $ExceptionFile -Language $Language)
    Write-ExpiredRuleExceptionWarning -Exceptions $loadedExceptions -Language $Language
}

$os = Get-CimInstance Win32_OperatingSystem
if (-not $Quiet) {
    Write-Host ($text.Header -f $os.Caption, $os.BuildNumber, $Mode, ($Type -join ','), $Role) -ForegroundColor Cyan
}

$tmp = Join-Path $env:TEMP ("secpol-{0}.inf" -f [guid]::NewGuid())
Export-SecPolicy $tmp
$ini = Read-Ini $tmp

# merge duplicate audit rows (Success + Failure for the same subcategory)
$report = @(); $structured = @(); $auditNeed = @{}; $accountSet = [ordered]@{}; $rightSet = [ordered]@{}
$seenPlanIds = @{}
$actualBackupDir = $null
foreach ($r in $rows) {
    $res = Get-RowResult $r $ini
    $canonCur = ConvertTo-CanonicalPolicyCurrent -Type $r.Type -Current $res.Current
    $state = if ($res.Ok) { 'OK' } else { 'DIFF' }
    $reason = ''
    $planBlocked = $false

    $activeEx = Resolve-RuleException -Rule $r -Exceptions $loadedExceptions
    $exOutcome = Resolve-RuleExceptionState -State $state -Exception $activeEx -Language $Language
    $waivedSkip = [bool]$exOutcome.SkipApply
    if ($waivedSkip) {
        $state = $exOutcome.State
        if ($exOutcome.Reason) { $reason = $exOutcome.Reason }
    }

    if ($Mode -eq 'Apply' -and $planById.ContainsKey("$($r.Id)")) {
        $seenPlanIds["$($r.Id)"] = $true
        $pi = $planById["$($r.Id)"]
        if ("$($res.Wanted)" -ine "$($pi.Wanted)") {
            $state = 'SKIPPED'
            $reason = $text.RuleChanged
            Write-Warning ("{0}: {1}" -f $r.Id, $reason)
            $planBlocked = $true
        } elseif (-not (Test-PlanItemCurrentMatch -PlanItem $pi -LiveCurrent $canonCur)) {
            $state = 'SKIPPED'
            $reason = $text.CurrentDrift -f "$($pi.ExpectedCurrent)", "$canonCur"
            Write-Warning ("{0}: {1}" -f $r.Id, $reason)
            $planBlocked = $true
        }
    }

    if (-not $res.Ok -and -not $planBlocked -and -not $waivedSkip) {
        switch ($r.Type) {
            'Audit'   { $auditNeed["$($r.Key)"] = (@($auditNeed["$($r.Key)"], $r.Value) -join ' ') }
            'Account' { $accountSet[$r.Key] = $r.Value }
            'Right'   { $rightSet[$r.Key] = $r.Value }
        }
    }
    $report += [pscustomobject]@{ Type = $r.Type; Id = $r.Id; Sev = $r.Severity; State = $state; Setting = $r.Key; Current = $res.Current; Wanted = $res.Wanted; Reason = $reason }
    $structured += [pscustomobject]@{
        Engine           = 'Policy'
        Type             = $r.Type
        Id               = $r.Id
        Severity         = $r.Severity
        State            = $state
        Setting          = $r.Key
        DisplayCurrent   = if ($null -eq $res.Current) { '' } else { "$($res.Current)" }
        CanonicalCurrent = $canonCur
        CanonicalKind    = $null
        Wanted           = "$($res.Wanted)"
        Reason           = $reason
        Rule             = $r
    }
}

# Report any plan items whose rules were removed from policy-settings.csv
if ($Mode -eq 'Apply' -and $planById.Count -gt 0) {
    foreach ($pi in $PlanItems) {
        if (-not $seenPlanIds.ContainsKey("$($pi.Id)")) {
            Write-Warning ("{0}: {1}" -f $pi.Id, $text.RuleChanged)
            $report += [pscustomobject]@{ Type = $pi.Type; Id = $pi.Id; Sev = $pi.Severity; State = 'SKIPPED'; Setting = $pi.Setting; Current = ''; Wanted = $pi.Wanted; Reason = $text.RuleChanged }
            $structured += [pscustomobject]@{
                Engine           = 'Policy'
                Type             = $pi.Type
                Id               = $pi.Id
                Severity         = $pi.Severity
                State            = 'SKIPPED'
                Setting          = $pi.Setting
                DisplayCurrent   = ''
                CanonicalCurrent = $null
                CanonicalKind    = $null
                Wanted           = "$($pi.Wanted)"
                Reason           = $text.RuleChanged
                Rule             = $null
            }
        }
    }
}

if ($Mode -eq 'Apply' -and ($auditNeed.Count + $accountSet.Count + $rightSet.Count)) {
    if (-not $SkipRestorePoint) {
        $rpDesc = 'Hardening Policy Apply ({0:yyyy-MM-dd HH:mm})' -f (Get-Date)
        $null = Invoke-HardeningRestorePoint -Description $rpDesc -IsServer ($os.ProductType -ne 1) -SkipRestorePoint:$SkipRestorePoint -Language $Language -WhatIf:$WhatIfPreference
    }
    $BackupDir = Join-Path $PSScriptRoot ('policy-backup-{0:yyyyMMdd-HHmmss}' -f (Get-Date))
    # no complete backup = no changes
    if ($PSCmdlet.ShouldProcess($BackupDir, $text.BackupAction)) {
        New-Item -ItemType Directory -Path $BackupDir -Confirm:$false | Out-Null
        & auditpol.exe /backup /file:"$BackupDir\audit.csv" | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath "$BackupDir\audit.csv")) { throw ($text.BackupFail -f $LASTEXITCODE) }
        Copy-Item -LiteralPath $tmp -Destination "$BackupDir\secpol.inf" -Confirm:$false
        $actualBackupDir = $BackupDir
        if (-not $Quiet) { Write-Host ($text.BackupSaved -f $BackupDir) -ForegroundColor Yellow }
    }
    elseif (-not $WhatIfPreference) { throw $text.BackupDeclined }
    $tried = @{}   # "Type|Setting" for which a change was actually attempted
    # audit policy: only switch on what is missing, never turn anything off
    foreach ($sub in $auditNeed.Keys) {
        $want = $auditNeed[$sub]
        $aa = @("/set", "/subcategory:$sub")
        if ($want -match 'Success') { $aa += '/success:enable' }
        if ($want -match 'Failure') { $aa += '/failure:enable' }
        if ($PSCmdlet.ShouldProcess("auditpol $sub", ($aa -join ' '))) { $tried["Audit|$sub"] = $true; & auditpol.exe @aa | Out-Null; if ($LASTEXITCODE -ne 0) { Write-Warning ($text.AuditSetFail -f $sub) } }
    }
    # account policy + user rights via one INF
    if ($accountSet.Count + $rightSet.Count) {
        $inf = Join-Path $env:TEMP ("apply-{0}.inf" -f [guid]::NewGuid())
        $infText = ConvertTo-SecPolicyInfContent -AccountSet $accountSet -RightSet $rightSet
        Set-Content -LiteralPath $inf -Value $infText -Encoding Unicode
        if ($PSCmdlet.ShouldProcess($text.SecPolicyTarget, ($text.SecConfigureDesc -f $accountSet.Count, $rightSet.Count))) {
            foreach ($k in $accountSet.Keys) { $tried["Account|$k"] = $true }
            foreach ($k in $rightSet.Keys) { $tried["Right|$k"] = $true }
            $code = Invoke-SecEditConfigure $inf
            if ($code -ne 0) { Write-Warning ($text.SecConfigureWarn -f $code) }
        }
        Remove-Item $inf -ErrorAction SilentlyContinue
    }
    # read the settings back: APPLIED only if the system now really complies, otherwise FAILED
    if ($tried.Count) {
        $script:AuditTable = $null
        Export-SecPolicy $tmp
        $after = Read-Ini $tmp
        for ($i = 0; $i -lt $rows.Count; $i++) {
            $line = $report[$i]
            if ($line.State -eq 'DIFF' -and $tried["$($line.Type)|$($line.Setting)"]) {
                $newState = if ((Get-RowResult $rows[$i] $after).Ok) { 'APPLIED' } else { 'FAILED' }
                $line.State = $newState
                $structured[$i].State = $newState
            }
        }
    }
}
Remove-Item $tmp -ErrorAction SilentlyContinue

function Format-LocalizedValue([string]$Value, [string]$Lang) {
    if (-not $Value) { return $Value }
    $text = Get-HardeningStringTable -Name 'Policy' -Language $Lang
    switch ($Value) {
        'No Auditing'         { return $text.AuditNoAuditing }
        'Success and Failure' { return $text.AuditSuccessAndFailure }
        'Success'             { return $text.AuditSuccess }
        'Failure'             { return $text.AuditFailure }
    }
    if ($Value -match '^(eq|ge|le|le_nz|ge_or0)\s+(.+)$') {
        $op = $Matches[1]; $v = $Matches[2]
        switch ($op) {
            'eq'     { return ($text.OpEq -f $v) }
            'ge'     { return ($text.OpGe -f $v) }
            'le'     { return ($text.OpLe -f $v) }
            'le_nz'  { return ($text.OpLeNz -f $v) }
            'ge_or0' { return ($text.OpGeOr0 -f $v) }
        }
    }
    $Value
}

$typeLabels = @{
    Audit   = $text.TypeAudit
    Account = $text.TypeAccount
    Right   = $text.TypeRight
}
$stateLabels = @{
    OK        = $text.StateOk
    DIFF      = $text.StateDiff
    EXCEPTION = $text.StateException
    APPLIED   = $text.StateApplied
    FAILED    = $text.StateFailed
    SKIPPED   = $text.StateSkipped
}
$stateColorMap = @{
    OK        = 'Green'
    APPLIED   = 'Green'
    DIFF      = 'Yellow'
    SKIPPED   = 'Yellow'
    EXCEPTION = 'DarkCyan'
    FAILED    = 'Red'
}
$stateColorByLabel = @{}
foreach ($k in $stateColorMap.Keys) {
    $stateColorByLabel[$k] = $stateColorMap[$k]
    if ($stateLabels.ContainsKey($k)) { $stateColorByLabel[$stateLabels[$k]] = $stateColorMap[$k] }
}

function Get-StateColor([string]$State) {
    if ($stateColorByLabel.ContainsKey($State)) { return $stateColorByLabel[$State] }
    return 'White'
}

if (-not $Quiet) {
    $hasReason = @($report | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Reason) }).Count -gt 0
    $tableLines = ($report | ForEach-Object {
        $tp = if ($typeLabels.ContainsKey($_.Type)) { $typeLabels[$_.Type] } else { $_.Type }
        $st = if ($stateLabels.ContainsKey($_.State)) { $stateLabels[$_.State] } else { $_.State }
        $rowObj = [ordered]@{
            $text.ColType     = $tp
            $text.ColId       = $_.Id
            $text.ColSeverity = $_.Sev
            $text.ColState    = $st
            $text.ColSetting  = $_.Setting
            $text.ColCurrent  = Format-LocalizedValue "$($_.Current)" $Language
            $text.ColWanted   = Format-LocalizedValue "$($_.Wanted)" $Language
        }
        if ($hasReason) { $rowObj[$text.ColReason] = $_.Reason }
        [pscustomobject]$rowObj
    } | Format-Table -AutoSize | Out-String) -split "`r?`n"

    $stateCol = -1; $stateLen = 0
    $stateColPattern = "($([regex]::Escape($text.ColState)))\s+"
    foreach ($line in $tableLines) {
        if ($stateCol -lt 0 -and $line -match $stateColPattern) {
            $stateCol = $line.IndexOf($Matches[1])
            $stateLen = $Matches[0].Length
            Write-Host $line
            continue
        }
        if ($stateCol -ge 0 -and $line.Length -ge ($stateCol + $stateLen)) {
            $cell = $line.Substring($stateCol, $stateLen)
            $trimmed = $cell.Trim()
            if ($stateColorByLabel.ContainsKey($trimmed)) {
                Write-Host $line.Substring(0, $stateCol) -NoNewline
                Write-Host $cell -NoNewline -ForegroundColor (Get-StateColor $trimmed)
                Write-Host $line.Substring($stateCol + $stateLen)
                continue
            }
        }
        Write-Host $line
    }

    $groups = @($report | Group-Object State)
    for ($i = 0; $i -lt $groups.Count; $i++) {
        $g = $groups[$i]
        $lbl = if ($stateLabels.ContainsKey($g.Name)) { $stateLabels[$g.Name] } else { $g.Name }
        Write-Host "${lbl}: $($g.Count)" -NoNewline -ForegroundColor (Get-StateColor $g.Name)
        if ($i -lt $groups.Count - 1) { Write-Host ' | ' -NoNewline -ForegroundColor Gray }
    }
    Write-Host ''
    $notApplied = @($report | Where-Object State -eq 'FAILED').Count
    if ($notApplied) { Write-Warning ($text.NotAppliedWarn -f $notApplied) }
}

if ($PassThru) {
    [pscustomobject]@{
        Engine     = 'Policy'
        Rows       = $structured
        BackupPath = $actualBackupDir
    }
}
