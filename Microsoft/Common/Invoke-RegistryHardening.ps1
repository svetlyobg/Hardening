<#
.SYNOPSIS
  Registry-based hardening engine. Works on Windows Home too (no gpedit/LGPO needed).
.PARAMETER SettingsFile
  CSV with columns: Id,Severity,Path,Name,Type,Value,Description
.PARAMETER Mode
  Audit    (default) only report what differs, changes nothing
  Apply    set the values (saves previous values to a backup file first)
  Rollback restore values from -BackupFile
.PARAMETER Severity
  Limit to CAT1, CAT2 or CAT3 (default: all)
.PARAMETER Language
  Output language: en (default) or bg.
.EXAMPLE
  .\Invoke-RegistryHardening.ps1 -SettingsFile '..\Windows 11\stig-settings.csv'
  .\Invoke-RegistryHardening.ps1 -SettingsFile '..\Windows 11\stig-settings.csv' -Language bg
  .\Invoke-RegistryHardening.ps1 -SettingsFile '..\Windows 11\stig-settings.csv' -Mode Apply -Severity CAT1,CAT2
  .\Invoke-RegistryHardening.ps1 -SettingsFile x.csv -Mode Rollback -BackupFile .\backup-20260101-120000.json
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string[]]$SettingsFile,
    [ValidateSet('Audit', 'Apply', 'Rollback')][string]$Mode = 'Audit',
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [string]$BackupFile,
    [switch]$SkipRestorePoint,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

$msg = if ($Language -eq 'bg') {
    @{
        Header        = 'ОС: {0} (сборка {1}) | Режим: {2}'
        NeedAdmin     = 'Стартирайте като администратор за Apply/Rollback.'
        NeedBackup    = '-BackupFile е задължителен за Rollback.'
        Remove        = 'Изтриване'
        Restore       = 'Възстановяване на {0}'
        RollbackDone  = 'Възстановяването (Rollback) завърши.'
        WrongType     = '{0} ({1}, а не {2})'
        SetValue      = 'Задаване на {0}'
        BackupCreated = 'Архивен файл: {0}  (връщане с -Mode Rollback -BackupFile ...)'
        BackupSaved   = 'Архивът е запазен: {0}  (връщане с -Mode Rollback -BackupFile ...)'
        RpAction      = 'Създаване на точка за възстановяване (System Restore)'
        RpCreated     = 'Създадена е точка за възстановяване (System Restore): {0}'
        RpFailed      = 'Неуспешно създаване на System Restore точка ({0}). Продължаваме с JSON архива.'
    }
} else {
    @{
        Header        = 'OS: {0} (build {1}) | Mode: {2}'
        NeedAdmin     = 'Run as Administrator for Apply/Rollback.'
        NeedBackup    = '-BackupFile is required for Rollback.'
        Remove        = 'Remove'
        Restore       = 'Restore {0}'
        RollbackDone  = 'Rollback done.'
        WrongType     = '{0} ({1}, not {2})'
        SetValue      = 'Set {0}'
        BackupCreated = 'Backup file: {0}  (undo with -Mode Rollback -BackupFile ...)'
        BackupSaved   = 'Backup saved: {0}  (undo with -Mode Rollback -BackupFile ...)'
        RpAction      = 'Create System Restore point'
        RpCreated     = 'System Restore point created: {0}'
        RpFailed      = 'Could not create System Restore point ({0}). Continuing with JSON backup.'
    }
}

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Get-Current($path, $name) {
    $key = "Registry::$path"
    if (-not (Test-Path -LiteralPath $key)) { return $null }
    $p = Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
    if ($null -eq $p) { return $null }
    $p.$name
}

$os = Get-CimInstance Win32_OperatingSystem
Write-Host ($msg.Header -f $os.Caption, $os.BuildNumber, $Mode) -ForegroundColor Cyan
if ($Mode -ne 'Audit' -and -not (Test-Admin)) { throw $msg.NeedAdmin }

if ($Mode -eq 'Rollback') {
    if (-not $BackupFile) { throw $msg.NeedBackup }
    foreach ($b in (Get-Content $BackupFile -Raw | ConvertFrom-Json)) {
        $key = "Registry::$($b.Path)"
        if ($null -eq $b.Old) {
            if ($PSCmdlet.ShouldProcess("$($b.Path)\$($b.Name)", $msg.Remove)) {
                Remove-ItemProperty -LiteralPath $key -Name $b.Name -ErrorAction SilentlyContinue
            }
        }
        elseif ($PSCmdlet.ShouldProcess("$($b.Path)\$($b.Name)", ($msg.Restore -f $b.Old))) {
            if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
            # JSON turns arrays into generic ones - give them back their registry type
            $old = $b.Old
            if ($b.Type -in 'Binary', 'None') { $old = [byte[]]@($b.Old) }
            elseif ($b.Type -eq 'MultiString') { $old = [string[]]@($b.Old) }
            New-ItemProperty -LiteralPath $key -Name $b.Name -Value $old -PropertyType $b.Type -Force | Out-Null
        }
    }
    Write-Host $msg.RollbackDone -ForegroundColor Green
    return
}

$rows = $SettingsFile | ForEach-Object { Import-Csv $_ }
if ($Severity) { $rows = $rows | Where-Object { $Severity -contains $_.Severity } }
# same key listed twice (e.g. in STIG and custom file): first one wins, so the backup stays correct
$rows = $rows | Group-Object { "$($_.Path)|$($_.Name)".ToLower() } | ForEach-Object { $_.Group[0] }

$backup = @()
$report = @()
$rpAttempted = $false
if ($Mode -eq 'Apply') { $BackupFile = Join-Path $PSScriptRoot ('backup-{0:yyyyMMdd-HHmmss}.json' -f (Get-Date)) }
foreach ($r in $rows) {
    $want = if ($r.Type -eq 'DWord') { [int]$r.Value } else { $r.Value }
    $cur = Get-Current $r.Path $r.Name
    # the type must match too: the text "1" is not the DWord 1
    $kind = if ($null -ne $cur) { "$((Get-Item -LiteralPath "Registry::$($r.Path)").GetValueKind($r.Name))" }
    $ok = ($null -ne $cur) -and ($kind -eq $r.Type) -and ("$cur" -eq "$want")
    $shown = if ($null -ne $cur -and $kind -ne $r.Type) { $msg.WrongType -f $cur, $kind, $r.Type } else { $cur }
    $state = if ($ok) { 'OK' } else { 'DIFF' }
    if (-not $ok -and $Mode -eq 'Apply') {
        if (-not $rpAttempted -and -not $SkipRestorePoint) {
            $rpAttempted = $true
            $rpDesc = 'Hardening Registry Apply ({0:yyyy-MM-dd HH:mm})' -f (Get-Date)
            if ($PSCmdlet.ShouldProcess($rpDesc, $msg.RpAction)) {
                try {
                    $rpRes = Invoke-CimMethod -Namespace 'root\default' -ClassName 'SystemRestore' -MethodName 'CreateRestorePoint' -Arguments @{ Description = $rpDesc; RestorePointType = [uint32]12; EventType = [uint32]100 }
                    if ($rpRes.ReturnValue -eq 0) { Write-Host ($msg.RpCreated -f $rpDesc) -ForegroundColor Cyan }
                    else { Write-Warning ($msg.RpFailed -f "code $($rpRes.ReturnValue)") }
                } catch {
                    Write-Warning ($msg.RpFailed -f $_.Exception.Message)
                }
            }
        }
    }
    if (-not $ok -and $Mode -eq 'Apply' -and $PSCmdlet.ShouldProcess("$($r.Path)\$($r.Name)", ($msg.SetValue -f $want))) {
        # save the old value to disk BEFORE changing it, so an interrupted Apply can still be rolled back.
        # Write to a temp file and swap it in, so the existing backup is never left half-written.
        # Keep the ORIGINAL type and the raw (unexpanded) value. For a value that does not exist yet, Old stays null.
        $key = "Registry::$($r.Path)"
        $old = $null; $oldType = $r.Type
        $item = if (Test-Path -LiteralPath $key) { Get-Item -LiteralPath $key }
        if ($item -and $item.GetValueNames() -contains $r.Name) {
            $oldType = "$($item.GetValueKind($r.Name))"
            $old = $item.GetValue($r.Name, $null, 'DoNotExpandEnvironmentNames')
        }
        $backup += [pscustomobject]@{ Path = $r.Path; Name = $r.Name; Type = $oldType; Old = $old }
        ConvertTo-Json -InputObject $backup | Set-Content -LiteralPath "$BackupFile.tmp" -Encoding UTF8 -Confirm:$false
        Move-Item -LiteralPath "$BackupFile.tmp" -Destination $BackupFile -Force -Confirm:$false
        if ($backup.Count -eq 1) { Write-Host ($msg.BackupCreated -f $BackupFile) -ForegroundColor Yellow }
        if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
        New-ItemProperty -LiteralPath $key -Name $r.Name -Value $want -PropertyType $r.Type -Force | Out-Null
        $state = 'APPLIED'
    }
    $report += [pscustomobject]@{ Id = $r.Id; Sev = $r.Severity; State = $state; Current = $shown; Wanted = $want; Setting = $r.Name; Description = $r.Description }
}
function Get-StateColor([string]$State) {
    switch ($State) {
        { $_ -in 'OK', 'ОК', 'APPLIED', 'ПРИЛОЖЕНО' } { 'Green' }
        { $_ -in 'DIFF', 'РАЗЛИКА' }                  { 'Yellow' }
        { $_ -in 'FAILED', 'НЕУСПЕШНО' }              { 'Red' }
        default                                       { 'White' }
    }
}

$tableLines = ($report | ForEach-Object {
    if ($Language -eq 'bg') {
        $st = switch ($_.State) { 'OK' { 'ОК' } 'DIFF' { 'РАЗЛИКА' } 'APPLIED' { 'ПРИЛОЖЕНО' } 'FAILED' { 'НЕУСПЕШНО' } default { $_.State } }
        [pscustomobject]@{
            'ID'        = $_.Id
            'Крит.'     = $_.Sev
            'Статус'    = $st
            'Текущо'    = $_.Current
            'Изисквано' = $_.Wanted
            'Настройка' = $_.Setting
            'Описание'  = $_.Description
        }
    } else {
        $_
    }
} | Format-Table -AutoSize | Out-String) -split "`r?`n"

$stateCol = -1; $stateLen = 0
foreach ($line in $tableLines) {
    if ($stateCol -lt 0 -and $line -match '(State|Статус)\s+') {
        $stateCol = $line.IndexOf($Matches[1])
        $stateLen = $Matches[0].Length
        Write-Host $line
        continue
    }
    if ($stateCol -ge 0 -and $line.Length -ge ($stateCol + $stateLen)) {
        $cell = $line.Substring($stateCol, $stateLen)
        $trimmed = $cell.Trim()
        if ($trimmed -in 'OK', 'ОК', 'DIFF', 'РАЗЛИКА', 'APPLIED', 'ПРИЛОЖЕНО', 'FAILED', 'НЕУСПЕШНО') {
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
    $lbl = if ($Language -eq 'bg') {
        switch ($g.Name) { 'OK' { 'ОК' } 'DIFF' { 'РАЗЛИКА' } 'APPLIED' { 'ПРИЛОЖЕНО' } 'FAILED' { 'НЕУСПЕШНО' } default { $g.Name } }
    } else { $g.Name }
    Write-Host "${lbl}: $($g.Count)" -NoNewline -ForegroundColor (Get-StateColor $g.Name)
    if ($i -lt $groups.Count - 1) { Write-Host ' | ' -NoNewline -ForegroundColor Gray }
}
Write-Host ''

if ($backup.Count) {
    Write-Host ($msg.BackupSaved -f $BackupFile) -ForegroundColor Yellow
}
