<#
.SYNOPSIS
  Unified Windows hardening entry point with automatic OS detection, local forwarding,
  and parallel WinRM remote execution across multiple machines with central rollup reporting.
.DESCRIPTION
  - Local mode (default): detects Windows 11 or Windows Server 2025 automatically and forwards
    all arguments to the matching OS Run-Hardening.ps1 wrapper.
  - Remote mode (-ComputerName or -Session): stages the read-only Common + OS/Baseline data onto
    each target via WinRM (Invoke-Command), runs Audit/Apply locally on the target (keeping any
    backups on the target machine), cleans up temporary staging files, saves per-machine reports
    under -ReportDir, and generates a combined multi-machine rollup report (HTML + JSON).
.EXAMPLE
  .\Invoke-Hardening.ps1 -Profile Recommended -Language bg
  .\Invoke-Hardening.ps1 -ComputerName SRV01,SRV02 -Profile Recommended -ReportDir .\fleet-reports
  .\Invoke-Hardening.ps1 -Session $sessions -Baseline Auto -Mode Audit -ReportDir .\fleet-reports -Language bg
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$ComputerName,
    [System.Management.Automation.Runspaces.PSSession[]]$Session,
    [PSCredential]$Credential,
    [int]$ThrottleLimit = 8,
    [ValidateSet('Audit', 'Apply', 'Rollback')][string]$Mode = 'Audit',
    [Alias('Profile')][string]$HardeningProfile,
    [string]$ProfileFile,
    [string]$ExceptionFile,
    [string[]]$Baseline,
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [switch]$Policy,
    [ValidateSet('Audit', 'Account', 'Right')][string[]]$PolicyType = @('Audit', 'Account'),
    [ValidateSet('Member', 'DC')][string]$Role = 'Member',
    [switch]$Modular,
    [string[]]$RuleType,
    [switch]$Review,
    [switch]$NoPrompt,
    [string]$SavePlan,
    [string]$ApplyPlan,
    [string]$BackupFile,
    [string]$BackupDir,
    [switch]$ListBackups,
    [switch]$Latest,
    [string[]]$BackupRoot,
    [int]$RemoveBackupsOlderThan,
    [switch]$SkipRestorePoint,
    [ValidateSet('Combined', 'PerRule')][string]$ExportGpo,
    [switch]$ExportIntune,
    [string]$ExportDir,
    [string]$ReportDir,
    [ValidateSet('Html', 'Json', 'Cklb')][string[]]$ReportFormat = @('Html', 'Json', 'Cklb'),
    [ValidateSet('en', 'bg')][string]$Language = 'en',
    [switch]$PassThru
)
$ErrorActionPreference = 'Stop'

# Dot-sourcing a script that has its own param() block resets same-named variables here:
# Export-HardeningReport.ps1 declares $Mode, $Language and $PassThru, which turned every
# -Mode Apply into an Audit. Keep this script's parameters across the dot-sourcing.
$ownParams = @{}
foreach ($pn in $MyInvocation.MyCommand.Parameters.Keys) {
    $pv = Get-Variable -Name $pn -Scope Local -ErrorAction SilentlyContinue
    if ($pv) { $ownParams[$pn] = $pv.Value }
}
. (Join-Path $PSScriptRoot 'Get-SystemEnvironment.ps1')
. (Join-Path $PSScriptRoot 'Get-HardeningProfile.ps1')
. (Join-Path $PSScriptRoot 'Get-HardeningBackup.ps1')
. (Join-Path $PSScriptRoot 'Export-HardeningReport.ps1')
foreach ($pn in $ownParams.Keys) {
    # Only what the dot-sourcing changed: re-assigning an unbound [ValidateSet] parameter its
    # empty value would fail validation.
    $now = Get-Variable -Name $pn -Scope Local -ValueOnly -ErrorAction SilentlyContinue
    if (("$now" -cne "$($ownParams[$pn])") -or ($null -eq $now) -ne ($null -eq $ownParams[$pn])) {
        Set-Variable -Name $pn -Value $ownParams[$pn] -Scope Local
    }
}
Remove-Variable -Name ownParams, pn, pv, now -ErrorAction SilentlyContinue

# ---------- pure helpers (unit-testable; dot-source guard below) ----------
function Resolve-TargetOsFromEnvironment {
    param(
        [Parameter(Mandatory)]$Environment,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $isServer = [bool]$Environment.IsServer
    $build = [int]$Environment.Build
    if ($isServer) {
        if ($build -ge 26100) {
            return [pscustomobject]@{ TargetOS = 'Server2025'; OsFolderName = 'Windows Server 2025'; Supported = $true; Reason = '' }
        }
        if ($build -ge 20348) {
            return [pscustomobject]@{ TargetOS = 'Server2022'; OsFolderName = 'Windows Server 2022'; Supported = $true; Reason = '' }
        }
        if ($build -ge 17763) {
            return [pscustomobject]@{ TargetOS = 'Server2019'; OsFolderName = 'Windows Server 2019'; Supported = $true; Reason = '' }
        }
        if ($build -ge 14393) {
            return [pscustomobject]@{ TargetOS = 'Server2016'; OsFolderName = 'Windows Server 2016'; Supported = $true; Reason = '' }
        }
        $reason = if ($Language -eq 'bg') {
            "Неподдържана версия на Windows Server (build $build; изисква се 14393+)."
        } else {
            "Unsupported Windows Server version (build $build; requires 14393+)."
        }
        return [pscustomobject]@{ TargetOS = $null; OsFolderName = $null; Supported = $false; Reason = $reason }
    }

    if ($build -ge 22000) {
        return [pscustomobject]@{ TargetOS = 'Windows11'; OsFolderName = 'Windows 11'; Supported = $true; Reason = '' }
    }
    if ($build -ge 10240) {
        return [pscustomobject]@{ TargetOS = 'Windows10'; OsFolderName = 'Windows 10'; Supported = $true; Reason = '' }
    }
    $reason = if ($Language -eq 'bg') {
        "Неподдържана клиентска версия на Windows (build $build; изисква се Windows 10/11 build 10240+)."
    } else {
        "Unsupported Windows client version (build $build; requires Windows 10/11 build 10240+)."
    }
    return [pscustomobject]@{ TargetOS = $null; OsFolderName = $null; Supported = $false; Reason = $reason }
}

function Resolve-RemoteTargetList {
    param(
        [string[]]$ComputerName,
        [object[]]$Session
    )
    $targets = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($s in @($Session)) {
        if ($null -eq $s) { continue }
        $label = if ($s.PSObject.Properties.Name -contains 'ComputerName' -and $s.ComputerName) { "$($s.ComputerName)".Trim() } else { "Session-$($targets.Count + 1)" }
        if ($seen.Add($label)) {
            $targets.Add([pscustomobject]@{ Kind = 'Session'; Name = $label; Session = $s })
        }
    }
    foreach ($c in @($ComputerName)) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $clean = $c.Trim()
        if ($seen.Add($clean)) {
            $targets.Add([pscustomobject]@{ Kind = 'ComputerName'; Name = $clean; Session = $null })
        }
    }
    return @($targets)
}

# Backup artifact name pattern and Test-HardeningBackupArtifactName live in Get-HardeningBackup.ps1.

function Test-RemoteStageExcludedPath {
    <#
      True for files under generated, git-ignored folders of Microsoft\ (backups, reports, exports,
      round-trip results) that must not be copied to remote targets. RelativePath is relative to
      Microsoft\ with / or \ separators; only folder names are checked, not the file name.
    #>
    param([Parameter(Mandatory)][string]$RelativePath)
    $segments = @($RelativePath -split '[\\/]' | Where-Object { $_ })
    if ($segments.Count -le 1) { return $false }
    foreach ($s in $segments[0..($segments.Count - 2)]) {
        if ($s -match '^(report-|vm-roundtrip-|policy-backup-|modular-backup-|gpo-export-|intune-export-|fleet-|stig-updates$)') { return $true }
    }
    return $false
}

function Get-RemoteModeError {
    <# Bilingual error for a remote request the remote path cannot run; $null when it is valid. #>
    param(
        [Parameter(Mandatory)][string]$Mode,
        [int]$TargetCount,
        [string]$BackupFile,
        [string]$BackupDir,
        [bool]$Latest = $false,
        [bool]$Unsupported,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $bg = ($Language -eq 'bg')
    if ($Unsupported) {
        if ($bg) { return 'Отдалеченото изпълнение (-ComputerName/-Session) поддържа -Mode Audit, Apply (с -WhatIf) и Rollback. Използвайте -Review, -ApplyPlan, -ExportGpo, -ExportIntune, -ListBackups и -RemoveBackupsOlderThan локално.' }
        return 'Remote execution (-ComputerName/-Session) supports -Mode Audit, Apply (with -WhatIf) and Rollback. Run -Review, -ApplyPlan, -ExportGpo, -ExportIntune, -ListBackups, and -RemoveBackupsOlderThan locally.'
    }
    if ($Latest -and $Mode -ne 'Rollback') {
        if ($bg) { return '-Latest може да се използва само заедно с -Mode Rollback.' }
        return '-Latest can only be used together with -Mode Rollback.'
    }
    if ($Mode -eq 'Rollback') {
        if ($TargetCount -ne 1) {
            if ($bg) { return 'Отдалечен Rollback работи с точно една машина: архивът е различен на всяка машина.' }
            return 'Remote Rollback works on exactly one target: each machine has its own backup.'
        }
        if ($Latest -and (-not [string]::IsNullOrWhiteSpace($BackupFile) -or -not [string]::IsNullOrWhiteSpace($BackupDir))) {
            if ($bg) { return '-Latest не може да се комбинира с -BackupFile или -BackupDir.' }
            return '-Latest cannot be combined with -BackupFile or -BackupDir.'
        }
        if (-not $Latest -and [string]::IsNullOrWhiteSpace($BackupFile) -and [string]::IsNullOrWhiteSpace($BackupDir)) {
            if ($bg) { return 'Отдалечен Rollback изисква -BackupFile, -BackupDir (пътя на целевата машина, показан след Apply) или -Latest.' }
            return 'Remote Rollback needs -BackupFile or -BackupDir with the path on the target (shown after Apply), or -Latest.'
        }
    }
    return $null
}

function ConvertTo-RemoteExecutionSummary {
    param(
        [object[]]$HostResults,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $list = @($HostResults | Where-Object { $null -ne $_ })
    $succeeded = @($list | Where-Object { [bool]$_.Succeeded })
    $failed = @($list | Where-Object { -not [bool]$_.Succeeded })
    $reports = @($succeeded | Where-Object { $null -ne $_.ReportDocument } | ForEach-Object { $_.ReportDocument })
    $rollup = if ($reports.Count -gt 0) {
        Merge-HardeningMachineReport -Reports $reports -Language $Language
    } else { $null }

    return [pscustomobject]@{
        TotalHosts     = $list.Count
        SucceededCount = $succeeded.Count
        FailedCount    = $failed.Count
        HostResults    = $list
        RollupDocument = $rollup
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests

$microsoftRoot = Split-Path -Parent $PSScriptRoot
$remoteTargets = @(Resolve-RemoteTargetList -ComputerName $ComputerName -Session $Session)   # @(): one target has no .Count in 5.1

# ---------- LOCAL EXECUTION (auto-detect OS) ----------
if ($remoteTargets.Count -eq 0) {
    $envInfo = Get-HardeningEnvironment
    $osMatch = Resolve-TargetOsFromEnvironment -Environment $envInfo -Language $Language
    if (-not $osMatch.Supported) {
        throw $osMatch.Reason
    }
    $wrapper = Join-Path (Join-Path $microsoftRoot $osMatch.OsFolderName) 'Run-Hardening.ps1'
    if (-not (Test-Path -LiteralPath $wrapper)) {
        throw "OS wrapper not found: $wrapper"
    }

    $fwd = @{ Mode = $Mode; Language = $Language }
    if ($HardeningProfile)      { $fwd.HardeningProfile = $HardeningProfile }
    if ($ProfileFile)           { $fwd.ProfileFile = $ProfileFile }
    if ($ExceptionFile)         { $fwd.ExceptionFile = $ExceptionFile }
    if ($PSBoundParameters.ContainsKey('Baseline')) { $fwd.Baseline = $Baseline }
    if ($Severity)              { $fwd.Severity = $Severity }
    if ($Policy)                { $fwd.Policy = $true; $fwd.PolicyType = $PolicyType }
    if ($osMatch.TargetOS -like 'Server*' -and $PSBoundParameters.ContainsKey('Role')) { $fwd.Role = $Role }
    if ($Modular)               { $fwd.Modular = $true }
    if ($RuleType)              { $fwd.RuleType = $RuleType }
    if ($Review)                { $fwd.Review = $true }
    if ($NoPrompt)              { $fwd.NoPrompt = $true }
    if ($SavePlan)              { $fwd.SavePlan = $SavePlan }
    if ($ApplyPlan)             { $fwd.ApplyPlan = $ApplyPlan }
    if ($BackupFile)            { $fwd.BackupFile = $BackupFile }
    if ($BackupDir)             { $fwd.BackupDir = $BackupDir }
    if ($ListBackups)           { $fwd.ListBackups = $true }
    if ($Latest)                { $fwd.Latest = $true }
    if ($PSBoundParameters.ContainsKey('BackupRoot')) { $fwd.BackupRoot = $BackupRoot }
    if ($PSBoundParameters.ContainsKey('RemoveBackupsOlderThan')) { $fwd.RemoveBackupsOlderThan = $RemoveBackupsOlderThan }
    if ($SkipRestorePoint)      { $fwd.SkipRestorePoint = $true }
    if ($ExportGpo)             { $fwd.ExportGpo = $ExportGpo }
    if ($ExportIntune)          { $fwd.ExportIntune = $true }
    if ($ExportDir)             { $fwd.ExportDir = $ExportDir }
    if ($ReportDir)             { $fwd.ReportDir = $ReportDir; $fwd.ReportFormat = $ReportFormat }
    if ($WhatIfPreference)      { $fwd.WhatIf = $true }

    & $wrapper @fwd
    return
}

# ---------- REMOTE WINRM EXECUTION ----------
$remoteErr = Get-RemoteModeError -Mode $Mode -TargetCount $remoteTargets.Count -BackupFile $BackupFile -BackupDir $BackupDir `
    -Latest ([bool]$Latest) `
    -Unsupported ([bool]($Review -or $ApplyPlan -or $ExportGpo -or $ExportIntune -or $ListBackups -or $PSBoundParameters.ContainsKey('RemoveBackupsOlderThan'))) -Language $Language
if ($remoteErr) { throw $remoteErr }

$resolvedRemoteExceptionFile = if (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) {
    Resolve-HardeningExceptionFile -ExceptionFile $ExceptionFile -Language $Language
} else { $null }
$remoteExceptionRelPath = if ($resolvedRemoteExceptionFile) { 'Common/_remote-exceptions.csv' } else { $null }

if ([string]::IsNullOrWhiteSpace($ReportDir)) {
    $ReportDir = Join-Path $PSScriptRoot ("report-fleet-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null

# Bundle only the required Microsoft/ scripts and CSVs into a temporary zip for clean transfer over WinRM
$stageZip = Join-Path ([IO.Path]::GetTempPath()) ("hardening-stage-{0}.zip" -f [guid]::NewGuid())
$stageBytes = $null
$createdSessions = [System.Collections.Generic.List[object]]::new()
$hostResults = [System.Collections.Generic.List[object]]::new()

try {
    # Windows PowerShell 5.1 does not load System.IO.Compression (ZipArchiveMode) with FileSystem.
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip =[IO.Compression.ZipFile]::Open($stageZip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($sub in @('Common', 'Baselines')) {
            $subPath = Join-Path $microsoftRoot $sub
            if (-not (Test-Path -LiteralPath $subPath)) { continue }
            foreach ($f in (Get-ChildItem -LiteralPath $subPath -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psd1', '.csv' })) {
                $rel = $f.FullName.Substring($microsoftRoot.Length + 1).Replace('\', '/')
                if (Test-RemoteStageExcludedPath -RelativePath $rel) { continue }   # local backups/reports stay here
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $rel)
            }
        }
        foreach ($osSub in @('Windows 10', 'Windows 11', 'Windows Server 2016', 'Windows Server 2019', 'Windows Server 2022', 'Windows Server 2025')) {
            $subPath = Join-Path $microsoftRoot $osSub
            if (-not (Test-Path -LiteralPath $subPath)) { continue }
            foreach ($f in (Get-ChildItem -LiteralPath $subPath -File | Where-Object { $_.Extension -in '.ps1', '.csv' })) {
                $rel = $f.FullName.Substring($microsoftRoot.Length + 1).Replace('\', '/')
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $rel)
            }
        }
        if ($resolvedRemoteExceptionFile) {
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $resolvedRemoteExceptionFile, $remoteExceptionRelPath)
        }
    } finally { $zip.Dispose() }
    $stageBytes = [IO.File]::ReadAllBytes($stageZip)

    $activeSessions = [System.Collections.Generic.List[object]]::new()
    foreach ($t in $remoteTargets) {
        if ($t.Kind -eq 'Session') {
            $activeSessions.Add($t.Session)
        } else {
            try {
                $nsParams = @{ ComputerName = $t.Name; ErrorAction = 'Stop' }
                if ($Credential) { $nsParams.Credential = $Credential }
                $s = New-PSSession @nsParams
                $createdSessions.Add($s)
                $activeSessions.Add($s)
            } catch {
                $hostResults.Add([pscustomobject]@{
                    ComputerName   = $t.Name
                    Succeeded      = $false
                    Error          = $_.Exception.Message
                    ReportDocument = $null
                    ReportPath     = $null
                })
            }
        }
    }

    if ($activeSessions.Count -gt 0) {
        $remoteBlock = {
            param($ZipBytes, $RunArgs)
            $ErrorActionPreference = 'Stop'
            $tmpRoot = Join-Path $env:TEMP ("HardeningRemote_{0}" -f [guid]::NewGuid().ToString('N'))
            $zipFile = "$tmpRoot.zip"
            $outRep  = Join-Path $tmpRoot 'out-report'
            $result = $null
            $kept = @()
            $keepError = ''
            try {
                [IO.File]::WriteAllBytes($zipFile, $ZipBytes)
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                [IO.Compression.ZipFile]::ExtractToDirectory($zipFile, $tmpRoot)

                # Client Windows defaults to Restricted: allow the staged scripts for this remote
                # process only (a policy set by GPO still wins and is reported as the error).
                try { Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop } catch { $null = $_ }
                $invPath = Join-Path $tmpRoot 'Common\Invoke-Hardening.ps1'
                $splat = @{
                    Mode         = $RunArgs.Mode
                    ReportDir    = $outRep
                    ReportFormat = @('Json')
                    Language     = $RunArgs.Language
                }
                if ($RunArgs.Profile)    { $splat.HardeningProfile = $RunArgs.Profile }
                if ($RunArgs.Baseline)   { $splat.Baseline = $RunArgs.Baseline }
                if ($RunArgs.Severity)   { $splat.Severity = $RunArgs.Severity }
                if ($RunArgs.Policy)     { $splat.Policy = $true; $splat.PolicyType = $RunArgs.PolicyType }
                if ($RunArgs.Modular)    { $splat.Modular = $true }
                if ($RunArgs.RuleType)   { $splat.RuleType = $RunArgs.RuleType }
                if ($RunArgs.WhatIf)     { $splat.WhatIf = $true }
                if ($RunArgs.BackupFile) { $splat.BackupFile = $RunArgs.BackupFile }
                if ($RunArgs.BackupDir)  { $splat.BackupDir = $RunArgs.BackupDir }
                if ($RunArgs.Latest)     {
                    $splat.Latest = $true
                    $splat.BackupRoot = @((Join-Path $env:ProgramData 'Hardening\Backups'))
                }
                if ($RunArgs.RemoteExceptionRelPath) { $splat.ExceptionFile = (Join-Path $tmpRoot $RunArgs.RemoteExceptionRelPath) }

                & $invPath @splat 6>$null
                $jsonFile = Join-Path $outRep 'hardening-report.json'
                $jsonRaw = if (Test-Path -LiteralPath $jsonFile) { Get-Content -LiteralPath $jsonFile -Raw -Encoding UTF8 } else { $null }
                $result = [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Succeeded    = $true
                    Error        = ''
                    ReportJson   = $jsonRaw
                }
            } catch {
                $result = [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Succeeded    = $false
                    Error        = $_.Exception.Message
                    ReportJson   = $null
                }
            } finally {
                # The engines wrote their backups next to their scripts, inside $tmpRoot: keep them
                # (also after a failed Apply) in a folder only Administrators and SYSTEM can touch,
                # because Rollback writes a registry backup's values back into HKLM.
                $deleteStage = $true
                try {
                    $found = @(Get-ChildItem -LiteralPath (Join-Path $tmpRoot 'Common') -Force -ErrorAction SilentlyContinue |
                        Where-Object { $_.Name -match $RunArgs.BackupPattern })
                    if ($found.Count -gt 0) {
                        $keepRoot = Join-Path $env:ProgramData 'Hardening\Backups'
                        New-Item -ItemType Directory -Force -Path $keepRoot | Out-Null
                        $null = & icacls.exe $keepRoot /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F'
                        if ($LASTEXITCODE -ne 0) { throw "icacls $keepRoot failed (exit $LASTEXITCODE)" }
                        $kept = @(foreach ($f in $found) {
                            $dest = Join-Path $keepRoot $f.Name
                            if (Test-Path -LiteralPath $dest) { $dest = Join-Path $keepRoot ('{0}-{1}' -f $f.Name, [guid]::NewGuid().ToString('N').Substring(0, 8)) }
                            Move-Item -LiteralPath $f.FullName -Destination $dest -ErrorAction Stop
                            # A move keeps the staging folder's ACL: take the folder's instead.
                            $null = & icacls.exe $dest /reset /T /Q
                            $dest
                        })
                    }
                } catch {
                    $deleteStage = $false
                    $keepError = if ($RunArgs.Language -eq 'bg') {
                        "Архивите не бяха преместени ($($_.Exception.Message)); остават в $tmpRoot\Common"
                    } else {
                        "Backups could not be moved ($($_.Exception.Message)); they are still in $tmpRoot\Common"
                    }
                }
                Remove-Item -LiteralPath $zipFile -Force -ErrorAction SilentlyContinue
                if ($deleteStage) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
            }
            $result | Add-Member -NotePropertyName BackupPaths -NotePropertyValue @($kept)
            $result | Add-Member -NotePropertyName BackupError -NotePropertyValue $keepError
            return $result
        }

        $runArgs = @{
            Mode       = $Mode
            Profile    = $HardeningProfile
            Baseline   = if ($PSBoundParameters.ContainsKey('Baseline')) { @($Baseline) } else { $null }
            Severity   = $Severity
            Policy     = [bool]$Policy
            PolicyType = $PolicyType
            Modular    = [bool]$Modular
            RuleType   = $RuleType
            WhatIf     = [bool]$WhatIfPreference
            Language   = $Language
            BackupFile = $BackupFile
            BackupDir  = $BackupDir
            Latest     = [bool]$Latest
            RemoteExceptionRelPath = $remoteExceptionRelPath
            BackupPattern = $script:HardeningBackupNamePattern
        }

        $rawRes = Invoke-Command -Session @($activeSessions) -ScriptBlock $remoteBlock -ArgumentList $stageBytes, $runArgs -ThrottleLimit $ThrottleLimit
        foreach ($rr in @($rawRes)) {
            $doc = $null
            $savedPath = $null
            if ($rr.Succeeded -and $rr.ReportJson) {
                $doc = $rr.ReportJson | ConvertFrom-Json
                $hostDir = Join-Path $ReportDir $rr.ComputerName
                New-Item -ItemType Directory -Force -Path $hostDir | Out-Null
                $savedPath = Join-Path $hostDir 'hardening-report.json'
                [IO.File]::WriteAllText($savedPath, $rr.ReportJson, [Text.UTF8Encoding]::new($false))
                if ($ReportFormat -contains 'Html') {
                    $htmlPath = Join-Path $hostDir 'hardening-report.html'
                    [IO.File]::WriteAllText($htmlPath, (ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language $Language), [Text.UTF8Encoding]::new($false))
                }
            }
            $hostResults.Add([pscustomobject]@{
                ComputerName   = $rr.ComputerName
                Succeeded      = [bool]$rr.Succeeded
                Error          = "$($rr.Error)"
                ReportDocument = $doc
                ReportPath     = $savedPath
                BackupPaths    = @($rr.BackupPaths | Where-Object { $_ })
                BackupError    = "$($rr.BackupError)"
            })
        }
    }
} finally {
    Remove-Item -LiteralPath $stageZip -Force -ErrorAction SilentlyContinue
    foreach ($cs in $createdSessions) {
        Remove-PSSession -Session $cs -ErrorAction SilentlyContinue
    }
}

$summary = ConvertTo-RemoteExecutionSummary -HostResults @($hostResults) -Language $Language
if ($null -ne $summary.RollupDocument) {
    $rollJson = Join-Path $ReportDir 'rollup-report.json'
    $rollHtml = Join-Path $ReportDir 'rollup-report.html'
    [IO.File]::WriteAllText($rollJson, ($summary.RollupDocument | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($rollHtml, (ConvertTo-HardeningHtmlReport -ReportDocument $summary.RollupDocument -Language $Language), [Text.UTF8Encoding]::new($false))
}

$hdrMsg = if ($Language -eq 'bg') {
    "Отдалечено изпълнение завърши: $($summary.SucceededCount)/$($summary.TotalHosts) успешни | Отчети: $ReportDir"
} else {
    "Remote execution finished: $($summary.SucceededCount)/$($summary.TotalHosts) succeeded | Reports: $ReportDir"
}
Write-Host $hdrMsg -ForegroundColor Cyan
foreach ($hr in $summary.HostResults) {
    if ($hr.Succeeded) {
        $pct = if ($hr.ReportDocument) { "$($hr.ReportDocument.Summary.Overall.CompliancePercent)%" } else { '-' }
        Write-Host "  [OK] $($hr.ComputerName) ($pct)" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] $($hr.ComputerName): $($hr.Error)" -ForegroundColor Red
    }
    $bkLabel = if ($Language -eq 'bg') { 'архив на машината' } else { 'backup on the target' }
    foreach ($bp in @($hr.BackupPaths | Where-Object { $_ })) {
        Write-Host "      $bkLabel`: $bp" -ForegroundColor Yellow
    }
    if ($hr.BackupError) { Write-Host "      $($hr.BackupError)" -ForegroundColor Red }
}
if ($Mode -eq 'Apply' -and @($summary.HostResults | Where-Object { @($_.BackupPaths).Count -gt 0 }).Count -gt 0) {
    $rbHint = if ($Language -eq 'bg') {
        'Rollback за една машина: -ComputerName <машина> -Mode Rollback -BackupFile <backup-*.json> (или -Policy/-Modular -BackupDir <папка>)'
    } else {
        'Rollback one machine: -ComputerName <host> -Mode Rollback -BackupFile <backup-*.json> (or -Policy/-Modular -BackupDir <folder>)'
    }
    Write-Host $rbHint -ForegroundColor Cyan
}

if ($PassThru) { return $summary }
