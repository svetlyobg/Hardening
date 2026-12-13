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

. (Join-Path $PSScriptRoot 'Get-SystemEnvironment.ps1')
. (Join-Path $PSScriptRoot 'Get-HardeningProfile.ps1')
. (Join-Path $PSScriptRoot 'Export-HardeningReport.ps1')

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
$remoteTargets = Resolve-RemoteTargetList -ComputerName $ComputerName -Session $Session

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
if ($Review -or $ApplyPlan -or $ExportGpo -or $ExportIntune) {
    $errMsg = if ($Language -eq 'bg') {
        'Отдалеченото изпълнение (-ComputerName/-Session) поддържа -Mode Audit или -Mode Apply (с -WhatIf). Използвайте локален експорт за -ExportGpo/-ExportIntune.'
    } else {
        'Remote execution (-ComputerName/-Session) supports -Mode Audit or -Mode Apply (with -WhatIf). Run -ExportGpo/-ExportIntune locally.'
    }
    throw $errMsg
}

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
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::Open($stageZip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($sub in @('Common', 'Baselines')) {
            $subPath = Join-Path $microsoftRoot $sub
            if (-not (Test-Path -LiteralPath $subPath)) { continue }
            foreach ($f in (Get-ChildItem -LiteralPath $subPath -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psd1', '.csv' })) {
                $rel = $f.FullName.Substring($microsoftRoot.Length + 1).Replace('\', '/')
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
            try {
                [IO.File]::WriteAllBytes($zipFile, $ZipBytes)
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                [IO.Compression.ZipFile]::ExtractToDirectory($zipFile, $tmpRoot)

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

                & $invPath @splat 6>$null
                $jsonFile = Join-Path $outRep 'hardening-report.json'
                $jsonRaw = if (Test-Path -LiteralPath $jsonFile) { Get-Content -LiteralPath $jsonFile -Raw -Encoding UTF8 } else { $null }
                return [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Succeeded    = $true
                    Error        = ''
                    ReportJson   = $jsonRaw
                }
            } catch {
                return [pscustomobject]@{
                    ComputerName = $env:COMPUTERNAME
                    Succeeded    = $false
                    Error        = $_.Exception.Message
                    ReportJson   = $null
                }
            } finally {
                Remove-Item -LiteralPath $zipFile -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
            }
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
}

if ($PassThru) { return $summary }
