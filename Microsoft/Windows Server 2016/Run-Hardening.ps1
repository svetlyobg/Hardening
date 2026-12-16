<#
  Windows Server 2016 (shared rules also fit 2022) - thin wrapper around the common engines.
  Default is Audit (no changes).
    .\Run-Hardening.ps1                                  # registry rules, audit only
    .\Run-Hardening.ps1 -Baseline Firewall,Defender      # OS STIG + selected baselines (or Auto / None)
    .\Run-Hardening.ps1 -Profile Recommended             # preset from Common\profiles.psd1
    .\Run-Hardening.ps1 -Policy                          # audit policy & account policy (needs Administrator)
    .\Run-Hardening.ps1 -Policy -Role DC                 # domain controller rule set
    .\Run-Hardening.ps1 -Modular                         # modular rules (Service, Feature, Firewall, Defender, SecurityState)
    .\Run-Hardening.ps1 -Review -Profile Recommended     # unified diff + Risk table across all engines, prompt Y/N
    .\Run-Hardening.ps1 -Review -NoPrompt -SavePlan .\plan.json
    .\Run-Hardening.ps1 -ApplyPlan .\plan.json           # apply only planned rows (with stale-value & rule checks)
    .\Run-Hardening.ps1 -Mode Apply -Profile Basic -WhatIf
    .\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-YYYYMMDD-HHMMSS.json
    .\Run-Hardening.ps1 -Policy -Mode Rollback -BackupDir ..\Common\policy-backup-YYYYMMDD-HHMMSS
    .\Run-Hardening.ps1 -Modular -Mode Rollback -BackupDir ..\Common\modular-backup-YYYYMMDD-HHMMSS
  Without -Policy / -Modular / -Review / -ApplyPlan only the registry engine runs.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Audit', 'Apply', 'Rollback')][string]$Mode = 'Audit',
    [Alias('Profile')][string]$HardeningProfile,
    [string]$ProfileFile,
    [string]$ExceptionFile,
    [string[]]$Baseline,
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [string]$BackupFile,
    [switch]$Policy,
    [ValidateSet('Audit', 'Account', 'Right')][string[]]$PolicyType = @('Audit', 'Account'),
    [ValidateSet('Member', 'DC')][string]$Role = 'Member',
    [switch]$Modular,
    [string[]]$RuleType,
    [switch]$Review,
    [switch]$NoPrompt,
    [string]$SavePlan,
    [string]$ApplyPlan,
    [string]$BackupDir,
    [switch]$SkipRestorePoint,
    [ValidateSet('Combined', 'PerRule')][string]$ExportGpo,
    [switch]$ExportIntune,
    [string]$ExportDir,
    [string]$ReportDir,
    [ValidateSet('Html', 'Json', 'Cklb')][string[]]$ReportFormat = @('Html', 'Json', 'Cklb'),
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

# Validate mutually exclusive modes and dependent parameters
$exclusiveCount = @($Review.IsPresent, [bool]$ApplyPlan, ($Mode -eq 'Rollback'), [bool]$ExportGpo, $ExportIntune.IsPresent | Where-Object { $_ }).Count
if ($exclusiveCount -gt 1) {
    $errMsg = if ($Language -eq 'bg') {
        '-Review, -ApplyPlan, -Mode Rollback, -ExportGpo и -ExportIntune са взаимно изключващи се — изберете само едно.'
    } else {
        '-Review, -ApplyPlan, -Mode Rollback, -ExportGpo, and -ExportIntune are mutually exclusive - choose only one.'
    }
    throw $errMsg
}
if (($SavePlan -or $NoPrompt) -and -not $Review) {
    $errMsg = if ($Language -eq 'bg') {
        '-SavePlan и -NoPrompt могат да се използват само заедно с -Review.'
    } else {
        '-SavePlan and -NoPrompt can only be used together with -Review.'
    }
    throw $errMsg
}
if ($Mode -eq 'Apply' -and ($Review -or $ApplyPlan)) {
    $errMsg = if ($Language -eq 'bg') {
        '-Review / -ApplyPlan сами определят дали да приложат промените — не ги комбинирайте с -Mode Apply.'
    } else {
        '-Review / -ApplyPlan decide by themselves whether to apply; do not combine them with -Mode Apply.'
    }
    throw $errMsg
}
if ($Policy -and $Modular -and -not $Review -and -not $ApplyPlan) {
    $errMsg = if ($Language -eq 'bg') {
        'Изберете -Policy или -Modular поотделно, или използвайте -Review за комбиниран преглед.'
    } else {
        'Choose -Policy or -Modular separately, or use -Review for a combined run.'
    }
    throw $errMsg
}

# Detect OS/edition/build/role and warn if this system does not match Windows Server 2016
. (Join-Path $PSScriptRoot '..\Common\Get-SystemEnvironment.ps1')
. (Join-Path $PSScriptRoot '..\Common\Get-HardeningProfile.ps1')

$resolvedExceptionFile = Resolve-HardeningExceptionFile -ExceptionFile $ExceptionFile -DefaultDir $PSScriptRoot -Language $Language

$availBaselines = @(Get-AvailableBaseline -Language $Language)
if ($PSBoundParameters.ContainsKey('Baseline')) {
    $null = Resolve-RequestedBaseline -Requested $Baseline -Available $availBaselines -Language $Language
}

$compatMode = if ($ApplyPlan) { 'Apply' } else { $Mode }
$compat = Test-HardeningCompatibility -TargetOS Server2016 -Mode $compatMode -Role $Role -Policy:$Policy -Language $Language

# Load and validate profile from profiles.psd1 (unless overridden by explicit flags)
$effectiveBaselines = if ($PSBoundParameters.ContainsKey('Baseline')) { @($Baseline) } else { @() }
$asrMode = ''
if ($HardeningProfile) {
    $profPath = if ($ProfileFile) { $ProfileFile } else { Join-Path $PSScriptRoot '..\Common\profiles.psd1' }
    $knownBaselineNames = @($availBaselines | ForEach-Object { $_.Name })
    $profCfg = Import-HardeningProfileConfig -Path $profPath -KnownBaselines $knownBaselineNames -Language $Language
    $resolved = Resolve-HardeningProfile -Config $profCfg -ProfileName $HardeningProfile `
        -ExplicitSeverity $(if ($PSBoundParameters.ContainsKey('Severity')) { $Severity } else { @() }) `
        -ExplicitPolicyType $(if ($PSBoundParameters.ContainsKey('PolicyType')) { $PolicyType } else { @() }) `
        -ExplicitRuleType $(if ($PSBoundParameters.ContainsKey('RuleType')) { $RuleType } else { @() }) `
        -ExplicitBaseline $(if ($PSBoundParameters.ContainsKey('Baseline')) { $Baseline } else { @() }) `
        -KnownBaselines $knownBaselineNames `
        -Language $Language
    $Severity           = $resolved.Severity
    $PolicyType         = $resolved.PolicyType
    $RuleType           = $resolved.RuleType
    $effectiveBaselines = @($resolved.Baselines)
    $asrMode            = "$($resolved.AsrMode)"
}

if ($Review -or $ApplyPlan) {
    $splat = @{
        TargetOS   = 'Server2016'
        OsDir      = $PSScriptRoot
        PolicyType = $PolicyType
        Role       = $Role
        Language   = $Language
    }
    if ($HardeningProfile)              { $splat.ProfileName = $HardeningProfile }
    if ($ProfileFile)                   { $splat.ProfileFile = $ProfileFile }
    if ($resolvedExceptionFile)         { $splat.ExceptionFile = $resolvedExceptionFile }
    if ($Severity)                      { $splat.Severity = $Severity }
    if ($RuleType)                      { $splat.RuleType = $RuleType }
    if ($effectiveBaselines.Count -gt 0){ $splat.Baseline = $effectiveBaselines }
    if ($asrMode)                       { $splat.AsrMode = $asrMode }
    if ($Review)                        { $splat.Review = $true }
    if ($NoPrompt)                      { $splat.NoPrompt = $true }
    if ($SavePlan)                      { $splat.SavePlan = $SavePlan }
    if ($ApplyPlan)                     { $splat.ApplyPlan = $ApplyPlan }
    if ($ReportDir)                     { $splat.ReportDir = $ReportDir; $splat.ReportFormat = $ReportFormat }
    if ($SkipRestorePoint)              { $splat.SkipRestorePoint = $true }
    if ($WhatIfPreference)              { $splat.WhatIf = $true }
    & (Join-Path $PSScriptRoot '..\Common\Invoke-ReviewAndPlan.ps1') @splat
    return
}

$resolvedBaselines = Resolve-RequestedBaseline -Requested $effectiveBaselines -Available $availBaselines -Environment $compat.Environment -Language $Language
$osFiles = @('stig-settings.csv', 'custom-settings.csv' | ForEach-Object { Join-Path $PSScriptRoot $_ } | Where-Object { Test-Path -LiteralPath $_ })
$regSets = @(@{ Set = 'OS'; Files = $osFiles })
foreach ($ab in @($resolvedBaselines.Applicable)) {
    if ($ab.CsvFiles.Count -gt 0) {
        $regSets += @{ Set = $ab.Name; Files = $ab.CsvFiles }
    }
}

if ($ExportGpo) {
    $splat = @{ SettingsSets = $regSets; PolicyFile = (Join-Path $PSScriptRoot 'policy-settings.csv'); ExportMode = $ExportGpo; TargetOS = 'Server2016'; Type = $PolicyType; Role = $Role; Language = $Language }
    if ($Severity)  { $splat.Severity = $Severity }
    if ($asrMode)   { $splat.AsrMode = $asrMode }
    if ($ExportDir) { $splat.OutDir = $ExportDir }
    if ($resolvedExceptionFile) { $splat.ExceptionFile = $resolvedExceptionFile }
    & (Join-Path $PSScriptRoot '..\Common\Export-HardeningGpo.ps1') @splat
    return
}

if ($ExportIntune) {
    $splat = @{ SettingsSets = $regSets; TargetOS = 'Server2016'; Language = $Language }
    if ($Severity)  { $splat.Severity = $Severity }
    if ($asrMode)   { $splat.AsrMode = $asrMode }
    if ($ExportDir) { $splat.OutDir = $ExportDir }
    if ($resolvedExceptionFile) { $splat.ExceptionFile = $resolvedExceptionFile }
    & (Join-Path $PSScriptRoot '..\Common\Export-HardeningIntune.ps1') @splat
    return
}

if ($Modular) {
    $modFiles = [System.Collections.Generic.List[string]]::new()
    $osMod = Join-Path $PSScriptRoot 'modular-settings.csv'
    if (Test-Path -LiteralPath $osMod) { $modFiles.Add($osMod) }
    foreach ($ab in @($resolvedBaselines.Applicable)) {
        if ($ab.PSObject.Properties.Name -contains 'ModularFile' -and $ab.ModularFile -and (Test-Path -LiteralPath $ab.ModularFile)) {
            $modFiles.Add($ab.ModularFile)
        }
    }
    $splat = @{ RulesFile = @($modFiles); Mode = $Mode; Language = $Language }
    if ($RuleType)         { $splat.RuleType = $RuleType }
    if ($Severity)         { $splat.Severity = $Severity }
    if ($resolvedExceptionFile) { $splat.ExceptionFile = $resolvedExceptionFile }
    if ($BackupDir)        { $splat.BackupDir = $BackupDir }
    if ($SkipRestorePoint) { $splat.SkipRestorePoint = $true }
    if ($WhatIfPreference) { $splat.WhatIf = $true }
    if ($ReportDir)        { $splat.PassThru = $true }
    $modRes = & (Join-Path $PSScriptRoot '..\Common\Invoke-ModularHardening.ps1') @splat
    if ($ReportDir -and $modRes) {
        & (Join-Path $PSScriptRoot '..\Common\Export-HardeningReport.ps1') -Rows @($modRes.Rows) -OutDir $ReportDir -Format $ReportFormat -TargetOS 'Server2016' -ProfileName $HardeningProfile -Mode $Mode -Environment $compat.Environment -Language $Language
    }
    return
}

if ($Policy) {
    $splat = @{ PolicyFile = (Join-Path $PSScriptRoot 'policy-settings.csv'); Mode = $Mode; Type = $PolicyType; Role = $Role; Language = $Language }
    if ($Severity) { $splat.Severity = $Severity }
    if ($resolvedExceptionFile) { $splat.ExceptionFile = $resolvedExceptionFile }
    if ($BackupDir) { $splat.BackupDir = $BackupDir }
    if ($SkipRestorePoint) { $splat.SkipRestorePoint = $true }
    if ($WhatIfPreference) { $splat.WhatIf = $true }
    if ($ReportDir)        { $splat.PassThru = $true }
    $polRes = & (Join-Path $PSScriptRoot '..\Common\Invoke-PolicyHardening.ps1') @splat
    if ($ReportDir -and $polRes) {
        $polNr = Join-Path $PSScriptRoot 'policy-needs-review.csv'
        $nrList = @(if (Test-Path -LiteralPath $polNr) { @([pscustomobject]@{ Set = 'OS'; Path = $polNr }) } else { @() })
        & (Join-Path $PSScriptRoot '..\Common\Export-HardeningReport.ps1') -Rows @($polRes.Rows) -NeedsReviewFiles $nrList -OutDir $ReportDir -Format $ReportFormat -TargetOS 'Server2016' -ProfileName $HardeningProfile -Mode $Mode -Environment $compat.Environment -Language $Language
    }
    return
}

$splat = @{ SettingsSets = $regSets; Mode = $Mode; Language = $Language }
if ($resolvedBaselines.Inapplicable.Count -gt 0) { $splat.InapplicableBaselines = $resolvedBaselines.Inapplicable }
if ($asrMode)          { $splat.AsrMode = $asrMode }
if ($Severity)         { $splat.Severity = $Severity }
if ($resolvedExceptionFile) { $splat.ExceptionFile = $resolvedExceptionFile }
if ($BackupFile)       { $splat.BackupFile = $BackupFile }
if ($SkipRestorePoint) { $splat.SkipRestorePoint = $true }
if ($WhatIfPreference) { $splat.WhatIf = $true }
if ($ReportDir)        { $splat.PassThru = $true }
$regRes = & (Join-Path $PSScriptRoot '..\Common\Invoke-RegistryHardening.ps1') @splat
if ($ReportDir -and $regRes) {
    $nrList = [System.Collections.Generic.List[object]]::new()
    $osNr = Join-Path $PSScriptRoot 'stig-needs-review.csv'
    if (Test-Path -LiteralPath $osNr) { $nrList.Add([pscustomobject]@{ Set = 'OS'; Path = $osNr }) }
    foreach ($ab in @($resolvedBaselines.Applicable)) {
        $bNr = Join-Path $ab.Folder 'stig-needs-review.csv'
        if (Test-Path -LiteralPath $bNr) { $nrList.Add([pscustomobject]@{ Set = $ab.Name; Path = $bNr }) }
    }
    & (Join-Path $PSScriptRoot '..\Common\Export-HardeningReport.ps1') -Rows @($regRes.Rows) -NeedsReviewFiles @($nrList) -OutDir $ReportDir -Format $ReportFormat -TargetOS 'Server2016' -ProfileName $HardeningProfile -Mode $Mode -Environment $compat.Environment -Language $Language
}
