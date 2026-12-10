<#
  Windows Server 2025 (shared rules also fit 2022) - thin wrapper around the common engines.
  Default is Audit (no changes).
    .\Run-Hardening.ps1                                  # registry rules, audit only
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
    [string]$ExportDir,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
$ErrorActionPreference = 'Stop'

# Validate mutually exclusive modes and dependent parameters
$exclusiveCount = @($Review.IsPresent, [bool]$ApplyPlan, ($Mode -eq 'Rollback'), [bool]$ExportGpo | Where-Object { $_ }).Count
if ($exclusiveCount -gt 1) {
    $errMsg = if ($Language -eq 'bg') {
        '-Review, -ApplyPlan, -Mode Rollback и -ExportGpo са взаимно изключващи се — изберете само едно.'
    } else {
        '-Review, -ApplyPlan, -Mode Rollback, and -ExportGpo are mutually exclusive - choose only one.'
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

# Detect OS/edition/build/role and warn if this system does not match Windows Server 2025
. (Join-Path $PSScriptRoot '..\Common\Get-SystemEnvironment.ps1')
. (Join-Path $PSScriptRoot '..\Common\Get-HardeningProfile.ps1')
$compatMode = if ($ApplyPlan) { 'Apply' } else { $Mode }
$null = Test-HardeningCompatibility -TargetOS Server2025 -Mode $compatMode -Role $Role -Policy:$Policy -Language $Language

# Load and validate profile from profiles.psd1 (unless overridden by explicit flags)
if ($HardeningProfile) {
    $profPath = if ($ProfileFile) { $ProfileFile } else { Join-Path $PSScriptRoot '..\Common\profiles.psd1' }
    $profCfg = Import-HardeningProfileConfig -Path $profPath -Language $Language
    $resolved = Resolve-HardeningProfile -Config $profCfg -ProfileName $HardeningProfile `
        -ExplicitSeverity $(if ($PSBoundParameters.ContainsKey('Severity')) { $Severity } else { @() }) `
        -ExplicitPolicyType $(if ($PSBoundParameters.ContainsKey('PolicyType')) { $PolicyType } else { @() }) `
        -ExplicitRuleType $(if ($PSBoundParameters.ContainsKey('RuleType')) { $RuleType } else { @() }) `
        -Language $Language
    $Severity   = $resolved.Severity
    $PolicyType = $resolved.PolicyType
    $RuleType   = $resolved.RuleType
}

if ($Review -or $ApplyPlan) {
    $splat = @{
        TargetOS   = 'Server2025'
        OsDir      = $PSScriptRoot
        PolicyType = $PolicyType
        Role       = $Role
        Language   = $Language
    }
    if ($HardeningProfile) { $splat.ProfileName = $HardeningProfile }
    if ($ProfileFile)      { $splat.ProfileFile = $ProfileFile }
    if ($Severity)         { $splat.Severity = $Severity }
    if ($RuleType)         { $splat.RuleType = $RuleType }
    if ($Review)           { $splat.Review = $true }
    if ($NoPrompt)         { $splat.NoPrompt = $true }
    if ($SavePlan)         { $splat.SavePlan = $SavePlan }
    if ($ApplyPlan)        { $splat.ApplyPlan = $ApplyPlan }
    if ($SkipRestorePoint) { $splat.SkipRestorePoint = $true }
    if ($WhatIfPreference) { $splat.WhatIf = $true }
    & (Join-Path $PSScriptRoot '..\Common\Invoke-ReviewAndPlan.ps1') @splat
    return
}

if ($ExportGpo) {
    $files = 'stig-settings.csv', 'custom-settings.csv' | ForEach-Object { Join-Path $PSScriptRoot $_ }
    $splat = @{ SettingsFile = $files; PolicyFile = (Join-Path $PSScriptRoot 'policy-settings.csv'); ExportMode = $ExportGpo; TargetOS = 'Server2025'; Type = $PolicyType; Role = $Role; Language = $Language }
    if ($Severity) { $splat.Severity = $Severity }
    if ($ExportDir) { $splat.OutDir = $ExportDir }
    & (Join-Path $PSScriptRoot '..\Common\Export-HardeningGpo.ps1') @splat
    return
}

if ($Modular) {
    $splat = @{ RulesFile = @((Join-Path $PSScriptRoot 'modular-settings.csv')); Mode = $Mode; Language = $Language }
    if ($RuleType)         { $splat.RuleType = $RuleType }
    if ($Severity)         { $splat.Severity = $Severity }
    if ($BackupDir)        { $splat.BackupDir = $BackupDir }
    if ($SkipRestorePoint) { $splat.SkipRestorePoint = $true }
    if ($WhatIfPreference) { $splat.WhatIf = $true }
    & (Join-Path $PSScriptRoot '..\Common\Invoke-ModularHardening.ps1') @splat
    return
}

if ($Policy) {
    $splat = @{ PolicyFile = (Join-Path $PSScriptRoot 'policy-settings.csv'); Mode = $Mode; Type = $PolicyType; Role = $Role; Language = $Language }
    if ($Severity) { $splat.Severity = $Severity }
    if ($BackupDir) { $splat.BackupDir = $BackupDir }
    if ($SkipRestorePoint) { $splat.SkipRestorePoint = $true }
    if ($WhatIfPreference) { $splat.WhatIf = $true }
    & (Join-Path $PSScriptRoot '..\Common\Invoke-PolicyHardening.ps1') @splat
    return
}

$files = 'stig-settings.csv', 'custom-settings.csv' | ForEach-Object { Join-Path $PSScriptRoot $_ }
$splat = @{ SettingsFile = $files; Mode = $Mode; Language = $Language }
if ($Severity) { $splat.Severity = $Severity }
if ($BackupFile) { $splat.BackupFile = $BackupFile }
if ($SkipRestorePoint) { $splat.SkipRestorePoint = $true }
if ($WhatIfPreference) { $splat.WhatIf = $true }
& (Join-Path $PSScriptRoot '..\Common\Invoke-RegistryHardening.ps1') @splat
