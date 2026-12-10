<#
  Windows Server 2025 (shared rules also fit 2022) - thin wrapper around the common engines.
  Default is Audit (no changes).
    .\Run-Hardening.ps1                                  # registry rules, audit only
    .\Run-Hardening.ps1 -Profile Recommended             # CAT1+CAT2 (registry) or Audit+Account (-Policy)
    .\Run-Hardening.ps1 -Policy                          # + audit policy & account policy (needs Administrator)
    .\Run-Hardening.ps1 -Policy -Role DC                 # domain controller rule set
    .\Run-Hardening.ps1 -Policy -PolicyType Right        # user rights only - read the README first
    .\Run-Hardening.ps1 -Mode Apply -Profile Basic -WhatIf
    .\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-YYYYMMDD-HHMMSS.json
    .\Run-Hardening.ps1 -Policy -Mode Rollback -BackupDir ..\Common\policy-backup-YYYYMMDD-HHMMSS
  Without -Policy only the registry engine runs. With -Policy only the policy engine runs.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Audit', 'Apply', 'Rollback')][string]$Mode = 'Audit',
    [ValidateSet('Basic', 'Recommended', 'Maximum')][string]$Profile,
    [ValidateSet('CAT1', 'CAT2', 'CAT3')][string[]]$Severity,
    [string]$BackupFile,
    [switch]$Policy,
    [ValidateSet('Audit', 'Account', 'Right')][string[]]$PolicyType = @('Audit', 'Account'),
    [ValidateSet('Member', 'DC')][string]$Role = 'Member',
    [string]$BackupDir,
    [switch]$SkipRestorePoint,
    [ValidateSet('Combined', 'PerRule')][string]$ExportGpo,
    [string]$ExportDir,
    [ValidateSet('en', 'bg')][string]$Language = 'en'
)
# Detect OS/edition/build/role and warn if this system does not match Windows Server 2025
. (Join-Path $PSScriptRoot '..\Common\Get-SystemEnvironment.ps1')
$null = Test-HardeningCompatibility -TargetOS Server2025 -Mode $Mode -Role $Role -Policy:$Policy -Language $Language

# Apply profile presets unless the caller explicitly overrode -Severity or -PolicyType
if ($Profile) {
    if (-not $PSBoundParameters.ContainsKey('Severity')) {
        $Severity = switch ($Profile) {
            'Basic'       { @('CAT1') }
            'Recommended' { @('CAT1', 'CAT2') }
            'Maximum'     { @('CAT1', 'CAT2', 'CAT3') }
        }
    }
    if (-not $PSBoundParameters.ContainsKey('PolicyType')) {
        $PolicyType = switch ($Profile) {
            'Basic'       { @('Audit') }
            'Recommended' { @('Audit', 'Account') }
            'Maximum'     { @('Audit', 'Account', 'Right') }
        }
    }
}
if ($ExportGpo) {
    $files = 'stig-settings.csv', 'custom-settings.csv' | ForEach-Object { Join-Path $PSScriptRoot $_ }
    $splat = @{ SettingsFile = $files; PolicyFile = (Join-Path $PSScriptRoot 'policy-settings.csv'); ExportMode = $ExportGpo; TargetOS = 'Server2025'; Type = $PolicyType; Role = $Role; Language = $Language }
    if ($Severity) { $splat.Severity = $Severity }
    if ($ExportDir) { $splat.OutDir = $ExportDir }
    & (Join-Path $PSScriptRoot '..\Common\Export-HardeningGpo.ps1') @splat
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
