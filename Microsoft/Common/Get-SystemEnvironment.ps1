<#
.SYNOPSIS
  Detects Windows version, edition, release, build, and domain role, and emits warnings
  when the current system does not match the target OS rule set.
#>
function Get-HardeningEnvironment {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue

    $build = [int]$os.BuildNumber
    $ubr = if ($cv.UBR) { $cv.UBR } else { 0 }
    $release = if ($cv.DisplayVersion) { $cv.DisplayVersion } elseif ($cv.ReleaseId) { $cv.ReleaseId } else { 'unknown' }
    $edition = if ($cv.EditionID) { $cv.EditionID } else { 'unknown' }
    $isServer = ($os.ProductType -ne 1)
    $isHome = ($edition -like 'Core*')
    $roleName = switch ([int]$cs.DomainRole) {
        0 { 'Workgroup (Workstation)' }
        1 { 'Domain Member (Workstation)' }
        2 { 'Workgroup (Server)' }
        3 { 'Domain Member (Server)' }
        4 { 'Domain Controller (Backup)' }
        5 { 'Domain Controller (Primary)' }
        default { 'Unknown' }
    }
    $isDomainMember = ([int]$cs.DomainRole -in 1, 3)
    $isDC = ([int]$cs.DomainRole -in 4, 5)

    [pscustomobject]@{
        Caption        = $os.Caption.Trim()
        Edition        = $edition
        Release        = $release
        Build          = $build
        FullBuild      = "$build.$ubr"
        IsServer       = $isServer
        IsHome         = $isHome
        DomainRole     = [int]$cs.DomainRole
        RoleName       = $roleName
        IsDomainMember = $isDomainMember
        IsDC           = $isDC
    }
}

function Test-HardeningCompatibility {
    param(
        [Parameter(Mandatory)][ValidateSet('Windows11', 'Server2025')][string]$TargetOS,
        [string]$Mode = 'Audit',
        [string]$Role = 'Member',
        [switch]$Policy,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $envInfo = Get-HardeningEnvironment
    $supported = $true
    $warnings = @()

    if ($Language -eq 'bg') {
        Write-Host ("Среда: {0} | Редакция: {1} | Версия: {2} | Build: {3} | Роля: {4}" -f $envInfo.Caption, $envInfo.Edition, $envInfo.Release, $envInfo.FullBuild, $envInfo.RoleName) -ForegroundColor DarkCyan
    } else {
        Write-Host ("System: {0} | Edition: {1} | Release: {2} | Build: {3} | Role: {4}" -f $envInfo.Caption, $envInfo.Edition, $envInfo.Release, $envInfo.FullBuild, $envInfo.RoleName) -ForegroundColor DarkCyan
    }

    if ($TargetOS -eq 'Windows11') {
        if ($envInfo.IsServer -or $envInfo.Build -lt 22000) {
            $supported = $false
            $warnings += if ($Language -eq 'bg') {
                "НЕПОДДЪРЖАНА ВЕРСИЯ НА WINDOWS: Засечено е '$($envInfo.Caption)' (редакция $($envInfo.Edition), версия $($envInfo.Release), build $($envInfo.FullBuild)). Този набор правила е за Windows 11 (build 22000+)."
            } else {
                "UNSUPPORTED WINDOWS VERSION: Detected '$($envInfo.Caption)' (edition $($envInfo.Edition), release $($envInfo.Release), build $($envInfo.FullBuild)). This rule set targets Windows 11 (build 22000+)."
            }
        } elseif ($envInfo.IsHome) {
            $warnings += if ($Language -eq 'bg') {
                "Засечен е Windows Home ($($envInfo.Edition)): скриптът работи през регистъра/auditpol/secedit, но някои ключове под '...\Policies\...' се прилагат само в Pro/Enterprise."
            } else {
                "Windows Home ($($envInfo.Edition)) detected: registry/auditpol/secedit rules will run, but some '...\Policies\...' keys are only honored on Pro/Enterprise."
            }
        }
    } elseif ($TargetOS -eq 'Server2025') {
        if (-not $envInfo.IsServer -or $envInfo.Build -lt 20348) {
            $supported = $false
            $warnings += if ($Language -eq 'bg') {
                "НЕПОДДЪРЖАНА ВЕРСИЯ НА WINDOWS: Засечено е '$($envInfo.Caption)' (редакция $($envInfo.Edition), версия $($envInfo.Release), build $($envInfo.FullBuild)). Този набор правила е за Windows Server 2025 (build 26100+)."
            } else {
                "UNSUPPORTED WINDOWS VERSION: Detected '$($envInfo.Caption)' (edition $($envInfo.Edition), release $($envInfo.Release), build $($envInfo.FullBuild)). This rule set targets Windows Server 2025 (build 26100+)."
            }
        } elseif ($envInfo.Build -lt 26100) {
            $supported = $false
            $warnings += if ($Language -eq 'bg') {
                "ЧАСТИЧНО ПОДДЪРЖАНА ВЕРСИЯ: Засечен е build $($envInfo.FullBuild) (преди Server 2025 / 26100). Споделените правила работят на Server 2022, но V-ID номерата се различават."
            } else {
                "PARTIALLY SUPPORTED VERSION: Detected build $($envInfo.FullBuild) (older than Server 2025 / 26100). Shared rules apply to Server 2022, but STIG V-IDs differ."
            }
        }
        if ($Policy -and $envInfo.IsDC -and $Role -ne 'DC') {
            $warnings += if ($Language -eq 'bg') {
                "Тази машина е Domain Controller, но е избран -Role Member. Използвайте -Role DC за правилата за Domain Controller."
            } else {
                "This machine is a Domain Controller, but -Role Member is selected. Use -Role DC for Domain Controller rules."
            }
        }
    }

    if ($envInfo.IsDomainMember -and $Mode -eq 'Apply') {
        $warnings += if ($Language -eq 'bg') {
            "Машината е член на домейн ($($envInfo.RoleName)): локалните промени могат да бъдат презаписани от домейновите Group Policies при gpupdate."
        } else {
            "Machine is a domain member ($($envInfo.RoleName)): local changes may be overwritten by Domain Group Policies on gpupdate."
        }
    }

    foreach ($w in $warnings) { Write-Warning $w }
    [pscustomobject]@{ Environment = $envInfo; Supported = $supported; Warnings = $warnings }
}
