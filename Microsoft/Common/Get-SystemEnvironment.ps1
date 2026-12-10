<#
.SYNOPSIS
  Detects Windows version, edition, release, build, domain/Entra join state,
  virtualization platform, Server Core vs Desktop Experience, and installed roles,
  and evaluates rule applicability and target OS compatibility.
#>

# ---------- pure helpers (no system access, unit-testable) ----------
function ConvertFrom-DsregcmdOutput {
    param([string[]]$Lines)
    $azure = $false
    $domain = $false
    $enterprise = $false
    foreach ($line in @($Lines)) {
        if ($line -match '^\s*AzureAdJoined\s*:\s*YES\s*$') { $azure = $true }
        elseif ($line -match '^\s*DomainJoined\s*:\s*YES\s*$') { $domain = $true }
        elseif ($line -match '^\s*EnterpriseJoined\s*:\s*YES\s*$') { $enterprise = $true }
    }
    $joinType = if ($domain -and $azure) { 'HybridJoined' }
                elseif ($azure) { 'EntraJoined' }
                elseif ($domain) { 'DomainJoined' }
                else { 'Workgroup' }
    [pscustomobject]@{
        AzureAdJoined    = $azure
        DomainJoined     = $domain
        EnterpriseJoined = $enterprise
        JoinType         = $joinType
    }
}

function Get-VirtualizationPlatform {
    param(
        [string]$Manufacturer,
        [string]$Model
    )
    $combined = "$Manufacturer $Model".Trim()
    $platform = if ($combined -match 'Azure') { 'Azure' }
                elseif ($combined -match 'VMware') { 'VMware' }
                elseif ($combined -match 'VirtualBox|innotek') { 'VirtualBox' }
                elseif ($combined -match 'Hyper-V|Virtual Machine') { 'Hyper-V' }
                elseif ($combined -match 'QEMU|KVM|Bochs|Red Hat') { 'KVM/QEMU' }
                elseif ($combined -match 'Amazon EC2|\bXen\b') { 'AWS/Xen' }
                elseif ($combined -match 'Parallels') { 'Parallels' }
                else { 'Physical' }
    [pscustomobject]@{
        Platform  = $platform
        IsVirtual = ($platform -ne 'Physical')
    }
}

function Test-RuleApplicability {
    param(
        [Parameter(Mandatory)]$Rule,
        [Parameter(Mandatory)]$Environment
    )
    $appliesTo = ''
    if ($Rule.PSObject.Properties.Name -contains 'AppliesTo') {
        $appliesTo = [string]$Rule.AppliesTo
    }
    if ([string]::IsNullOrWhiteSpace($appliesTo) -or $appliesTo.Trim() -eq 'All') {
        return $true
    }

    $roles = @()
    if ($Environment.PSObject.Properties.Name -contains 'InstalledRoles' -and $null -ne $Environment.InstalledRoles) {
        $roles = @($Environment.InstalledRoles | ForEach-Object { "$_".ToUpperInvariant() })
    }

    # Comma/semicolon separates OR clauses; '+' inside a clause separates AND tags
    $clauses = @($appliesTo -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($clause in $clauses) {
        $tags = @($clause -split '\+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $allMatch = $true
        foreach ($tag in $tags) {
            $matched = switch ($tag.ToLowerInvariant()) {
                'all'               { $true }
                'workstation'       { -not [bool]$Environment.IsServer }
                'server'            { [bool]$Environment.IsServer }
                'home'              { [bool]$Environment.IsHome }
                'servercore'        { $Environment.InstallationType -eq 'ServerCore' }
                'desktopexperience' { $Environment.InstallationType -ne 'ServerCore' }
                'dc'                { [bool]$Environment.IsDC }
                'member'            { -not [bool]$Environment.IsDC }
                'ms'                { -not [bool]$Environment.IsDC }
                'workgroup'         { $Environment.JoinType -eq 'Workgroup' }
                'domain'            { $Environment.JoinType -in 'DomainJoined', 'HybridJoined' }
                'entra'             { $Environment.JoinType -in 'EntraJoined', 'HybridJoined' }
                'hybrid'            { $Environment.JoinType -eq 'HybridJoined' }
                'vm'                { [bool]$Environment.IsVirtual }
                'physical'          { -not [bool]$Environment.IsVirtual }
                default             { $roles -contains $tag.ToUpperInvariant() }
            }
            if (-not $matched) {
                $allMatch = $false
                break
            }
        }
        if ($allMatch) { return $true }
    }
    return $false
}

function Get-JoinCompatibilityWarning {
    param(
        [Parameter(Mandatory)]$Environment,
        [string]$Mode = 'Audit',
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $warnings = @()
    if ($Environment.JoinType -eq 'HybridJoined') {
        $warnings += if ($Language -eq 'bg') {
            "Машината е Hybrid joined (AD + Entra ID): възможен е конфликт между домейнови GPO и Intune политики."
        } else {
            "Machine is Hybrid joined (AD + Entra ID): Group Policy (GPO) and Intune policies may conflict."
        }
    }
    if ($Environment.IsDomainMember -and $Mode -eq 'Apply') {
        $warnings += if ($Language -eq 'bg') {
            "Машината е член на домейн ($($Environment.RoleName)): локалните промени могат да бъдат презаписани от домейновите Group Policies при gpupdate."
        } else {
            "Machine is a domain member ($($Environment.RoleName)): local changes may be overwritten by Domain Group Policies on gpupdate."
        }
    }
    return $warnings
}

function Test-BaselineApplicability {
    param(
        [Parameter(Mandatory)][string]$Detect,
        [Parameter(Mandatory)]$Environment,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    switch ($Detect.Trim().ToLowerInvariant()) {
        'always' {
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'defenderactive' {
            $hasInstalled = ($Environment.PSObject.Properties.Name -contains 'DefenderInstalled')
            if ($hasInstalled -and $null -ne $Environment.DefenderInstalled -and (-not [bool]$Environment.DefenderInstalled)) {
                $reason = if ($Language -eq 'bg') {
                    'Microsoft Defender Antivirus не е инсталиран на тази система.'
                } else {
                    'Microsoft Defender Antivirus is not installed on this system.'
                }
                return [pscustomobject]@{ Applicable = $false; Reason = $reason }
            }
            $hasReadable = ($Environment.PSObject.Properties.Name -contains 'DefenderStatusReadable')
            if ($hasReadable -and $null -ne $Environment.DefenderStatusReadable -and (-not [bool]$Environment.DefenderStatusReadable)) {
                # Cannot read status (e.g. without elevation): treat as applicable, do not guess
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            $mode = ''
            if ($Environment.PSObject.Properties.Name -contains 'DefenderRunningMode' -and $null -ne $Environment.DefenderRunningMode) {
                $mode = [string]$Environment.DefenderRunningMode
            }
            if ([string]::IsNullOrWhiteSpace($mode)) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if ($mode -ine 'Normal') {
                $reason = if ($Language -eq 'bg') {
                    "Microsoft Defender Antivirus не е в активен режим (AMRunningMode = '$mode'; пасивен режим или друг антивирус е активен)."
                } else {
                    "Microsoft Defender Antivirus is not in active mode (AMRunningMode = '$mode'; passive mode or another antivirus is active)."
                }
                return [pscustomobject]@{ Applicable = $false; Reason = $reason }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        default {
            $reason = if ($Language -eq 'bg') {
                "Непозната проверка за приложимост на набор: '$Detect'."
            } else {
                "Unknown baseline applicability check: '$Detect'."
            }
            return [pscustomobject]@{ Applicable = $false; Reason = $reason }
        }
    }
}

# ---------- system detection ----------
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
    $installType = if ($cv.InstallationType -eq 'Server Core') { 'ServerCore' } else { 'DesktopExperience' }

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

    # Entra / Hybrid join detection via dsregcmd (read-only, no elevation needed)
    $joinInfo = $null
    if (Get-Command 'dsregcmd.exe' -ErrorAction SilentlyContinue) {
        try {
            $dsLines = & dsregcmd.exe /status 2>$null
            $joinInfo = ConvertFrom-DsregcmdOutput -Lines $dsLines
        } catch {
            $joinInfo = $null
        }
    }
    if ($null -eq $joinInfo) {
        $domJoined = ($isDomainMember -or $isDC -or [bool]$cs.PartOfDomain)
        $joinInfo = [pscustomobject]@{
            AzureAdJoined    = $false
            DomainJoined     = $domJoined
            EnterpriseJoined = $false
            JoinType         = if ($domJoined) { 'DomainJoined' } else { 'Workgroup' }
        }
    }

    $virtInfo = Get-VirtualizationPlatform -Manufacturer $cs.Manufacturer -Model $cs.Model

    # Installed roles via read-only service presence (works on both Client & Server without elevation)
    $roleServiceMap = [ordered]@{
        IIS    = 'W3SVC'
        DNS    = 'DNS'
        ADDS   = 'NTDS'
        HyperV = 'vmms'
    }
    $installedRoles = @()
    foreach ($rName in $roleServiceMap.Keys) {
        if (Get-Service -Name $roleServiceMap[$rName] -ErrorAction SilentlyContinue) {
            $installedRoles += $rName
        }
    }

    # Microsoft Defender Antivirus presence and running mode (read-only; fail-open on unreadable status)
    $defenderSvc = Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue
    $mpCmd = Get-Command 'Get-MpComputerStatus' -ErrorAction SilentlyContinue
    $defenderInstalled = ($null -ne $defenderSvc -or $null -ne $mpCmd)
    $defenderStatusReadable = $true
    $defenderRunningMode = $null
    if ($defenderInstalled) {
        if ($null -ne $mpCmd) {
            try {
                $mpStatus = Get-MpComputerStatus -ErrorAction Stop
                if ($null -ne $mpStatus -and $mpStatus.PSObject.Properties.Name -contains 'AMRunningMode' -and -not [string]::IsNullOrWhiteSpace([string]$mpStatus.AMRunningMode)) {
                    $defenderRunningMode = [string]$mpStatus.AMRunningMode
                } else {
                    $defenderStatusReadable = $false
                }
            } catch {
                $defenderStatusReadable = $false
            }
        } else {
            $defenderStatusReadable = $false
        }
    }

    [pscustomobject]@{
        Caption                = $os.Caption.Trim()
        Edition                = $edition
        Release                = $release
        Build                  = $build
        FullBuild              = "$build.$ubr"
        IsServer               = $isServer
        IsHome                 = $isHome
        InstallationType       = $installType
        DomainRole             = [int]$cs.DomainRole
        RoleName               = $roleName
        IsDomainMember         = $isDomainMember
        IsDC                   = $isDC
        AzureAdJoined          = $joinInfo.AzureAdJoined
        DomainJoined           = $joinInfo.DomainJoined
        JoinType               = $joinInfo.JoinType
        Platform               = $virtInfo.Platform
        IsVirtual              = $virtInfo.IsVirtual
        InstalledRoles         = $installedRoles
        DefenderInstalled      = $defenderInstalled
        DefenderRunningMode    = $defenderRunningMode
        DefenderStatusReadable = $defenderStatusReadable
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

    $rolesLabel = if ($envInfo.InstalledRoles.Count -gt 0) { $envInfo.InstalledRoles -join ',' } else { if ($Language -eq 'bg') { 'няма' } else { 'none' } }
    if ($Language -eq 'bg') {
        Write-Host ("Среда: {0} | Редакция: {1} | Версия: {2} | Build: {3} | Роля: {4} | Присъединяване: {5} | Платформа: {6} | Роли: {7}" -f $envInfo.Caption, $envInfo.Edition, $envInfo.Release, $envInfo.FullBuild, $envInfo.RoleName, $envInfo.JoinType, $envInfo.Platform, $rolesLabel) -ForegroundColor DarkCyan
    } else {
        Write-Host ("System: {0} | Edition: {1} | Release: {2} | Build: {3} | Role: {4} | Join: {5} | Platform: {6} | Roles: {7}" -f $envInfo.Caption, $envInfo.Edition, $envInfo.Release, $envInfo.FullBuild, $envInfo.RoleName, $envInfo.JoinType, $envInfo.Platform, $rolesLabel) -ForegroundColor DarkCyan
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

    $warnings += Get-JoinCompatibilityWarning -Environment $envInfo -Mode $Mode -Language $Language

    foreach ($w in $warnings) { Write-Warning $w }
    [pscustomobject]@{ Environment = $envInfo; Supported = $supported; Warnings = $warnings }
}
