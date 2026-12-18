<#
.SYNOPSIS
  Detects Windows version, edition, release, build, domain/Entra join state,
  virtualization platform, Server Core vs Desktop Experience, and installed roles,
  and evaluates rule applicability and target OS compatibility.
#>

. (Join-Path $PSScriptRoot 'Get-HardeningString.ps1')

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
                # Role tags: 'Role:IIS' (as used in the baseline CSVs) or bare 'IIS'
                default             { $roles -contains ($tag -replace '^(?i)role:\s*', '').ToUpperInvariant() }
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
    $text = Get-HardeningStringTable -Name 'SystemEnvironment' -Language $Language
    $warnings = @()
    if ($Environment.JoinType -eq 'HybridJoined') {
        $warnings += $text.HybridJoinWarn
    }
    if ($Environment.IsDomainMember -and $Mode -eq 'Apply') {
        $warnings += ($text.DomainMemberApplyWarn -f $Environment.RoleName)
    }
    return $warnings
}

function Test-BaselineApplicability {
    param(
        [Parameter(Mandatory)][string]$Detect,
        [Parameter(Mandatory)]$Environment,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $text = Get-HardeningStringTable -Name 'SystemEnvironment' -Language $Language
    switch ($Detect.Trim().ToLowerInvariant()) {
        'always' {
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'defenderactive' {
            $hasInstalled = ($Environment.PSObject.Properties.Name -contains 'DefenderInstalled')
            if ($hasInstalled -and $null -ne $Environment.DefenderInstalled -and (-not [bool]$Environment.DefenderInstalled)) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.DefenderNotInstalled }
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
                return [pscustomobject]@{ Applicable = $false; Reason = ($text.DefenderNotActive -f $mode) }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'EdgeInstalled' {
            if ($null -eq $Environment -or -not ($Environment.PSObject.Properties.Name -contains 'EdgeInstalled') -or $null -eq $Environment.EdgeInstalled) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if (-not [bool]$Environment.EdgeInstalled) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.EdgeNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'ChromeInstalled' {
            if ($null -eq $Environment -or -not ($Environment.PSObject.Properties.Name -contains 'ChromeInstalled') -or $null -eq $Environment.ChromeInstalled) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if (-not [bool]$Environment.ChromeInstalled) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.ChromeNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'FirefoxInstalled' {
            if ($null -eq $Environment -or -not ($Environment.PSObject.Properties.Name -contains 'FirefoxInstalled') -or $null -eq $Environment.FirefoxInstalled) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if (-not [bool]$Environment.FirefoxInstalled) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.FirefoxNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'OfficeInstalled' {
            if ($null -eq $Environment -or -not ($Environment.PSObject.Properties.Name -contains 'OfficeInstalled') -or $null -eq $Environment.OfficeInstalled) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if (-not [bool]$Environment.OfficeInstalled) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.OfficeNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'IisInstalled' {
            $roles = if ($null -ne $Environment -and $Environment.PSObject.Properties.Name -contains 'InstalledRoles' -and $null -ne $Environment.InstalledRoles) {
                @($Environment.InstalledRoles)
            } else { @() }
            if ($roles -notcontains 'IIS') {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.IisNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'ExchangeInstalled' {
            $roles = if ($null -ne $Environment -and $Environment.PSObject.Properties.Name -contains 'InstalledRoles' -and $null -ne $Environment.InstalledRoles) {
                @($Environment.InstalledRoles)
            } else { @() }
            if ($roles -notcontains 'Exchange') {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.ExchangeNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'DotNet4Installed' {
            if ($null -eq $Environment -or -not ($Environment.PSObject.Properties.Name -contains 'DotNet4Installed') -or $null -eq $Environment.DotNet4Installed) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if (-not [bool]$Environment.DotNet4Installed) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.DotNet4NotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'DnsInstalled' {
            $roles = if ($null -ne $Environment -and $Environment.PSObject.Properties.Name -contains 'InstalledRoles' -and $null -ne $Environment.InstalledRoles) {
                @($Environment.InstalledRoles)
            } else { @() }
            if ($roles -notcontains 'DNS') {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.DnsNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'SqlServerInstalled' {
            $roles = if ($null -ne $Environment -and $Environment.PSObject.Properties.Name -contains 'InstalledRoles' -and $null -ne $Environment.InstalledRoles) {
                @($Environment.InstalledRoles)
            } else { @() }
            if ($roles -notcontains 'SqlServer') {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.SqlServerNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'DhcpInstalled' {
            $roles = if ($null -ne $Environment -and $Environment.PSObject.Properties.Name -contains 'InstalledRoles' -and $null -ne $Environment.InstalledRoles) {
                @($Environment.InstalledRoles)
            } else { @() }
            if ($roles -notcontains 'DHCP') {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.DhcpNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'MySqlInstalled' {
            $roles = if ($null -ne $Environment -and $Environment.PSObject.Properties.Name -contains 'InstalledRoles' -and $null -ne $Environment.InstalledRoles) {
                @($Environment.InstalledRoles)
            } else { @() }
            if ($roles -notcontains 'MySQL') {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.MySqlNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'AdobeReaderInstalled' {
            if ($null -eq $Environment -or -not ($Environment.PSObject.Properties.Name -contains 'AdobeReaderInstalled') -or $null -eq $Environment.AdobeReaderInstalled) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if (-not [bool]$Environment.AdobeReaderInstalled) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.AdobeReaderNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'AdobeAcrobatInstalled' {
            if ($null -eq $Environment -or -not ($Environment.PSObject.Properties.Name -contains 'AdobeAcrobatInstalled') -or $null -eq $Environment.AdobeAcrobatInstalled) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if (-not [bool]$Environment.AdobeAcrobatInstalled) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.AdobeAcrobatNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        'ProjectInstalled' {
            if ($null -eq $Environment -or -not ($Environment.PSObject.Properties.Name -contains 'ProjectInstalled') -or $null -eq $Environment.ProjectInstalled) {
                return [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
            if (-not [bool]$Environment.ProjectInstalled) {
                return [pscustomobject]@{ Applicable = $false; Reason = $text.ProjectNotInstalled }
            }
            return [pscustomobject]@{ Applicable = $true; Reason = '' }
        }
        default {
            return [pscustomobject]@{ Applicable = $false; Reason = ($text.UnknownBaselineCheck -f $Detect) }
        }
    }
}

function Resolve-InstalledSoftwareFromRegistryData {
    param(
        [string[]]$AppPathKeys = @(),
        [string[]]$UninstallDisplayNames = @(),
        [bool]$ClickToRunPresent = $false,
        [bool]$RegistryReadable = $true,
        [string[]]$PerUserBrowserPaths = @(),
        [bool]$PerUserScanComplete = $true
    )
    if (-not $RegistryReadable) {
        return [pscustomobject]@{
            EdgeInstalled         = $null
            ChromeInstalled       = $null
            FirefoxInstalled      = $null
            OfficeInstalled       = $null
            AdobeReaderInstalled  = $null
            AdobeAcrobatInstalled = $null
            ProjectInstalled      = $null
        }
    }

    $appSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($AppPathKeys)) {
        if (-not [string]::IsNullOrWhiteSpace($k)) { [void]$appSet.Add($k.Trim()) }
    }
    $names = @($UninstallDisplayNames | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    $perUserFiles = @($PerUserBrowserPaths | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { [IO.Path]::GetFileName($_.Trim()) })

    $edgeFound = $appSet.Contains('msedge.exe') -or
        (@($perUserFiles | Where-Object { $_ -ieq 'msedge.exe' }).Count -gt 0) -or
        (@($names | Where-Object { $_ -match '(?i)^Microsoft Edge($|\s+(Beta|Dev|Canary|Enterprise|Stable)\b)' }).Count -gt 0)
    $chromeFound = $appSet.Contains('chrome.exe') -or
        (@($perUserFiles | Where-Object { $_ -ieq 'chrome.exe' }).Count -gt 0) -or
        (@($names | Where-Object { $_ -match '(?i)^Google Chrome(\b|$)' }).Count -gt 0)
    $firefoxFound = $appSet.Contains('firefox.exe') -or
        (@($perUserFiles | Where-Object { $_ -ieq 'firefox.exe' }).Count -gt 0) -or
        (@($names | Where-Object { $_ -match '(?i)^Mozilla Firefox(\b|$)' }).Count -gt 0)
    $officeFound = $ClickToRunPresent -or
        $appSet.Contains('winword.exe') -or $appSet.Contains('excel.exe') -or $appSet.Contains('powerpnt.exe') -or $appSet.Contains('outlook.exe') -or $appSet.Contains('msaccess.exe') -or
        (@($names | Where-Object { $_ -match '(?i)^Microsoft (365|Office)\b' }).Count -gt 0)
    $adobeReaderFound = $appSet.Contains('AcroRd32.exe') -or
        (@($names | Where-Object { $_ -match '(?i)^Adobe (Acrobat )?Reader\b' }).Count -gt 0)
    $adobeAcrobatFound = $appSet.Contains('Acrobat.exe') -or
        (@($names | Where-Object { $_ -match '(?i)^Adobe Acrobat\b' -and $_ -notmatch '(?i)\bReader\b' }).Count -gt 0)
    $projectFound = $appSet.Contains('winproj.exe') -or
        (@($names | Where-Object { $_ -match '(?i)^Microsoft Project\b' }).Count -gt 0)

    # If a per-user browser was not found anywhere AND per-user profile inspection was incomplete, return $null (fail-open)
    $chromeResult  = if ($chromeFound)  { $true } elseif (-not $PerUserScanComplete) { $null } else { $false }
    $firefoxResult = if ($firefoxFound) { $true } elseif (-not $PerUserScanComplete) { $null } else { $false }

    return [pscustomobject]@{
        EdgeInstalled         = [bool]$edgeFound
        ChromeInstalled       = $chromeResult
        FirefoxInstalled      = $firefoxResult
        OfficeInstalled       = [bool]$officeFound
        AdobeReaderInstalled  = [bool]$adobeReaderFound
        AdobeAcrobatInstalled = [bool]$adobeAcrobatFound
        ProjectInstalled      = [bool]$projectFound
    }
}

function Get-InstalledSoftwarePresence {
    # Read-only registry (HKLM 64/32-bit + HKCU App Paths / Uninstall, Office ClickToRun)
    # and per-user browser executable path inspection under C:\Users\*\AppData\Local.
    # Never launches browsers/Office and never accesses the network.
    $appKeys = [System.Collections.Generic.List[string]]::new()
    $displayNames = [System.Collections.Generic.List[string]]::new()
    $perUserPaths = [System.Collections.Generic.List[string]]::new()
    $c2rPresent = $false
    $anyReadable = $false
    $perUserScanComplete = $true

    try {
        foreach ($ap in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths'
        )) {
            if (Test-Path -LiteralPath $ap -ErrorAction SilentlyContinue) {
                $anyReadable = $true
                foreach ($sub in @(Get-ChildItem -LiteralPath $ap -ErrorAction SilentlyContinue)) {
                    $appKeys.Add($sub.PSChildName)
                }
            }
        }
        foreach ($un in @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        )) {
            if (Test-Path -LiteralPath $un -ErrorAction SilentlyContinue) {
                $anyReadable = $true
                foreach ($sub in @(Get-ChildItem -LiteralPath $un -ErrorAction SilentlyContinue)) {
                    $dn = $sub.GetValue('DisplayName')
                    if (-not [string]::IsNullOrWhiteSpace([string]$dn)) {
                        $displayNames.Add([string]$dn)
                    }
                }
            }
        }
        $c2rPath = 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration'
        if (Test-Path -LiteralPath $c2rPath -ErrorAction SilentlyContinue) {
            $anyReadable = $true
            $c2rProps = Get-ItemProperty -LiteralPath $c2rPath -ErrorAction SilentlyContinue
            if ($null -ne $c2rProps -and (
                -not [string]::IsNullOrWhiteSpace([string]$c2rProps.VersionToReport) -or
                -not [string]::IsNullOrWhiteSpace([string]$c2rProps.ProductReleaseIds)
            )) {
                $c2rPresent = $true
            }
        }
    } catch {
        return Resolve-InstalledSoftwareFromRegistryData -RegistryReadable $false
    }

    # Per-user Chrome / Firefox installs under C:\Users\*\AppData\Local (non-fatal on inaccessible profiles)
    $usersRoot = Join-Path $(if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }) 'Users'
    $skipProfiles = @('Public', 'Default', 'Default User', 'All Users')
    try {
        $profileDirs = [IO.Directory]::GetDirectories($usersRoot)
        foreach ($profDir in $profileDirs) {
            $profName = [IO.Path]::GetFileName($profDir)
            if ($profName -in $skipProfiles) { continue }
            $localAppData = Join-Path $profDir 'AppData\Local'
            try {
                # Verify we actually have permission to inspect this profile's AppData\Local
                if ([IO.Directory]::Exists($localAppData)) {
                    [void][IO.Directory]::GetDirectories($localAppData)
                } else {
                    # Distinguish absent AppData\Local from access denied on the profile directory itself
                    [void][IO.Directory]::GetDirectories($profDir)
                    continue
                }
                foreach ($relExe in @(
                    'Google\Chrome\Application\chrome.exe',
                    'Mozilla Firefox\firefox.exe'
                )) {
                    $exePath = Join-Path $localAppData $relExe
                    if ([IO.File]::Exists($exePath)) {
                        $perUserPaths.Add($exePath)
                    }
                }
            } catch {
                $perUserScanComplete = $false
            }
        }
    } catch {
        $perUserScanComplete = $false
    }

    return Resolve-InstalledSoftwareFromRegistryData `
        -AppPathKeys $appKeys.ToArray() `
        -UninstallDisplayNames $displayNames.ToArray() `
        -ClickToRunPresent $c2rPresent `
        -RegistryReadable $anyReadable `
        -PerUserBrowserPaths $perUserPaths.ToArray() `
        -PerUserScanComplete $perUserScanComplete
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
        IIS       = @('W3SVC')
        DNS       = @('DNS')
        DHCP      = @('DHCPServer')
        ADDS      = @('NTDS')
        HyperV    = @('vmms')
        Exchange  = @('MSExchangeIS', 'MSExchangeTransport')
        SqlServer = @('MSSQLSERVER', 'MSSQL$*')
        MySQL     = @('MySQL', 'MySQL80', 'MySQL84', 'MySQL90', 'MySQL57')
    }
    $installedRoles = @()
    foreach ($rName in $roleServiceMap.Keys) {
        foreach ($svcName in @($roleServiceMap[$rName])) {
            if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
                $installedRoles += $rName
                break
            }
        }
    }
    $dotNet4Installed = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full')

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

    $software = Get-InstalledSoftwarePresence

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
        EdgeInstalled          = $software.EdgeInstalled
        ChromeInstalled        = $software.ChromeInstalled
        FirefoxInstalled       = $software.FirefoxInstalled
        OfficeInstalled        = $software.OfficeInstalled
        AdobeReaderInstalled   = $software.AdobeReaderInstalled
        AdobeAcrobatInstalled  = $software.AdobeAcrobatInstalled
        ProjectInstalled       = $software.ProjectInstalled
        DotNet4Installed       = $dotNet4Installed
    }
}

function Test-HardeningCompatibility {
    param(
        [Parameter(Mandatory)][ValidateSet('Windows10', 'Windows11', 'Server2016', 'Server2019', 'Server2022', 'Server2025')][string]$TargetOS,
        [string]$Mode = 'Audit',
        [string]$Role = 'Member',
        [switch]$Policy,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $text = Get-HardeningStringTable -Name 'SystemEnvironment' -Language $Language
    $envInfo = Get-HardeningEnvironment
    $supported = $true
    $warnings = @()

    $rolesLabel = if ($envInfo.InstalledRoles.Count -gt 0) { $envInfo.InstalledRoles -join ',' } else { $text.None }
    Write-Host ($text.SystemSummary -f $envInfo.Caption, $envInfo.Edition, $envInfo.Release, $envInfo.FullBuild, $envInfo.RoleName, $envInfo.JoinType, $envInfo.Platform, $rolesLabel) -ForegroundColor DarkCyan

    if ($TargetOS -eq 'Windows10') {
        if ($envInfo.IsServer -or $envInfo.Build -lt 10240 -or $envInfo.Build -ge 22000) {
            $supported = $false
            $warnings += ($text.Win10Unsupported -f $envInfo.Caption, $envInfo.FullBuild)
        }
    } elseif ($TargetOS -eq 'Windows11') {
        if ($envInfo.IsServer -or $envInfo.Build -lt 22000) {
            $supported = $false
            $warnings += ($text.Win11Unsupported -f $envInfo.Caption, $envInfo.Edition, $envInfo.Release, $envInfo.FullBuild)
        } elseif ($envInfo.IsHome) {
            $warnings += ($text.WinHomeNote -f $envInfo.Edition)
        }
    } elseif ($TargetOS -in 'Server2016', 'Server2019', 'Server2022') {
        $minBuild = switch ($TargetOS) { 'Server2016' { 14393 } 'Server2019' { 17763 } 'Server2022' { 20348 } }
        if (-not $envInfo.IsServer -or $envInfo.Build -lt $minBuild) {
            $supported = $false
            $warnings += ($text.ServerUnsupported -f $envInfo.Caption, $envInfo.FullBuild, $TargetOS, $minBuild)
        }
        if ($Policy -and $envInfo.IsDC -and $Role -ne 'DC') {
            $warnings += $text.DcRoleMemberWarn
        }
    } elseif ($TargetOS -eq 'Server2025') {
        if (-not $envInfo.IsServer -or $envInfo.Build -lt 20348) {
            $supported = $false
            $warnings += ($text.Server2025Unsupported -f $envInfo.Caption, $envInfo.Edition, $envInfo.Release, $envInfo.FullBuild)
        } elseif ($envInfo.Build -lt 26100) {
            $supported = $false
            $warnings += ($text.Server2025Partial -f $envInfo.FullBuild)
        }
        if ($Policy -and $envInfo.IsDC -and $Role -ne 'DC') {
            $warnings += $text.DcRoleMemberWarn
        }
    }

    $warnings += Get-JoinCompatibilityWarning -Environment $envInfo -Mode $Mode -Language $Language

    foreach ($w in $warnings) { Write-Warning $w }
    [pscustomobject]@{ Environment = $envInfo; Supported = $supported; Warnings = $warnings }
}

function Resolve-TargetOsFolderName {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Windows10', 'Windows11', 'Server2016', 'Server2019', 'Server2022', 'Server2025')]
        [string]$TargetOS
    )
    switch ($TargetOS) {
        'Windows10'  { return 'Windows 10' }
        'Windows11'  { return 'Windows 11' }
        'Server2016' { return 'Windows Server 2016' }
        'Server2019' { return 'Windows Server 2019' }
        'Server2022' { return 'Windows Server 2022' }
        'Server2025' { return 'Windows Server 2025' }
    }
}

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
        $text = Get-HardeningStringTable -Name 'SystemEnvironment' -Language $Language
        return [pscustomobject]@{ TargetOS = $null; OsFolderName = $null; Supported = $false; Reason = ($text.UnsupportedServerBuild -f $build) }
    }

    if ($build -ge 22000) {
        return [pscustomobject]@{ TargetOS = 'Windows11'; OsFolderName = 'Windows 11'; Supported = $true; Reason = '' }
    }
    if ($build -ge 10240) {
        return [pscustomobject]@{ TargetOS = 'Windows10'; OsFolderName = 'Windows 10'; Supported = $true; Reason = '' }
    }
    $text = Get-HardeningStringTable -Name 'SystemEnvironment' -Language $Language
    return [pscustomobject]@{ TargetOS = $null; OsFolderName = $null; Supported = $false; Reason = ($text.UnsupportedClientBuild -f $build) }
}
