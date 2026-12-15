<#
.SYNOPSIS
  Modular hardening provider for Microsoft IIS 10.0 (Server and Site STIGs).
  Supports server-level sections, site-by-site evaluation and remediation,
  application pool settings, sample path checks, and inetpub/config ACL audits.
  Creates an appcmd / applicationHost.config backup before applying changes.
#>

function Get-IISProviderInfo {
    @{
        Name          = 'IIS'
        SupportsApply = $true
        OptInOnly     = $false
    }
}

# ---------- pure helpers (unit-testable) ----------
function ConvertTo-IisComparableNumber {
    param($Value)
    if ($null -eq $Value) { return $null }
    $s = "$Value".Trim()
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }

    # Support TimeSpan strings like "00:20:00" or "1.05:00:00" -> total seconds
    if ($s -match '^\d{1,3}:\d{2}:\d{2}$' -or $s -match '^\d+\.\d{2}:\d{2}:\d{2}$') {
        $ts = [TimeSpan]::Zero
        if ([TimeSpan]::TryParse($s, [ref]$ts)) {
            return [double]$ts.TotalSeconds
        }
    }
    $num = 0.0
    if ([double]::TryParse($s, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$num)) {
        return $num
    }
    return $null
}

function Test-IisSingleValueCompliant {
    param(
        $ActualValue,
        [bool]$ActualExists,
        [Parameter(Mandatory)][string]$Op,
        [Parameter(Mandatory)][string]$WantedValue
    )
    $opNorm = $Op.Trim().ToLowerInvariant()
    $want = $WantedValue.Trim()

    if ($opNorm -eq 'absent') {
        return (-not $ActualExists) -or [string]::IsNullOrWhiteSpace("$ActualValue")
    }
    if ($opNorm -eq 'no_nonadmin_write') {
        if (-not $ActualExists) { return $true }
        return ("$ActualValue".Trim() -ieq 'Compliant')
    }

    if (-not $ActualExists -or $null -eq $ActualValue) {
        return $false
    }
    $actStr = "$ActualValue".Trim()

    switch ($opNorm) {
        'eq' {
            return ($actStr -ieq $want)
        }
        'ne' {
            return ($actStr -ine $want)
        }
        'contains' {
            $wantTokens = @($want -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $actTokens  = @($actStr -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            foreach ($wt in $wantTokens) {
                $found = $false
                foreach ($at in $actTokens) {
                    if ($at -ieq $wt) { $found = $true; break }
                }
                if (-not $found) { return $false }
            }
            return ($wantTokens.Count -gt 0)
        }
        'le' {
            $a = ConvertTo-IisComparableNumber -Value $actStr
            $w = ConvertTo-IisComparableNumber -Value $want
            if ($null -eq $a -or $null -eq $w) { return $false }
            return ($a -le $w)
        }
        'ge' {
            $a = ConvertTo-IisComparableNumber -Value $actStr
            $w = ConvertTo-IisComparableNumber -Value $want
            if ($null -eq $a -or $null -eq $w) { return $false }
            return ($a -ge $w)
        }
        'le_nz' {
            $a = ConvertTo-IisComparableNumber -Value $actStr
            $w = ConvertTo-IisComparableNumber -Value $want
            if ($null -eq $a -or $null -eq $w) { return $false }
            return ($a -gt 0 -and $a -le $w)
        }
        default {
            throw "Unknown IIS operator '$Op'"
        }
    }
}

function Test-IISCompliant {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current) { return $false }
    if ($Current.PSObject.Properties.Name -contains 'NeedsAdmin' -and [bool]$Current.NeedsAdmin) {
        return $false
    }

    $op = if ($Rule.PSObject.Properties.Name -contains 'Op' -and -not [string]::IsNullOrWhiteSpace("$($Rule.Op)")) {
        "$($Rule.Op)".Trim()
    } else { 'eq' }
    $want = "$($Rule.Value)".Trim()

    $scope = if ($Current.PSObject.Properties.Name -contains 'Scope') { "$($Current.Scope)" } else { 'Server' }
    if ($scope -eq 'Site' -and $Current.PSObject.Properties.Name -contains 'Sites') {
        $sites = @($Current.Sites)
        if ($sites.Count -eq 0) { return $true }
        foreach ($s in $sites) {
            if (-not (Test-IisSingleValueCompliant -ActualValue $s.Value -ActualExists ([bool]$s.Exists) -Op $op -WantedValue $want)) {
                return $false
            }
        }
        return $true
    }
    if ($scope -eq 'AppPool' -and $Current.PSObject.Properties.Name -contains 'Pools') {
        $pools = @($Current.Pools)
        if ($pools.Count -eq 0) { return $true }
        foreach ($p in $pools) {
            if (-not (Test-IisSingleValueCompliant -ActualValue $p.Value -ActualExists ([bool]$p.Exists) -Op $op -WantedValue $want)) {
                return $false
            }
        }
        return $true
    }

    return (Test-IisSingleValueCompliant -ActualValue $Current.Value -ActualExists ([bool]$Current.Exists) -Op $op -WantedValue $want)
}

function Format-IISCurrentValue {
    param($Current)
    if ($null -eq $Current) { return '' }
    if ($Current.PSObject.Properties.Name -contains 'NeedsAdmin' -and [bool]$Current.NeedsAdmin) { return '' }

    $scope = if ($Current.PSObject.Properties.Name -contains 'Scope') { "$($Current.Scope)" } else { 'Server' }
    if ($scope -eq 'Site' -and $Current.PSObject.Properties.Name -contains 'Sites') {
        $sites = @($Current.Sites | Sort-Object Name)
        if ($sites.Count -eq 0) { return 'NoSites' }
        $parts = @(foreach ($s in $sites) {
            $v = if (-not $s.Exists -or $null -eq $s.Value -or "$($s.Value)" -eq '') { '<Absent>' } else { "$($s.Value)" }
            "$($s.Name)=$v"
        })
        return ($parts -join '; ')
    }
    if ($scope -eq 'AppPool' -and $Current.PSObject.Properties.Name -contains 'Pools') {
        $pools = @($Current.Pools | Sort-Object Name)
        if ($pools.Count -eq 0) { return 'NoAppPools' }
        $parts = @(foreach ($p in $pools) {
            $v = if (-not $p.Exists -or $null -eq $p.Value -or "$($p.Value)" -eq '') { '<Absent>' } else { "$($p.Value)" }
            "$($p.Name)=$v"
        })
        return ($parts -join '; ')
    }

    if (-not $Current.Exists -or $null -eq $Current.Value -or "$($Current.Value)" -eq '') {
        return '<Absent>'
    }
    return "$($Current.Value)"
}

function Resolve-IisRuleTarget {
    param([Parameter(Mandatory)][string]$Target)
    $t = $Target.Trim()
    if ($t -imatch '^Server:(.+)$') {
        return [pscustomobject]@{ Scope = 'Server'; Section = $Matches[1].Trim(); SiteFilter = $null }
    }
    if ($t -imatch '^Site:([^:]+):(.+)$') {
        return [pscustomobject]@{ Scope = 'Site'; SiteFilter = $Matches[1].Trim(); Section = $Matches[2].Trim() }
    }
    if ($t -imatch '^AppPool:(.+)$') {
        return [pscustomobject]@{ Scope = 'AppPool'; SiteFilter = $Matches[1].Trim(); Section = 'AppPool' }
    }
    if ($t -ieq 'SamplePaths') {
        return [pscustomobject]@{ Scope = 'SamplePaths'; SiteFilter = $null; Section = 'SamplePaths' }
    }
    if ($t -imatch '^PathAcl:(.+)$') {
        return [pscustomobject]@{ Scope = 'PathAcl'; SiteFilter = $null; Section = $Matches[1].Trim() }
    }
    return [pscustomobject]@{ Scope = 'Server'; Section = $t; SiteFilter = $null }
}

function Get-IisAuditOnlyReason {
    <#
      Returns the bilingual skip reason when Apply must not change a rule, else $null.
      requestFiltering/fileExtensions.allowUnlisted=false with an empty allow list blocks every file
      (HTTP 404.7 for .html, .png and the default page): the admin lists the site's extensions first.
    #>
    param(
        [Parameter(Mandatory)][string]$Section,
        [Parameter(Mandatory)][string]$Property,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($Section.Trim() -imatch '(^|/)security/requestFiltering$' -and $Property.Trim() -ieq 'fileExtensions.allowUnlisted') {
        if ($Language -eq 'bg') {
            return 'Само проверка (Audit-only): allowUnlisted=false без списък с разрешени разширения блокира всички файлове (HTTP 404.7). Добавете разширенията на сайта в requestFiltering/fileExtensions и задайте стойността ръчно.'
        }
        return 'Audit-only check: allowUnlisted=false without a list of allowed extensions blocks every file (HTTP 404.7). Add the site''s extensions to requestFiltering/fileExtensions and set it manually.'
    }
    return $null
}

function Resolve-IisConfigPath {
    <#
      Config path an IIS rule reads and writes. ASP.NET sections (system.web/...) live in the
      .NET root web.config at server level: applicationHost.config has no section declaration for
      them, so writing them there stops every worker process. Site-level paths write to the site's
      own web.config.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('Server', 'Site')][string]$Scope,
        [Parameter(Mandatory)][string]$Section,
        [string]$SiteName
    )
    if ($Scope -eq 'Site') { return "MACHINE/WEBROOT/APPHOST/$SiteName" }
    if ($Section.Trim() -imatch '^system\.web(/|$)') { return 'MACHINE/WEBROOT' }
    return 'MACHINE/WEBROOT/APPHOST'
}

function Get-IisConfigFileList {
    <# Every file an IIS Apply can write: IIS server config, .NET root web.config (64/32-bit), each site's web.config. #>
    param(
        [Parameter(Mandatory)][string]$SystemRoot,
        [string[]]$SitePhysicalPaths = @()
    )
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($f in 'applicationHost.config', 'administration.config', 'redirection.config') {
        $list.Add((Join-Path $SystemRoot "System32\inetsrv\config\$f"))
    }
    foreach ($fw in 'Framework64', 'Framework') {
        $list.Add((Join-Path $SystemRoot "Microsoft.NET\$fw\v4.0.30319\Config\web.config"))
    }
    foreach ($p in @($SitePhysicalPaths | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
        $list.Add((Join-Path $p.TrimEnd('\') 'web.config'))
    }
    $seen = @{}
    return @($list | Where-Object { $k = $_.ToLowerInvariant(); if ($seen.ContainsKey($k)) { $false } else { $seen[$k] = $true; $true } })
}

function Save-IisConfigFileSnapshot {
    <#
      Copies every listed file to <BackupDir>\iis-config\ and writes index.json, recording files that
      do not exist yet so that Rollback can delete what Apply created. Index is written last (atomic).
    #>
    param(
        [Parameter(Mandatory)][string[]]$Paths,
        [Parameter(Mandatory)][string]$BackupDir
    )
    $dir = Join-Path $BackupDir 'iis-config'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $items = [System.Collections.Generic.List[object]]::new()
    $n = 0
    foreach ($p in $Paths) {
        $n++
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            $copyName = '{0:D2}-{1}' -f $n, (Split-Path -Leaf $p)
            Copy-Item -LiteralPath $p -Destination (Join-Path $dir $copyName) -Force
            $items.Add([ordered]@{ Path = $p; Existed = $true; Copy = $copyName })
        } else {
            $items.Add([ordered]@{ Path = $p; Existed = $false; Copy = $null })
        }
    }
    $index = Join-Path $dir 'index.json'
    $tmp = "$index.tmp"
    [ordered]@{ CreatedAt = (Get-Date).ToString('o'); Files = @($items) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $tmp -Encoding UTF8
    Move-Item -LiteralPath $tmp -Destination $index -Force
    return $index
}

function Get-IisFileRestoreAction {
    <# Pure: turns a snapshot index into Copy (file existed) / Delete (Apply created it) actions. #>
    param(
        [Parameter(Mandatory)]$Index,
        [Parameter(Mandatory)][string]$SnapshotDir
    )
    @(foreach ($f in @($Index.Files)) {
        if ($null -eq $f -or [string]::IsNullOrWhiteSpace("$($f.Path)")) { continue }
        if ([bool]$f.Existed) {
            [pscustomobject]@{ Action = 'Copy'; Path = "$($f.Path)"; Source = (Join-Path $SnapshotDir "$($f.Copy)") }
        } else {
            [pscustomobject]@{ Action = 'Delete'; Path = "$($f.Path)"; Source = $null }
        }
    })
}

function Restore-IisConfigFileSnapshot {
    <# Puts every snapshotted file back byte for byte and deletes files that did not exist before Apply. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$BackupDir)
    $dir = Join-Path $BackupDir 'iis-config'
    $index = Get-Content -LiteralPath (Join-Path $dir 'index.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($a in @(Get-IisFileRestoreAction -Index $index -SnapshotDir $dir)) {
        if ($a.Action -eq 'Copy') {
            if (-not (Test-Path -LiteralPath $a.Source)) { throw "IIS config snapshot is missing: $($a.Source)" }
            if ($PSCmdlet.ShouldProcess($a.Path, 'Restore IIS config file from snapshot')) {
                Copy-Item -LiteralPath $a.Source -Destination $a.Path -Force -ErrorAction Stop
            }
        } elseif (Test-Path -LiteralPath $a.Path) {
            if ($PSCmdlet.ShouldProcess($a.Path, 'Remove IIS config file created by Apply')) {
                Remove-Item -LiteralPath $a.Path -Force -ErrorAction Stop
            }
        }
    }
}

function Test-IisAclNonAdminWrite {
    param([object[]]$AccessRules)
    $nonAdminWrite = [System.Collections.Generic.List[string]]::new()
    $riskyIdentities = @('BUILTIN\Users', 'Everyone', 'NT AUTHORITY\Authenticated Users', 'NT AUTHORITY\INTERACTIVE', 'IUSR', 'IIS_IUSRS')
    foreach ($ar in @($AccessRules)) {
        if ($null -eq $ar) { continue }
        if ("$($ar.AccessControlType)" -ine 'Allow') { continue }
        $id = "$($ar.IdentityReference)".Trim()
        $isRiskyId = $false
        foreach ($ri in $riskyIdentities) {
            if ($id -ieq $ri -or $id -ilike "*\$ri") { $isRiskyId = $true; break }
        }
        if (-not $isRiskyId) { continue }
        $rights = "$($ar.FileSystemRights)"
        if ($rights -match '(?i)FullControl|Modify|Write|TakeOwnership|ChangePermissions') {
            $nonAdminWrite.Add("${id}:${rights}")
        }
    }
    return [pscustomobject]@{
        Compliant = ($nonAdminWrite.Count -eq 0)
        Findings  = @($nonAdminWrite)
        Summary   = if ($nonAdminWrite.Count -eq 0) { 'Compliant' } else { "NonAdminWrite($($nonAdminWrite -join ', '))" }
    }
}

# ---------- system access ----------
function Get-IisAppCmdPath {
    $p = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'
    if (Test-Path -LiteralPath $p) { return $p }
    return $null
}

function Import-IisAdminModule {
    if (Get-Module -Name 'WebAdministration' -ErrorAction SilentlyContinue) { return $true }
    if (Get-Module -ListAvailable -Name 'WebAdministration' -ErrorAction SilentlyContinue) {
        try {
            Import-Module WebAdministration -ErrorAction Stop | Out-Null
            return $true
        } catch {
            return $false
        }
    }
    return $false
}

function Read-IisWebConfigProperty {
    param(
        [Parameter(Mandatory)][string]$Section,
        [Parameter(Mandatory)][string]$Property,
        [string]$Location = 'MACHINE/WEBROOT/APPHOST'
    )
    # Custom header removal check: customHeaders[name='X-Powered-By']
    if ($Property -imatch "^customHeaders\[name='([^']+)'\]$") {
        $hdrName = $Matches[1]
        $coll = Get-WebConfigurationProperty -PSPath $Location -Filter $Section -Name 'customHeaders.Collection' -ErrorAction Stop
        $found = @($coll | Where-Object { $_.name -ieq $hdrName })
        if ($found.Count -gt 0) {
            return [pscustomobject]@{ Exists = $true; Value = "$($found[0].value)" }
        }
        return [pscustomobject]@{ Exists = $false; Value = $null }
    }

    $prop = Get-WebConfigurationProperty -PSPath $Location -Filter $Section -Name $Property -ErrorAction Stop
    if ($null -eq $prop) {
        return [pscustomobject]@{ Exists = $false; Value = $null }
    }
    $val = if ($prop.PSObject.Properties.Name -contains 'Value') { $prop.Value } else { $prop }
    if ($val -is [TimeSpan]) { $val = $val.ToString() }
    return [pscustomobject]@{ Exists = $true; Value = "$val" }
}

function Get-IISState {
    param([Parameter(Mandatory)]$Rule)
    $parsed = Resolve-IisRuleTarget -Target $Rule.Target

    # Audit-only filesystem checks (SamplePaths / PathAcl) do not require WebAdministration
    if ($parsed.Scope -eq 'SamplePaths') {
        $candidates = @(
            (Join-Path $env:SystemDrive 'inetpub\iissamples'),
            (Join-Path $env:SystemDrive 'inetpub\scripts'),
            (Join-Path $env:SystemDrive 'inetpub\AdminScripts')
        )
        $present = @($candidates | Where-Object { Test-Path -LiteralPath $_ })
        return [pscustomobject]@{
            Exists     = ($present.Count -gt 0)
            Scope      = 'SamplePaths'
            Value      = if ($present.Count -gt 0) { $present -join '; ' } else { $null }
            NeedsAdmin = $false
        }
    }

    if ($parsed.Scope -eq 'PathAcl') {
        $expanded = [Environment]::ExpandEnvironmentVariables($parsed.Section)
        if (-not (Test-Path -LiteralPath $expanded)) {
            return [pscustomobject]@{ Exists = $false; Scope = 'PathAcl'; Value = $null; NeedsAdmin = $false }
        }
        try {
            $acl = Get-Acl -LiteralPath $expanded -ErrorAction Stop
            $res = Test-IisAclNonAdminWrite -AccessRules $acl.Access
            return [pscustomobject]@{
                Exists     = $true
                Scope      = 'PathAcl'
                Value      = $res.Summary
                NeedsAdmin = $false
            }
        } catch {
            if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.Message -match '(?i)Access is denied|Unauthorized') {
                return [pscustomobject]@{ Exists = $false; Scope = 'PathAcl'; Value = $null; NeedsAdmin = $true }
            }
            throw
        }
    }

    # IIS configuration reads require Administrator privileges
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        return [pscustomobject]@{ Exists = $false; Scope = $parsed.Scope; Value = $null; NeedsAdmin = $true }
    }

    if (-not (Import-IisAdminModule)) {
        return [pscustomobject]@{ Exists = $false; Scope = $parsed.Scope; Value = $null; NeedsAdmin = $false }
    }

    try {
        if ($parsed.Scope -eq 'Server') {
            $r = Read-IisWebConfigProperty -Section $parsed.Section -Property $Rule.Property -Location (Resolve-IisConfigPath -Scope Server -Section $parsed.Section)
            return [pscustomobject]@{
                Exists     = $r.Exists
                Scope      = 'Server'
                Value      = $r.Value
                NeedsAdmin = $false
            }
        }

        if ($parsed.Scope -eq 'Site') {
            $allSites = @(Get-Website -ErrorAction Stop)
            if ($parsed.SiteFilter -and $parsed.SiteFilter -ne '*') {
                $allSites = @($allSites | Where-Object { $_.Name -ieq $parsed.SiteFilter })
            }
            $siteList = [System.Collections.Generic.List[object]]::new()
            foreach ($s in ($allSites | Sort-Object Name)) {
                if ($parsed.Section -ieq 'Limits') {
                    $propName = $Rule.Property
                    $v = $s.limits.$propName
                    if ($v -is [TimeSpan]) { $v = $v.ToString() }
                    $siteList.Add([pscustomobject]@{ Name = $s.Name; Exists = ($null -ne $v); Value = if ($null -ne $v) { "$v" } else { $null } })
                } else {
                    $loc = Resolve-IisConfigPath -Scope Site -Section $parsed.Section -SiteName $s.Name
                    $r = Read-IisWebConfigProperty -Section $parsed.Section -Property $Rule.Property -Location $loc
                    $siteList.Add([pscustomobject]@{ Name = $s.Name; Exists = $r.Exists; Value = $r.Value })
                }
            }
            return [pscustomobject]@{
                Exists     = ($siteList.Count -gt 0)
                Scope      = 'Site'
                Sites      = @($siteList)
                NeedsAdmin = $false
            }
        }

        if ($parsed.Scope -eq 'AppPool') {
            $allPools = @(Get-ChildItem -Path 'IIS:\AppPools' -ErrorAction Stop)
            if ($parsed.SiteFilter -and $parsed.SiteFilter -ne '*') {
                $allPools = @($allPools | Where-Object { $_.Name -ieq $parsed.SiteFilter })
            }
            $poolList = [System.Collections.Generic.List[object]]::new()
            foreach ($p in ($allPools | Sort-Object Name)) {
                $curObj = $p
                $exists = $true
                foreach ($seg in ($Rule.Property -split '\.')) {
                    if ($null -eq $curObj -or -not ($curObj.PSObject.Properties.Name -contains $seg)) {
                        $exists = $false; $curObj = $null; break
                    }
                    $curObj = $curObj.$seg
                }
                if ($curObj -is [TimeSpan]) { $curObj = $curObj.ToString() }
                $poolList.Add([pscustomobject]@{
                    Name   = $p.Name
                    Exists = ($exists -and $null -ne $curObj)
                    Value  = if ($exists -and $null -ne $curObj) { "$curObj" } else { $null }
                })
            }
            return [pscustomobject]@{
                Exists     = ($poolList.Count -gt 0)
                Scope      = 'AppPool'
                Pools      = @($poolList)
                NeedsAdmin = $false
            }
        }
    } catch {
        if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.Message -match '(?i)Access is denied|Unauthorized|elevation') {
            return [pscustomobject]@{ Exists = $false; Scope = $parsed.Scope; Value = $null; NeedsAdmin = $true }
        }
        throw
    }

    return [pscustomobject]@{ Exists = $false; Scope = $parsed.Scope; Value = $null; NeedsAdmin = $false }
}

function ConvertTo-IISBackupEntry {
    param(
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    $scope = if ($Current -and $Current.PSObject.Properties.Name -contains 'Scope') { "$($Current.Scope)" } else { 'Server' }
    $prev = [ordered]@{
        Exists         = if ($Current) { [bool]$Current.Exists } else { $false }
        Scope          = $scope
        FormattedValue = Format-IISCurrentValue -Current $Current
    }
    if ($scope -eq 'Site' -and $Current.PSObject.Properties.Name -contains 'Sites') {
        $prev.Sites = @($Current.Sites | ForEach-Object { [ordered]@{ Name = $_.Name; Exists = [bool]$_.Exists; Value = $_.Value } })
    } elseif ($scope -eq 'AppPool' -and $Current.PSObject.Properties.Name -contains 'Pools') {
        $prev.Pools = @($Current.Pools | ForEach-Object { [ordered]@{ Name = $_.Name; Exists = [bool]$_.Exists; Value = $_.Value } })
    } else {
        $prev.Value = if ($Current) { $Current.Value } else { $null }
    }

    [ordered]@{
        Provider      = 'IIS'
        Id            = $Rule.Id
        Target        = $Rule.Target
        Property      = $Rule.Property
        PreviousState = $prev
        AppliedValue  = $Rule.Value
    }
}

function Invoke-IisConfigBackupOnce {
    param($Context)
    $state = $null
    if ($null -ne $Context) {
        if ($Context -is [hashtable]) {
            if (-not $Context.ContainsKey('IisBackupState')) { $Context['IisBackupState'] = @{} }
            $state = $Context['IisBackupState']
        } elseif ($Context.PSObject.Properties.Name -contains 'IisBackupState' -and $Context.IisBackupState -is [hashtable]) {
            $state = $Context.IisBackupState
        }
    }
    if ($null -ne $state -and $state.ContainsKey('BackupDone') -and $state.BackupDone) {
        return $state.AppCmdBackupName
    }
    $bkDirForSnapshot = if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('BackupDir')) { $Context['BackupDir'] }
        elseif ($Context.PSObject.Properties.Name -contains 'BackupDir') { $Context.BackupDir }
        else { $null }
    } else { $null }
    if ($bkDirForSnapshot) {
        # Exact copy of every config file Apply may touch: this is what Rollback restores.
        $sitePaths = @(Get-Website -ErrorAction SilentlyContinue | ForEach-Object { [Environment]::ExpandEnvironmentVariables("$($_.physicalPath)") })
        $files = Get-IisConfigFileList -SystemRoot $env:SystemRoot -SitePhysicalPaths $sitePaths
        $null = Save-IisConfigFileSnapshot -Paths $files -BackupDir $bkDirForSnapshot
    }
    if ($null -ne $state) { $state['BackupDone'] = $true }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backupName = "Hardening-$stamp"
    $appcmd = Get-IisAppCmdPath
    if ($appcmd) {
        $out = & $appcmd add backup $backupName 2>&1
        if ($LASTEXITCODE -eq 0) {
            if ($null -ne $state) { $state['AppCmdBackupName'] = $backupName }
            return $backupName
        }
        Write-Warning ("appcmd add backup failed: {0}" -f ($out -join ' '))
    }
    # Fallback: copy applicationHost.config next to modular manifest
    $appHost = Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config'
    $bkDir = if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('BackupDir')) { $Context['BackupDir'] }
        elseif ($Context.PSObject.Properties.Name -contains 'BackupDir') { $Context.BackupDir }
        else { $null }
    } else { $null }
    if ((Test-Path -LiteralPath $appHost) -and $bkDir) {
        $dest = Join-Path $bkDir 'applicationHost.config.bak'
        Copy-Item -LiteralPath $appHost -Destination $dest -Force
        if ($null -ne $state) { $state['AppHostBackupFile'] = $dest }
    }
    return $null
}

function Set-IISState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Rule,
        $Current,
        $Context
    )
    $parsed = Resolve-IisRuleTarget -Target $Rule.Target
    $lang = if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('Language')) { "$($Context['Language'])" }
        elseif ($Context.PSObject.Properties.Name -contains 'Language') { "$($Context.Language)" }
        else { 'en' }
    } else { 'en' }

    if ($parsed.Scope -in 'SamplePaths', 'PathAcl') {
        $reason = if ($lang -eq 'bg') {
            'Само проверка (Audit-only): изтриването на примерни файлове и промяната на NTFS права се извършват ръчно.'
        } else {
            'Audit-only check: removing sample files and modifying NTFS ACLs require manual remediation.'
        }
        return @{ Skipped = $true; Reason = $reason }
    }

    $auditOnly = Get-IisAuditOnlyReason -Section $parsed.Section -Property "$($Rule.Property)" -Language $(if ($lang -eq 'bg') { 'bg' } else { 'en' })
    if ($auditOnly) {
        Write-Warning "$($Rule.Id): $auditOnly"
        return @{ Skipped = $true; Reason = $auditOnly }
    }

    $targetDesc = "$($Rule.Target).$($Rule.Property)"
    if (-not $PSCmdlet.ShouldProcess($targetDesc, "Set IIS $($Rule.Property) = $($Rule.Value)")) {
        return @{ Skipped = $false }
    }

    if (-not (Import-IisAdminModule)) {
        throw 'WebAdministration PowerShell module is not available.'
    }

    # Always create an IIS config backup before the first change
    $bkName = Invoke-IisConfigBackupOnce -Context $Context
    $want = "$($Rule.Value)".Trim()
    $op = if ($Rule.PSObject.Properties.Name -contains 'Op' -and $Rule.Op) { "$($Rule.Op)".Trim().ToLowerInvariant() } else { 'eq' }

    if ($parsed.Scope -eq 'Server') {
        $serverPath = Resolve-IisConfigPath -Scope Server -Section $parsed.Section
        if ($op -eq 'absent' -and $Rule.Property -imatch "^customHeaders\[name='([^']+)'\]$") {
            $hdrName = $Matches[1]
            Remove-WebConfigurationProperty -PSPath $serverPath -Filter $parsed.Section -Name 'customHeaders' -AtElement @{ name = $hdrName } -ErrorAction Stop
        } else {
            Set-WebConfigurationProperty -PSPath $serverPath -Filter $parsed.Section -Name $Rule.Property -Value $want -ErrorAction Stop
        }
        return @{ Skipped = $false; AppcmdBackupName = $bkName }
    }

    if ($parsed.Scope -eq 'Site') {
        $sites = @($Current.Sites)
        foreach ($s in $sites) {
            if (Test-IisSingleValueCompliant -ActualValue $s.Value -ActualExists ([bool]$s.Exists) -Op $op -WantedValue $want) {
                continue
            }
            if ($parsed.Section -ieq 'Limits') {
                Set-ItemProperty -Path "IIS:\Sites\$($s.Name)" -Name "limits.$($Rule.Property)" -Value $want -ErrorAction Stop
            } elseif ($op -eq 'absent' -and $Rule.Property -imatch "^customHeaders\[name='([^']+)'\]$") {
                $hdrName = $Matches[1]
                Remove-WebConfigurationProperty -PSPath (Resolve-IisConfigPath -Scope Site -Section $parsed.Section -SiteName $s.Name) -Filter $parsed.Section -Name 'customHeaders' -AtElement @{ name = $hdrName } -ErrorAction Stop
            } else {
                Set-WebConfigurationProperty -PSPath (Resolve-IisConfigPath -Scope Site -Section $parsed.Section -SiteName $s.Name) -Filter $parsed.Section -Name $Rule.Property -Value $want -ErrorAction Stop
            }
        }
        return @{ Skipped = $false; AppcmdBackupName = $bkName }
    }

    if ($parsed.Scope -eq 'AppPool') {
        $pools = @($Current.Pools)
        foreach ($p in $pools) {
            if (Test-IisSingleValueCompliant -ActualValue $p.Value -ActualExists ([bool]$p.Exists) -Op $op -WantedValue $want) {
                continue
            }
            Set-ItemProperty -Path "IIS:\AppPools\$($p.Name)" -Name $Rule.Property -Value $want -ErrorAction Stop
        }
        return @{ Skipped = $false; AppcmdBackupName = $bkName }
    }

    return @{ Skipped = $false; AppcmdBackupName = $bkName }
}

function Restore-IISState {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]$Entry,
        $Context
    )
    $prev = $Entry.PreviousState
    if ($null -eq $prev) { return }
    $parsed = Resolve-IisRuleTarget -Target $Entry.Target
    if ($parsed.Scope -in 'SamplePaths', 'PathAcl') { return }

    # Preferred: restore the config files snapshotted before the first IIS change (once per Rollback).
    # Writing the previous effective values back instead would turn inherited defaults into explicit
    # settings and leave behind the web.config files that Apply created.
    $bkDir = if ($null -ne $Context) {
        if ($Context -is [hashtable] -and $Context.ContainsKey('BackupDir')) { $Context['BackupDir'] }
        elseif ($Context.PSObject.Properties.Name -contains 'BackupDir') { $Context.BackupDir }
        else { $null }
    } else { $null }
    if ($bkDir -and (Test-Path -LiteralPath (Join-Path $bkDir 'iis-config\index.json'))) {
        $rs = $null
        if ($Context -is [hashtable]) {
            if (-not $Context.ContainsKey('IisRestoreState')) { $Context['IisRestoreState'] = @{} }
            $rs = $Context['IisRestoreState']
        } elseif ($Context.PSObject.Properties.Name -contains 'IisRestoreState' -and $Context.IisRestoreState -is [hashtable]) {
            $rs = $Context.IisRestoreState
        }
        if ($null -ne $rs -and $rs.ContainsKey('FilesRestored')) { return }
        Restore-IisConfigFileSnapshot -BackupDir $bkDir -WhatIf:$WhatIfPreference
        if ($null -ne $rs) { $rs['FilesRestored'] = $true }
        return
    }

    if (-not $PSCmdlet.ShouldProcess("$($Entry.Target).$($Entry.Property)", "Restore IIS previous state ($($prev.FormattedValue))")) {
        return
    }
    if (-not (Import-IisAdminModule)) {
        throw 'WebAdministration PowerShell module is not available.'
    }

    if ($parsed.Scope -eq 'Server') {
        $serverPath = Resolve-IisConfigPath -Scope Server -Section $parsed.Section
        if ($Entry.Property -imatch "^customHeaders\[name='([^']+)'\]$" -and $prev.Exists) {
            $hdrName = $Matches[1]
            Add-WebConfigurationProperty -PSPath $serverPath -Filter $parsed.Section -Name 'customHeaders' -Value @{ name = $hdrName; value = "$($prev.Value)" } -ErrorAction Stop
        } elseif ($prev.Exists -and $null -ne $prev.Value) {
            Set-WebConfigurationProperty -PSPath $serverPath -Filter $parsed.Section -Name $Entry.Property -Value "$($prev.Value)" -ErrorAction Stop
        }
        return
    }

    if ($parsed.Scope -eq 'Site' -and $prev.PSObject.Properties.Name -contains 'Sites') {
        foreach ($s in @($prev.Sites)) {
            if ($parsed.Section -ieq 'Limits' -and $s.Exists -and $null -ne $s.Value) {
                Set-ItemProperty -Path "IIS:\Sites\$($s.Name)" -Name "limits.$($Entry.Property)" -Value "$($s.Value)" -ErrorAction Stop
            } elseif ($Entry.Property -imatch "^customHeaders\[name='([^']+)'\]$" -and $s.Exists) {
                $hdrName = $Matches[1]
                Add-WebConfigurationProperty -PSPath (Resolve-IisConfigPath -Scope Site -Section $parsed.Section -SiteName $s.Name) -Filter $parsed.Section -Name 'customHeaders' -Value @{ name = $hdrName; value = "$($s.Value)" } -ErrorAction Stop
            } elseif ($s.Exists -and $null -ne $s.Value) {
                Set-WebConfigurationProperty -PSPath (Resolve-IisConfigPath -Scope Site -Section $parsed.Section -SiteName $s.Name) -Filter $parsed.Section -Name $Entry.Property -Value "$($s.Value)" -ErrorAction Stop
            }
        }
        return
    }

    if ($parsed.Scope -eq 'AppPool' -and $prev.PSObject.Properties.Name -contains 'Pools') {
        foreach ($p in @($prev.Pools)) {
            if ($p.Exists -and $null -ne $p.Value) {
                Set-ItemProperty -Path "IIS:\AppPools\$($p.Name)" -Name $Entry.Property -Value "$($p.Value)" -ErrorAction Stop
            }
        }
    }
}
