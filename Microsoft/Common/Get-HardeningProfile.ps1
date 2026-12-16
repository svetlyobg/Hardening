<#
.SYNOPSIS
  Data-driven profile loader, validator, risk evaluator, canonical value serializers,
  plan validation helpers, and shared System Restore point helper.
#>

$script:AllowedSeverities  = @('CAT1', 'CAT2', 'CAT3')
$script:AllowedPolicyTypes = @('Audit', 'Account', 'Right')
$script:AllowedRisks       = @('Low', 'Medium', 'High')
$script:AllowedAsrModes    = @('Block', 'Audit', 'Warn')
$script:AsrModeValueMap    = @{ Block = '1'; Audit = '2'; Warn = '6' }
$script:DefaultKnownRuleTypes = @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState', 'IIS', 'Exchange', 'MySQL', 'SqlServer', 'LocalAccount', 'Script')
$script:AuditOnlyRuleTypes = @('SecurityState', 'Script')

function Get-AvailableBaseline {
    param(
        [string]$BaselinesRoot = (Join-Path (Split-Path $PSScriptRoot -Parent) 'Baselines'),
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $list = [System.Collections.Generic.List[object]]::new()
    if (-not (Test-Path -LiteralPath $BaselinesRoot)) { return @() }
    foreach ($dir in (Get-ChildItem -LiteralPath $BaselinesRoot -Directory | Sort-Object Name)) {
        $manifestPath = Join-Path $dir.FullName 'baseline.psd1'
        if (-not (Test-Path -LiteralPath $manifestPath)) { continue }
        $meta = Import-PowerShellDataFile -LiteralPath $manifestPath
        foreach ($reqKey in @('Name', 'DisplayName', 'StigFile', 'Detect')) {
            if (-not $meta.ContainsKey($reqKey) -or $null -eq $meta[$reqKey] -or [string]::IsNullOrWhiteSpace("$($meta[$reqKey])")) {
                $errMsg = if ($Language -eq 'bg') {
                    "Невалиден baseline.psd1 в '$($dir.FullName)': липсва задължителният ключ '$reqKey'."
                } else {
                    "Invalid baseline.psd1 in '$($dir.FullName)': missing required key '$reqKey'."
                }
                throw $errMsg
            }
        }
        $csvs = @()
        $stigCsv = Join-Path $dir.FullName 'stig-settings.csv'
        if (Test-Path -LiteralPath $stigCsv) { $csvs += $stigCsv }
        $customCsv = Join-Path $dir.FullName 'custom-settings.csv'
        if (Test-Path -LiteralPath $customCsv) { $csvs += $customCsv }
        $modCsv = Join-Path $dir.FullName 'modular-settings.csv'

        $list.Add([pscustomobject]@{
            Name        = [string]$meta.Name
            FolderName  = $dir.Name
            DisplayName = $meta.DisplayName
            StigFile    = [string]$meta.StigFile
            Detect      = [string]$meta.Detect
            Folder      = $dir.FullName
            CsvFiles    = $csvs
            ModularFile = if (Test-Path -LiteralPath $modCsv) { $modCsv } else { $null }
        })
    }
    return @($list | Sort-Object Name)
}

function Resolve-RequestedBaseline {
    param(
        [string[]]$Requested,
        [object[]]$Available,
        $Environment,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $reqList = @($Requested | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    if ($reqList.Count -eq 0) {
        return [pscustomobject]@{ Applicable = @(); Inapplicable = @() }
    }

    $availList = @($Available | Sort-Object Name)
    $validNames = (@($availList | ForEach-Object { $_.Name }) + @('Auto', 'None')) -join ', '

    $hasNone = @($reqList | Where-Object { $_ -ieq 'None' }).Count -gt 0
    if ($hasNone) {
        if ($reqList.Count -gt 1) {
            $errMsg = if ($Language -eq 'bg') {
                "Не може да комбинирате -Baseline None с други набори ($($reqList -join ', '))."
            } else {
                "Cannot combine -Baseline None with other baselines ($($reqList -join ', '))."
            }
            throw $errMsg
        }
        return [pscustomobject]@{ Applicable = @(); Inapplicable = @() }
    }

    $selected = [System.Collections.Generic.List[object]]::new()
    $seenNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $hasAuto = @($reqList | Where-Object { $_ -ieq 'Auto' }).Count -gt 0
    if ($hasAuto) {
        foreach ($b in $availList) {
            if ($seenNames.Add($b.Name)) { $selected.Add($b) }
        }
    }

    foreach ($req in $reqList) {
        if ($req -ieq 'Auto') { continue }
        $match = $availList | Where-Object { $_.Name -ieq $req -or $_.FolderName -ieq $req } | Select-Object -First 1
        if ($null -eq $match) {
            $errMsg = if ($Language -eq 'bg') {
                "Непознат набор (baseline) '$req'. Валидни стойности: $validNames"
            } else {
                "Unknown baseline '$req'. Valid values: $validNames"
            }
            throw $errMsg
        }
        if ($seenNames.Add($match.Name)) { $selected.Add($match) }
    }

    $applicable = [System.Collections.Generic.List[object]]::new()
    $inapplicable = [System.Collections.Generic.List[object]]::new()
    foreach ($b in ($selected | Sort-Object Name)) {
        if ($null -ne $Environment -and (Get-Command 'Test-BaselineApplicability' -ErrorAction SilentlyContinue)) {
            $appRes = Test-BaselineApplicability -Detect $b.Detect -Environment $Environment -Language $Language
            if (-not $appRes.Applicable) {
                $inapplicable.Add([pscustomobject]@{
                    Name        = $b.Name
                    DisplayName = $b.DisplayName
                    Detect      = $b.Detect
                    Reason      = $appRes.Reason
                })
                continue
            }
        }
        $applicable.Add($b)
    }

    return [pscustomobject]@{
        Applicable   = @($applicable)
        Inapplicable = @($inapplicable)
    }
}

function Import-HardeningProfileConfig {
    param(
        [string]$Path = (Join-Path $PSScriptRoot 'profiles.psd1'),
        [string[]]$KnownRuleTypes,
        [string[]]$KnownBaselines,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        $errMsg = if ($Language -eq 'bg') { "Файлът с профили не е намерен: $Path" } else { "Profile data file not found: $Path" }
        throw $errMsg
    }

    $data = Import-PowerShellDataFile -LiteralPath $Path
    if ($null -eq $data -or -not ($data -is [hashtable]) -or -not $data.ContainsKey('Profiles')) {
        $errMsg = if ($Language -eq 'bg') { "Невалиден файл с профили (липсва секция 'Profiles'): $Path" } else { "Invalid profile data file (missing 'Profiles' section): $Path" }
        throw $errMsg
    }

    $validRuleTypes = if ($KnownRuleTypes -and $KnownRuleTypes.Count -gt 0) { $KnownRuleTypes } else { $script:DefaultKnownRuleTypes }
    $validBaselines = if ($KnownBaselines -and $KnownBaselines.Count -gt 0) {
        $KnownBaselines
    } else {
        @(Get-AvailableBaseline -Language $Language | ForEach-Object { $_.Name })
    }

    foreach ($pName in $data.Profiles.Keys) {
        $p = $data.Profiles[$pName]
        if ($null -eq $p -or -not ($p -is [hashtable])) {
            throw "Invalid profile definition '$pName' in $Path"
        }
        foreach ($s in @($p.Severity)) {
            if ($s -notin $script:AllowedSeverities) {
                $errMsg = if ($Language -eq 'bg') {
                    "Невалидна стойност Severity '$s' в профил '$pName' ($Path). Позволени: $($script:AllowedSeverities -join ', ')"
                } else {
                    "Unknown Severity '$s' in profile '$pName' ($Path). Allowed: $($script:AllowedSeverities -join ', ')"
                }
                throw $errMsg
            }
        }
        foreach ($pt in @($p.PolicyType)) {
            if ($pt -notin $script:AllowedPolicyTypes) {
                $errMsg = if ($Language -eq 'bg') {
                    "Невалиден PolicyType '$pt' в профил '$pName' ($Path). Позволени: $($script:AllowedPolicyTypes -join ', ')"
                } else {
                    "Unknown PolicyType '$pt' in profile '$pName' ($Path). Allowed: $($script:AllowedPolicyTypes -join ', ')"
                }
                throw $errMsg
            }
        }
        foreach ($rt in @($p.RuleType)) {
            if ($rt -notin $validRuleTypes) {
                $errMsg = if ($Language -eq 'bg') {
                    "Невалиден RuleType '$rt' в профил '$pName' ($Path). Позволени: $($validRuleTypes -join ', ')"
                } else {
                    "Unknown RuleType '$rt' in profile '$pName' ($Path). Allowed: $($validRuleTypes -join ', ')"
                }
                throw $errMsg
            }
        }
        if ($p.ContainsKey('Baselines') -and $null -ne $p.Baselines) {
            foreach ($bl in @($p.Baselines)) {
                if ([string]::IsNullOrWhiteSpace("$bl")) { continue }
                if ($validBaselines.Count -gt 0 -and "$bl" -notin $validBaselines) {
                    $errMsg = if ($Language -eq 'bg') {
                        "Невалиден набор Baselines '$bl' в профил '$pName' ($Path). Позволени: $($validBaselines -join ', ')"
                    } else {
                        "Unknown baseline '$bl' in profile '$pName' ($Path). Allowed: $($validBaselines -join ', ')"
                    }
                    throw $errMsg
                }
            }
        }
        if ($p.ContainsKey('AsrMode') -and -not [string]::IsNullOrWhiteSpace("$($p.AsrMode)")) {
            $am = "$($p.AsrMode)".Trim()
            if ($am -notin $script:AllowedAsrModes) {
                $errMsg = if ($Language -eq 'bg') {
                    "Невалиден AsrMode '$am' в профил '$pName' ($Path). Позволени: $($script:AllowedAsrModes -join ', ')"
                } else {
                    "Unknown AsrMode '$am' in profile '$pName' ($Path). Allowed: $($script:AllowedAsrModes -join ', ')"
                }
                throw $errMsg
            }
        }
    }

    $defRisk = if ($data.ContainsKey('DefaultRisk') -and $data.DefaultRisk) { "$($data.DefaultRisk)" } else { 'Low' }
    if ($defRisk -notin $script:AllowedRisks) {
        $errMsg = if ($Language -eq 'bg') {
            "Невалиден DefaultRisk '$defRisk' в $Path. Позволени: $($script:AllowedRisks -join ', ')"
        } else {
            "Unknown DefaultRisk '$defRisk' in $Path. Allowed: $($script:AllowedRisks -join ', ')"
        }
        throw $errMsg
    }

    if ($data.ContainsKey('RiskRules') -and $null -ne $data.RiskRules) {
        $idx = 0
        foreach ($rr in @($data.RiskRules)) {
            $idx++
            if (-not $rr.ContainsKey('Risk') -or "$($rr.Risk)" -notin $script:AllowedRisks) {
                $errMsg = if ($Language -eq 'bg') {
                    "Невалиден Risk '$($rr.Risk)' в RiskRules[$idx] ($Path). Позволени: $($script:AllowedRisks -join ', ')"
                } else {
                    "Unknown Risk '$($rr.Risk)' in RiskRules[$idx] ($Path). Allowed: $($script:AllowedRisks -join ', ')"
                }
                throw $errMsg
            }
        }
    }

    return $data
}

function Resolve-HardeningProfile {
    param(
        [Parameter(Mandatory)][hashtable]$Config,
        [Parameter(Mandatory)][string]$ProfileName,
        [string[]]$ExplicitSeverity,
        [string[]]$ExplicitPolicyType,
        [string[]]$ExplicitRuleType,
        [string[]]$ExplicitBaseline,
        [string]$ExplicitAsrMode,
        [string[]]$KnownBaselines,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $matchedKey = $null
    foreach ($k in $Config.Profiles.Keys) {
        if ("$k" -ieq $ProfileName) { $matchedKey = $k; break }
    }
    if ($null -eq $matchedKey) {
        $validNames = (@($Config.Profiles.Keys) | Sort-Object) -join ', '
        $errMsg = if ($Language -eq 'bg') {
            "Непознат профил '$ProfileName'. Валидни профили: $validNames"
        } else {
            "Unknown profile '$ProfileName'. Valid profiles: $validNames"
        }
        throw $errMsg
    }

    $p = $Config.Profiles[$matchedKey]
    $profBaselines = if ($p.ContainsKey('Baselines') -and $null -ne $p.Baselines) { @($p.Baselines | Where-Object { -not [string]::IsNullOrWhiteSpace("$_") }) } else { @() }
    if ($KnownBaselines -and $KnownBaselines.Count -gt 0) {
        foreach ($bl in $profBaselines) {
            if ("$bl" -notin $KnownBaselines) {
                $errMsg = if ($Language -eq 'bg') {
                    "Невалиден набор Baselines '$bl' в профил '$matchedKey'. Позволени: $($KnownBaselines -join ', ')"
                } else {
                    "Unknown baseline '$bl' in profile '$matchedKey'. Allowed: $($KnownBaselines -join ', ')"
                }
                throw $errMsg
            }
        }
    }
    $profAsrMode = if ($p.ContainsKey('AsrMode') -and -not [string]::IsNullOrWhiteSpace("$($p.AsrMode)")) { "$($p.AsrMode)".Trim() } else { '' }
    if ($profAsrMode -and $profAsrMode -notin $script:AllowedAsrModes) {
        $errMsg = if ($Language -eq 'bg') {
            "Невалиден AsrMode '$profAsrMode' в профил '$matchedKey'. Позволени: $($script:AllowedAsrModes -join ', ')"
        } else {
            "Unknown AsrMode '$profAsrMode' in profile '$matchedKey'. Allowed: $($script:AllowedAsrModes -join ', ')"
        }
        throw $errMsg
    }
    $resolvedAsrMode = if (-not [string]::IsNullOrWhiteSpace($ExplicitAsrMode)) { $ExplicitAsrMode.Trim() } else { $profAsrMode }
    if ($resolvedAsrMode -and $resolvedAsrMode -notin $script:AllowedAsrModes) {
        $errMsg = if ($Language -eq 'bg') {
            "Невалиден AsrMode '$resolvedAsrMode'. Позволени: $($script:AllowedAsrModes -join ', ')"
        } else {
            "Unknown AsrMode '$resolvedAsrMode'. Allowed: $($script:AllowedAsrModes -join ', ')"
        }
        throw $errMsg
    }

    $resolvedBaselines = if ($ExplicitBaseline -and $ExplicitBaseline.Count -gt 0) {
        if (@($ExplicitBaseline | Where-Object { $_ -ieq 'None' }).Count -gt 0 -and $ExplicitBaseline.Count -eq 1) {
            @()
        } else {
            @($ExplicitBaseline)
        }
    } else {
        @($profBaselines)
    }

    [pscustomobject]@{
        Name       = $matchedKey
        Severity   = if ($ExplicitSeverity -and $ExplicitSeverity.Count -gt 0)     { @($ExplicitSeverity) }   else { @($p.Severity) }
        PolicyType = if ($ExplicitPolicyType -and $ExplicitPolicyType.Count -gt 0) { @($ExplicitPolicyType) } else { @($p.PolicyType) }
        RuleType   = if ($ExplicitRuleType -and $ExplicitRuleType.Count -gt 0)     { @($ExplicitRuleType) }   else { @($p.RuleType) }
        Baselines  = $resolvedBaselines
        AsrMode    = $resolvedAsrMode
    }
}

function Test-IsAsrRegistryRule {
    param(
        [Parameter(Mandatory)]$Rule
    )
    $path = if ($Rule.PSObject.Properties.Name -contains 'Path') { "$($Rule.Path)".Trim().TrimEnd('\') } else { '' }
    $name = if ($Rule.PSObject.Properties.Name -contains 'Name') { "$($Rule.Name)".Trim() } else { '' }
    if ($path -notmatch '(?i)\\Windows Defender Exploit Guard\\ASR\\Rules$') { return $false }
    return ($name -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
}

function Resolve-AsrRuleWantedValue {
    param(
        [Parameter(Mandatory)]$Rule,
        [string]$AsrMode,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $stigVal = "$($Rule.Value)".Trim()
    if ([string]::IsNullOrWhiteSpace($AsrMode) -or -not (Test-IsAsrRegistryRule -Rule $Rule)) {
        return [pscustomobject]@{
            WantedValue     = $stigVal
            StigValue       = $stigVal
            IsAsrOverridden = $false
            Note            = ''
        }
    }
    $modeKey = $AsrMode.Trim()
    if (-not $script:AsrModeValueMap.ContainsKey($modeKey)) {
        $errMsg = if ($Language -eq 'bg') {
            "Невалиден AsrMode '$modeKey'. Позволени: $($script:AllowedAsrModes -join ', ')"
        } else {
            "Unknown AsrMode '$modeKey'. Allowed: $($script:AllowedAsrModes -join ', ')"
        }
        throw $errMsg
    }
    $targetVal = $script:AsrModeValueMap[$modeKey]
    $note = ''
    if ($stigVal -eq '1' -and $targetVal -ne '1') {
        $note = if ($Language -eq 'bg') {
            "$modeKey (STIG изисква Block)"
        } else {
            "$modeKey (STIG requires Block)"
        }
    }
    return [pscustomobject]@{
        WantedValue     = $targetVal
        StigValue       = $stigVal
        IsAsrOverridden = ($targetVal -ne $stigVal)
        Note            = $note
    }
}

function Get-AsrStrictnessRank {
    param($Value)
    if ($null -eq $Value) { return -1 }
    switch ("$Value".Trim()) {
        '1' { return 3 }   # Block (strictest)
        '6' { return 2 }   # Warn
        '2' { return 1 }   # Audit
        '0' { return 0 }   # Off
        default { return -1 }  # Not configured (5) or unknown -> weakest
    }
}

function Test-AsrStricterCompliant {
    param(
        $CurrentValue,
        [string]$WantedValue,
        [string]$CurrentKind,
        [string]$ExpectedType
    )
    if ($null -eq $CurrentValue) { return $false }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedType) -and $CurrentKind -ine $ExpectedType) { return $false }
    # Strictness order: Block(1) > Warn(6) > Audit(2) > Off(0) > NotConfigured(5)/unknown.
    # Never downgrade a current state that is equal to or stricter than the wanted state.
    $curRank  = Get-AsrStrictnessRank -Value $CurrentValue
    $wantRank = Get-AsrStrictnessRank -Value $WantedValue
    if ($curRank -lt 0 -or $wantRank -lt 0) { return $false }
    return ($curRank -ge $wantRank)
}

function Get-BaselineManagedAsrGuid {
    param([object[]]$Baselines)
    $guids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($b in @($Baselines)) {
        if ($null -eq $b) { continue }
        $rows = @()
        if ($b.PSObject.Properties.Name -contains 'Rows' -and $null -ne $b.Rows) {
            $rows = @($b.Rows)
        } elseif ($b.PSObject.Properties.Name -contains 'CsvFiles' -and $null -ne $b.CsvFiles) {
            foreach ($f in @($b.CsvFiles)) {
                if ($f -and (Test-Path -LiteralPath $f)) {
                    $rows += @(Import-Csv -LiteralPath $f)
                }
            }
        }
        foreach ($r in $rows) {
            if ($null -ne $r -and (Test-IsAsrRegistryRule -Rule $r)) {
                [void]$guids.Add("$($r.Name)".Trim())
            }
        }
    }
    return ,$guids
}

function Test-ModularAsrManagedByBaseline {
    param(
        [Parameter(Mandatory)]$Item,
        $ManagedAsrGuids,
        [string]$AsrMode = '',
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($null -eq $ManagedAsrGuids -or $ManagedAsrGuids.Count -eq 0) {
        return [pscustomobject]@{ IsManaged = $false; Reason = '' }
    }
    if ($Item -is [System.Collections.IDictionary]) {
        $Item = [pscustomobject]$Item
    }
    $type = if ($Item.PSObject.Properties.Name -contains 'Type') { "$($Item.Type)".Trim() } else { '' }
    if ($type -ine 'Defender') {
        return [pscustomobject]@{ IsManaged = $false; Reason = '' }
    }

    $guid = ''
    $isAsrTarget = $false
    if ($Item.PSObject.Properties.Name -contains 'Target' -and "$($Item.Target)".Trim() -ieq 'ASR') {
        $isAsrTarget = $true
        if ($Item.PSObject.Properties.Name -contains 'Property') {
            $guid = "$($Item.Property)".Trim()
        }
    } elseif ($Item.PSObject.Properties.Name -contains 'Setting' -and "$($Item.Setting)" -match '(?i)^(?:Defender:)?ASR[\\/.]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$') {
        $isAsrTarget = $true
        $guid = $Matches[1].Trim()
    }

    if (-not $isAsrTarget -or [string]::IsNullOrWhiteSpace($guid)) {
        return [pscustomobject]@{ IsManaged = $false; Reason = '' }
    }

    $matched = $false
    if ($ManagedAsrGuids -is [System.Collections.Generic.HashSet[string]]) {
        $matched = $ManagedAsrGuids.Contains($guid)
    } else {
        $matched = (@($ManagedAsrGuids | Where-Object { "$_" -ieq $guid }).Count -gt 0)
    }

    if (-not $matched) {
        return [pscustomobject]@{ IsManaged = $false; Reason = '' }
    }

    $modeLabel = if (-not [string]::IsNullOrWhiteSpace($AsrMode)) { $AsrMode.Trim() } else { 'STIG' }
    $reason = if ($Language -eq 'bg') {
        "управлява се от набор Defender (AsrMode=$modeLabel)"
    } else {
        "managed by the Defender baseline (AsrMode=$modeLabel)"
    }
    return [pscustomobject]@{ IsManaged = $true; Reason = $reason }
}

function Test-ApplyPlanElevationRequirement {
    param(
        [object[]]$Items,
        [bool]$IsAdmin,
        [bool]$WhatIfMode,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($IsAdmin) { return $true }
    if (-not $WhatIfMode) {
        $errMsg = if ($Language -eq 'bg') {
            'Стартирайте PowerShell като администратор, за да приложите плана.'
        } else {
            'Run from an elevated (Administrator) PowerShell to apply the plan.'
        }
        throw $errMsg
    }
    $elevEngines = @($Items | Where-Object { $_.Engine -in 'Policy', 'Modular' } | ForEach-Object { "$($_.Engine)" } | Select-Object -Unique)
    if ($elevEngines.Count -gt 0) {
        $list = $elevEngines -join '/'
        $errMsg = if ($Language -eq 'bg') {
            "Планът съдържа $list елементи, които изискват администраторски права дори при -WhatIf. Стартирайте PowerShell като администратор."
        } else {
            "This plan includes $list items, which require Administrator privileges even with -WhatIf. Run from an elevated PowerShell."
        }
        throw $errMsg
    }
    return $true
}

function Test-ApplyPlanBaselineApplicability {
    param(
        [object[]]$PlanItems,
        [object[]]$AvailableBaselines,
        [Parameter(Mandatory)]$Environment,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $active = [System.Collections.Generic.List[object]]::new()
    $skipped = [System.Collections.Generic.List[object]]::new()
    $cache = @{}

    foreach ($it in @($PlanItems)) {
        if ($null -eq $it) { continue }
        $setName = if ($it.PSObject.Properties.Name -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($it.Set)")) {
            "$($it.Set)".Trim()
        } else { 'OS' }

        if ($setName -ieq 'OS') {
            $active.Add($it)
            continue
        }

        $key = $setName.ToLowerInvariant()
        if (-not $cache.ContainsKey($key)) {
            $bMatch = @($AvailableBaselines | Where-Object { $_.Name -ieq $setName } | Select-Object -First 1)
            if ($bMatch.Count -gt 0) {
                $cache[$key] = Test-BaselineApplicability -Detect $bMatch[0].Detect -Environment $Environment -Language $Language
            } else {
                # Missing baseline will be handled by the stale-plan rule-removed check in the registry engine
                $cache[$key] = [pscustomobject]@{ Applicable = $true; Reason = '' }
            }
        }

        $appRes = $cache[$key]
        if (-not $appRes.Applicable) {
            $skipped.Add([pscustomobject]@{
                Item   = $it
                Set    = $setName
                Reason = $appRes.Reason
            })
        } else {
            $active.Add($it)
        }
    }

    return [pscustomobject]@{
        ActiveItems  = @($active)
        SkippedItems = @($skipped)
    }
}

function Get-RuleRiskLevel {
    param(
        [Parameter(Mandatory)]$Rule,
        [Parameter(Mandatory)][string]$Engine,
        [Parameter(Mandatory)][hashtable]$Config
    )
    # 1. Explicit per-row Risk column always overrides RiskRules
    if ($Rule.PSObject.Properties.Name -contains 'Risk' -and -not [string]::IsNullOrWhiteSpace("$($Rule.Risk)")) {
        $rowRisk = "$($Rule.Risk)".Trim()
        if ($rowRisk -notin $script:AllowedRisks) {
            throw "Invalid Risk '$rowRisk' on rule '$($Rule.Id)'. Allowed: $($script:AllowedRisks -join ', ')"
        }
        return $rowRisk
    }

    # Normalize rule fields into a lookup table
    $fields = @{
        Engine   = $Engine
        Type     = if ($Engine -eq 'Registry') { 'Registry' } elseif ($Rule.PSObject.Properties.Name -contains 'Type') { "$($Rule.Type)" } else { '' }
        Set      = if ($Rule.PSObject.Properties.Name -contains 'Set')      { "$($Rule.Set)" }      else { '' }
        Severity = if ($Rule.PSObject.Properties.Name -contains 'Severity') { "$($Rule.Severity)" } else { '' }
        Path     = if ($Rule.PSObject.Properties.Name -contains 'Path')     { "$($Rule.Path)" }     else { '' }
        Name     = if ($Rule.PSObject.Properties.Name -contains 'Name')     { "$($Rule.Name)" }     else { '' }
        Target   = if ($Rule.PSObject.Properties.Name -contains 'Target')   { "$($Rule.Target)" }   else { '' }
        Property = if ($Rule.PSObject.Properties.Name -contains 'Property') { "$($Rule.Property)" } else { '' }
        Value    = if ($Rule.PSObject.Properties.Name -contains 'Value')    { "$($Rule.Value)" }    else { '' }
        Key      = if ($Rule.PSObject.Properties.Name -contains 'Key')      { "$($Rule.Key)" }      else { '' }
    }

    foreach ($rr in @($Config.RiskRules)) {
        $allMatch = $true
        foreach ($k in $rr.Keys) {
            if ($k -eq 'Risk') { continue }
            $expected = "$($rr[$k])"
            if ($k -like '*Match') {
                $fieldName = $k.Substring(0, $k.Length - 5)
                $actual = if ($fields.ContainsKey($fieldName)) { $fields[$fieldName] } else { '' }
                if ($actual -notmatch $expected) {
                    $allMatch = $false
                    break
                }
            } else {
                $actual = if ($fields.ContainsKey($k)) { $fields[$k] } else { '' }
                if ($actual -ine $expected) {
                    $allMatch = $false
                    break
                }
            }
        }
        if ($allMatch) { return "$($rr.Risk)" }
    }

    if ($Config.ContainsKey('DefaultRisk') -and $Config.DefaultRisk) {
        return "$($Config.DefaultRisk)"
    }
    return 'Low'
}

# ---------- canonical serialization & plan helpers (pure, unit-testable) ----------
function ConvertTo-CanonicalRegistryValue {
    param(
        $Value,
        [string]$Kind
    )
    if ($null -eq $Value -or $Kind -ieq 'Absent' -or [string]::IsNullOrWhiteSpace($Kind)) {
        return [pscustomobject]@{ Value = $null; Kind = 'Absent' }
    }
    switch ($Kind) {
        'MultiString' {
            $arr = @($Value | ForEach-Object { "$_" })
            $json = ConvertTo-Json -InputObject $arr -Compress
            return [pscustomobject]@{ Value = $json; Kind = 'MultiString' }
        }
        { $_ -in 'Binary', 'None' } {
            $bytes = [byte[]]@($Value)
            $hex = ($bytes | ForEach-Object { $_.ToString('X2') }) -join ''
            return [pscustomobject]@{ Value = $hex; Kind = $Kind }
        }
        { $_ -in 'DWord', 'QWord' } {
            return [pscustomobject]@{ Value = "$([int64]$Value)"; Kind = $Kind }
        }
        default {
            return [pscustomobject]@{ Value = "$Value"; Kind = $Kind }
        }
    }
}

function ConvertTo-CanonicalPolicyCurrent {
    param(
        [Parameter(Mandatory)][string]$Type,
        $Current
    )
    switch ($Type) {
        'Audit' {
            if ($null -eq $Current) { return $null }
            return "$Current".Trim()
        }
        'Account' {
            if ($null -eq $Current -or "$Current" -eq '') { return $null }
            return "$Current".Trim()
        }
        'Right' {
            if ($null -eq $Current -or "$Current" -eq '') { return '' }
            if (Get-Command 'ConvertTo-SidSet' -ErrorAction SilentlyContinue) {
                return (@(ConvertTo-SidSet "$Current") -join ',')
            }
            $sids = @("$Current" -split '[,;]' | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ } | Sort-Object -Unique)
            return ($sids -join ',')
        }
        default {
            if ($null -eq $Current) { return $null }
            return "$Current".Trim()
        }
    }
}

function ConvertTo-CanonicalModularCurrent {
    param(
        [Parameter(Mandatory)][string]$ProviderName,
        [Parameter(Mandatory)]$Rule,
        $Current
    )
    if ($null -eq $Current) { return $null }
    switch ($ProviderName) {
        'Service' {
            if (-not $Current.Exists) { return 'NotInstalled' }
            $prop = if ($Rule.PSObject.Properties.Name -contains 'Property' -and $Rule.Property) { "$($Rule.Property)".Trim() } else { 'StartType' }
            $normStart = if (Get-Command 'ConvertTo-NormalizedServiceStartType' -ErrorAction SilentlyContinue) {
                ConvertTo-NormalizedServiceStartType "$($Current.StartType)"
            } else {
                "$($Current.StartType)"
            }
            switch ($prop) {
                'StartType' { return $normStart }
                'Status'    { return "$($Current.Status)" }
                'State'     { return "${normStart}:$($Current.Status)" }
                default     { return $normStart }
            }
        }
        'Feature' {
            if (-not $Current.Exists) { return 'NotInstalled' }
            return "$($Current.State)"
        }
        'Firewall' {
            if (-not $Current.Exists) { return $null }
            return "$($Current.Value)"
        }
        'Defender' {
            if ($Rule.Target -ieq 'ASR') {
                if (-not $Current.Exists) { return 'Disabled' }
                if (Get-Command 'ConvertTo-AsrActionName' -ErrorAction SilentlyContinue) {
                    return (ConvertTo-AsrActionName $Current.Action)
                }
                return "$($Current.Action)"
            }
            if (-not $Current.Exists) { return $null }
            return "$($Current.Value)"
        }
        'LocalAccount' {
            if ($Rule.PSObject.Properties.Name -contains 'Property' -and $Rule.Property -ieq 'MaxInactiveDays') {
                return "$($Current.InactiveCount)"
            }
            if (-not $Current.Exists) { return 'NotFound' }
            $prop = if ($Rule.PSObject.Properties.Name -contains 'Property' -and $Rule.Property) { "$($Rule.Property)".Trim() } else { 'Enabled' }
            switch ($prop) {
                'Enabled' { return "$($Current.Enabled)" }
                'Name'    { return "$($Current.Name)" }
                default   { return "$($Current.Enabled)" }
            }
        }
        'IIS' {
            if (Get-Command 'Format-IISCurrentValue' -ErrorAction SilentlyContinue) {
                return (Format-IISCurrentValue -Current $Current)
            }
            if ($Current.PSObject.Properties.Name -contains 'Value') { return "$($Current.Value)" }
            return "$Current"
        }
        'Exchange' {
            if (Get-Command 'Format-ExchangeCurrentValue' -ErrorAction SilentlyContinue) {
                return (Format-ExchangeCurrentValue -Current $Current)
            }
            if ($Current.PSObject.Properties.Name -contains 'Value') { return "$($Current.Value)" }
            return "$Current"
        }
        'MySQL' {
            if (Get-Command 'Format-MySQLCurrentValue' -ErrorAction SilentlyContinue) {
                return (Format-MySQLCurrentValue -Current $Current)
            }
            if ($Current.PSObject.Properties.Name -contains 'Value') { return "$($Current.Value)" }
            return "$Current"
        }
        'SqlServer' {
            if (Get-Command 'Format-SqlServerCurrentValue' -ErrorAction SilentlyContinue) {
                return (Format-SqlServerCurrentValue -Current $Current)
            }
            if ($Current.PSObject.Properties.Name -contains 'Value') { return "$($Current.Value)" }
            return "$Current"
        }
        default {
            if ($Current.PSObject.Properties.Name -contains 'Value') { return "$($Current.Value)" }
            return "$Current"
        }
    }
}

function Test-PlanItemCurrentMatch {
    param(
        [Parameter(Mandatory)]$PlanItem,
        $LiveCurrent,
        [string]$LiveKind
    )
    if ($PlanItem.Engine -eq 'Registry') {
        $expKind = if ($PlanItem.PSObject.Properties.Name -contains 'ExpectedCurrentKind') { "$($PlanItem.ExpectedCurrentKind)" } else { 'Absent' }
        $actualKind = if ([string]::IsNullOrWhiteSpace($LiveKind)) { 'Absent' } else { $LiveKind }
        if ($expKind -ine $actualKind) { return $false }
        if ($expKind -ieq 'Absent') { return ($null -eq $LiveCurrent) }
        return ("$LiveCurrent" -ceq "$($PlanItem.ExpectedCurrent)")
    }

    $expVal = $PlanItem.ExpectedCurrent
    if ($null -eq $expVal -and $null -eq $LiveCurrent) { return $true }
    if ($null -eq $expVal -or $null -eq $LiveCurrent) { return $false }
    return ("$LiveCurrent".Trim() -ieq "$expVal".Trim())
}

function Test-HardeningPlanDocument {
    param(
        [Parameter(Mandatory)]$Plan,
        [Parameter(Mandatory)][string]$TargetOS,
        [Parameter(Mandatory)][string]$TargetHostName,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($null -eq $Plan -or $Plan.SchemaVersion -ne 1) {
        $ver = if ($Plan) { $Plan.SchemaVersion } else { 'null' }
        $errMsg = if ($Language -eq 'bg') {
            "Неподдържана версия на плана (SchemaVersion='$ver'; очаква се 1). Промени не са направени."
        } else {
            "Unsupported plan SchemaVersion '$ver' (expected 1). No changes were made."
        }
        throw $errMsg
    }

    if ("$($Plan.TargetOS)" -ine $TargetOS) {
        $errMsg = if ($Language -eq 'bg') {
            "Планът е за '$($Plan.TargetOS)', а текущият скрипт е за '$TargetOS'. Промени не са направени."
        } else {
            "Plan targets '$($Plan.TargetOS)', but this wrapper is for '$TargetOS'. No changes were made."
        }
        throw $errMsg
    }

    $planHost = if ($Plan.Host) { "$($Plan.Host.ComputerName)" } else { '' }
    if ([string]::IsNullOrWhiteSpace($planHost) -or $planHost -ine $TargetHostName) {
        $errMsg = if ($Language -eq 'bg') {
            "Планът е създаден за хост '$planHost', а текущата машина е '$TargetHostName'. Промени не са направени."
        } else {
            "Plan was created for host '$planHost', but this machine is '$TargetHostName'. No changes were made."
        }
        throw $errMsg
    }

    foreach ($item in @($Plan.Items)) {
        if ("$($item.Type)" -in $script:AuditOnlyRuleTypes) {
            $errMsg = if ($Language -eq 'bg') {
                "Планът съдържа невалиден запис само за одит: $($item.Id) (Type=$($item.Type)). Промени не са направени."
            } else {
                "Plan contains an invalid audit-only item: $($item.Id) (Type=$($item.Type)). No changes were made."
            }
            throw $errMsg
        }
        if ([string]::IsNullOrWhiteSpace("$($item.Engine)") -or [string]::IsNullOrWhiteSpace("$($item.Type)") -or [string]::IsNullOrWhiteSpace("$($item.Id)")) {
            $errMsg = if ($Language -eq 'bg') {
                "Планът съдържа непълен запис (липсва Engine, Type или Id). Промени не са направени."
            } else {
                "Plan contains an incomplete item (missing Engine, Type, or Id). No changes were made."
            }
            throw $errMsg
        }
    }

    return $true
}

function Select-FilteredHardeningRow {
    param(
        [object[]]$Rows,
        [string[]]$IncludeId
    )
    if (-not $IncludeId -or $IncludeId.Count -eq 0) {
        return @($Rows)
    }
    $idSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $IncludeId) {
        if (-not [string]::IsNullOrWhiteSpace($id)) { [void]$idSet.Add($id.Trim()) }
    }
    return @($Rows | Where-Object { $idSet.Contains("$($_.Id)".Trim()) })
}

function Format-ModularNeedsAdminWarning {
    param(
        [string[]]$Ids,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $uniqueIds = @($Ids | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($uniqueIds.Count -eq 0) { return $null }
    $list = $uniqueIds -join ', '
    if ($Language -eq 'bg') {
        return "{0} модулни правила изискват администраторски права и бяха пропуснати в този преглед: {1}" -f $uniqueIds.Count, $list
    }
    return "{0} modular rule(s) need Administrator and were left out of this review: {1}" -f $uniqueIds.Count, $list
}

# ---------- shared System Restore point helper ----------
function Invoke-HardeningRestorePoint {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Description,
        [bool]$IsServer = $false,
        [switch]$SkipRestorePoint,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($SkipRestorePoint) { return $false }

    if ($IsServer) {
        $serverNote = if ($Language -eq 'bg') {
            'Windows Server не поддържа System Restore. Препоръчително е да направите VM checkpoint/snapshot (напр. Checkpoint-VM в Hyper-V) или Windows Server Backup преди Apply.'
        } else {
            'Windows Server does not support System Restore. Create a VM checkpoint/snapshot (e.g. Checkpoint-VM on Hyper-V) or Windows Server Backup before Apply.'
        }
        Write-Host $serverNote -ForegroundColor Cyan
        return $false
    }

    $actionText = if ($Language -eq 'bg') { 'Създаване на точка за възстановяване (System Restore)' } else { 'Create System Restore point' }
    if (-not $PSCmdlet.ShouldProcess($Description, $actionText)) {
        return $false
    }

    try {
        $rpRes = Invoke-CimMethod -Namespace 'root\default' -ClassName 'SystemRestore' -MethodName 'CreateRestorePoint' -Arguments @{
            Description      = $Description
            RestorePointType = [uint32]12
            EventType        = [uint32]100
        } -ErrorAction Stop
        if ($rpRes.ReturnValue -eq 0) {
            $okMsg = if ($Language -eq 'bg') {
                "Създадена е точка за възстановяване (System Restore): $Description"
            } else {
                "System Restore point created: $Description"
            }
            Write-Host $okMsg -ForegroundColor Cyan
            return $true
        }
        $failMsg = if ($Language -eq 'bg') {
            "Неуспешно създаване на System Restore точка (код $($rpRes.ReturnValue); Windows позволява макс. 1 на 24 ч. или System Restore е изключен). Продължаваме с архива."
        } else {
            "Could not create System Restore point (code $($rpRes.ReturnValue); Windows allows at most 1 per 24h or System Restore is disabled). Continuing with backup."
        }
        Write-Warning $failMsg
        return $false
    } catch {
        $failMsg = if ($Language -eq 'bg') {
            "Неуспешно създаване на System Restore точка ($($_.Exception.Message)). Продължаваме с архива."
        } else {
            "Could not create System Restore point ($($_.Exception.Message)). Continuing with backup."
        }
        Write-Warning $failMsg
        return $false
    }
}

# ---------- rule waivers / exceptions helpers (pure, unit-testable) ----------
function Resolve-HardeningExceptionFile {
    param(
        [string]$ExceptionFile,
        [string]$DefaultDir,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if (-not [string]::IsNullOrWhiteSpace($ExceptionFile)) {
        if (-not (Test-Path -LiteralPath $ExceptionFile)) {
            $errMsg = if ($Language -eq 'bg') {
                "Файлът с изключения не е намерен: $ExceptionFile"
            } else {
                "Exception file not found: $ExceptionFile"
            }
            throw $errMsg
        }
        return (Resolve-Path -LiteralPath $ExceptionFile).Path
    }
    if (-not [string]::IsNullOrWhiteSpace($DefaultDir)) {
        $defPath = Join-Path $DefaultDir 'exceptions.csv'
        if (Test-Path -LiteralPath $defPath) {
            return (Resolve-Path -LiteralPath $defPath).Path
        }
    }
    return $null
}

function Import-HardeningException {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        $errMsg = if ($Language -eq 'bg') {
            "Файлът с изключения не е намерен: $Path"
        } else {
            "Exception file not found: $Path"
        }
        throw $errMsg
    }

    $rawLines = @(Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction Stop)
    # keep the real 1-based line number of every non-blank, non-comment line for the warnings
    $lines = [System.Collections.Generic.List[string]]::new()
    $lineNumbers = [System.Collections.Generic.List[int]]::new()
    for ($i = 0; $i -lt $rawLines.Count; $i++) {
        $ln = "$($rawLines[$i])"
        if ([string]::IsNullOrWhiteSpace($ln) -or $ln.TrimStart().StartsWith('#')) { continue }
        $lines.Add($ln)
        $lineNumbers.Add($i + 1)
    }
    if ($lines.Count -eq 0) {
        return @()
    }

    # Validate required columns on the header line even when there are no data rows
    $headerCols = @($lines[0] -split ',' | ForEach-Object { $_.Trim().Trim('"').Trim([char]0xFEFF) })
    foreach ($reqCol in @('Id', 'Reason', 'Expires')) {
        if (@($headerCols | Where-Object { $_ -ieq $reqCol }).Count -eq 0) {
            $errMsg = if ($Language -eq 'bg') {
                "Невалиден файл с изключения '$Path': липсва задължителната колона '$reqCol'."
            } else {
                "Invalid exception file '$Path': missing required column '$reqCol'."
            }
            throw $errMsg
        }
    }

    if ($lines.Count -eq 1) {
        return @()
    }

    $csvRows = @($lines | ConvertFrom-Csv)
    $result = [System.Collections.Generic.List[object]]::new()
    $seenIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    # a quoted value spanning lines would make the counts differ; fall back to the data-row number then
    $exactLines = ($csvRows.Count -eq ($lines.Count - 1))

    for ($k = 0; $k -lt $csvRows.Count; $k++) {
        $row = $csvRows[$k]
        $rowNum = if ($exactLines) { $lineNumbers[$k + 1] } else { $k + 2 }
        $id = if ($null -ne $row.Id) { "$($row.Id)".Trim() } else { '' }
        $reason = if ($null -ne $row.Reason) { "$($row.Reason)".Trim() } else { '' }
        $expStr = if ($null -ne $row.Expires) { "$($row.Expires)".Trim() } else { '' }

        if ([string]::IsNullOrWhiteSpace($id)) {
            $warnMsg = if ($Language -eq 'bg') {
                "Файл с изключения '$Path' (ред $rowNum): празен Id — редът е пропуснат."
            } else {
                "Exception file '$Path' (line $rowNum): empty Id - row skipped."
            }
            Write-Warning $warnMsg
            continue
        }
        if ([string]::IsNullOrWhiteSpace($reason)) {
            $warnMsg = if ($Language -eq 'bg') {
                "Файл с изключения '$Path' (ред $rowNum, Id '$id'): празна причина (Reason) — редът е пропуснат."
            } else {
                "Exception file '$Path' (line $rowNum, Id '$id'): empty Reason - row skipped."
            }
            Write-Warning $warnMsg
            continue
        }

        $parsedDate = $null
        try {
            if ([string]::IsNullOrWhiteSpace($expStr)) { throw 'empty' }
            $parsedDate = [datetime]::ParseExact($expStr, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
        } catch {
            $warnMsg = if ($Language -eq 'bg') {
                "Файл с изключения '$Path' (ред $rowNum, Id '$id'): невалидна дата Expires '$expStr' (очаква се yyyy-MM-dd) — редът е пропуснат."
            } else {
                "Exception file '$Path' (line $rowNum, Id '$id'): invalid Expires date '$expStr' (expected yyyy-MM-dd) - row skipped."
            }
            Write-Warning $warnMsg
            continue
        }

        if (-not $seenIds.Add($id)) {
            $warnMsg = if ($Language -eq 'bg') {
                "Файл с изключения '$Path' (ред $rowNum): дублиран Id '$id' — запазва се първият запис."
            } else {
                "Exception file '$Path' (line $rowNum): duplicate Id '$id' - keeping first entry."
            }
            Write-Warning $warnMsg
            continue
        }

        $result.Add([pscustomobject]@{
            Id      = $id
            Reason  = $reason
            Expires = $parsedDate.Date
        })
    }

    return @($result)
}

function Resolve-RuleException {
    param(
        [Parameter(Mandatory)]$Rule,
        [object[]]$Exceptions,
        [datetime]$Now = (Get-Date)
    )
    $list = @($Exceptions | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0 -or $null -eq $Rule) { return $null }

    if ($Rule -is [System.Collections.IDictionary]) {
        $Rule = [pscustomobject]$Rule
    }
    $ruleId = if ($Rule.PSObject.Properties.Name -contains 'Id' -and $null -ne $Rule.Id) { "$($Rule.Id)".Trim() } else { '' }
    $ruleStigId = if ($Rule.PSObject.Properties.Name -contains 'StigId' -and $null -ne $Rule.StigId) { "$($Rule.StigId)".Trim() } else { '' }

    if ([string]::IsNullOrWhiteSpace($ruleId) -and [string]::IsNullOrWhiteSpace($ruleStigId)) {
        return $null
    }

    $today = $Now.Date
    if (-not [string]::IsNullOrWhiteSpace($ruleId)) {
        foreach ($ex in $list) {
            if ("$($ex.Id)".Trim() -ieq $ruleId -and $today -le $ex.Expires.Date) {
                return $ex
            }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($ruleStigId)) {
        foreach ($ex in $list) {
            if ("$($ex.Id)".Trim() -ieq $ruleStigId -and $today -le $ex.Expires.Date) {
                return $ex
            }
        }
    }
    return $null
}

function Get-ExpiredRuleException {
    param(
        [object[]]$Exceptions,
        [datetime]$Now = (Get-Date)
    )
    $today = $Now.Date
    return @($Exceptions | Where-Object { $null -ne $_ -and $today -gt $_.Expires.Date })
}

function Format-RuleExceptionReason {
    param(
        [Parameter(Mandatory)]$Exception,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $expDate = $Exception.Expires.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
    if ($Language -eq 'bg') {
        return "{0} (изтича {1})" -f $Exception.Reason, $expDate
    }
    return "{0} (expires {1})" -f $Exception.Reason, $expDate
}

function Write-ExpiredRuleExceptionWarning {
    param(
        [object[]]$Exceptions,
        [datetime]$Now = (Get-Date),
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    foreach ($ex in @(Get-ExpiredRuleException -Exceptions $Exceptions -Now $Now)) {
        $expDate = $ex.Expires.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
        $warnMsg = if ($Language -eq 'bg') {
            "Изключението за $($ex.Id) е изтекло на $expDate; правилото отново се проверява нормално."
        } else {
            "Exception for $($ex.Id) expired on $expDate; the rule is checked normally again."
        }
        Write-Warning $warnMsg
    }
}

function Resolve-RuleExceptionState {
    param(
        [Parameter(Mandatory)][string]$State,
        $Exception,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    if ($null -eq $Exception) {
        return [pscustomobject]@{
            State     = $State
            SkipApply = $false
            Reason    = ''
        }
    }
    if ($State -eq 'DIFF') {
        return [pscustomobject]@{
            State     = 'EXCEPTION'
            SkipApply = $true
            Reason    = (Format-RuleExceptionReason -Exception $Exception -Language $Language)
        }
    }
    return [pscustomobject]@{
        State     = $State
        SkipApply = $true
        Reason    = ''
    }
}

# Exports (GPO / Intune) enforce every rule they contain, so rules with an active waiver are left out
# and listed separately. Returns Kept (rows to export) and Waived (Id, Setting, Reason, Expires).
function Split-WaivedHardeningRow {
    param(
        [object[]]$Rows,
        [object[]]$Exceptions,
        [datetime]$Now = (Get-Date)
    )
    $kept = [System.Collections.Generic.List[object]]::new()
    $waived = [System.Collections.Generic.List[object]]::new()
    $exList = @($Exceptions | Where-Object { $null -ne $_ })
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $ex = if ($exList.Count -gt 0) { Resolve-RuleException -Rule $r -Exceptions $exList -Now $Now } else { $null }
        if ($null -eq $ex) { $kept.Add($r); continue }
        # in-memory -Review plan items are ordered dictionaries; read them like CSV rows / JSON plan items
        $o = if ($r -is [System.Collections.IDictionary]) { [pscustomobject]$r } else { $r }
        $setting = if ($o.PSObject.Properties.Name -contains 'Name' -and $o.Name) { "$($o.Name)" }
                   elseif ($o.PSObject.Properties.Name -contains 'Key' -and $o.Key) { "$($o.Key)" }
                   elseif ($o.PSObject.Properties.Name -contains 'Setting' -and $o.Setting) { "$($o.Setting)" }
                   else { '' }
        $waived.Add([pscustomobject]@{
            Id      = "$($o.Id)"
            Setting = $setting
            Reason  = "$($ex.Reason)"
            Expires = $ex.Expires.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
        })
    }
    return [pscustomobject]@{ Kept = @($kept); Waived = @($waived) }
}
