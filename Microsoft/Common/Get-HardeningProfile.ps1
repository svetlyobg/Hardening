<#
.SYNOPSIS
  Data-driven profile loader, validator, risk evaluator, canonical value serializers,
  plan validation helpers, and shared System Restore point helper.
#>

$script:AllowedSeverities  = @('CAT1', 'CAT2', 'CAT3')
$script:AllowedPolicyTypes = @('Audit', 'Account', 'Right')
$script:AllowedRisks       = @('Low', 'Medium', 'High')
$script:DefaultKnownRuleTypes = @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState', 'LocalAccount', 'Script')
$script:AuditOnlyRuleTypes = @('SecurityState', 'Script')

function Import-HardeningProfileConfig {
    param(
        [string]$Path = (Join-Path $PSScriptRoot 'profiles.psd1'),
        [string[]]$KnownRuleTypes,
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
    [pscustomobject]@{
        Name       = $matchedKey
        Severity   = if ($ExplicitSeverity -and $ExplicitSeverity.Count -gt 0)     { @($ExplicitSeverity) }   else { @($p.Severity) }
        PolicyType = if ($ExplicitPolicyType -and $ExplicitPolicyType.Count -gt 0) { @($ExplicitPolicyType) } else { @($p.PolicyType) }
        RuleType   = if ($ExplicitRuleType -and $ExplicitRuleType.Count -gt 0)     { @($ExplicitRuleType) }   else { @($p.RuleType) }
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
