<#
.SYNOPSIS
  Exports hardening audit/apply results to bilingual (EN/BG) HTML, JSON, STIG Viewer v3 (.cklb)
  checklists, and multi-machine compliance rollup reports.
.PARAMETER Rows
  Structured result rows from Invoke-RegistryHardening, Invoke-PolicyHardening, or Invoke-ModularHardening.
.PARAMETER NeedsReviewFiles
  Optional *-needs-review.csv files whose rows are exported as not_reviewed in .cklb checklists.
.PARAMETER MergeReports
  One or more per-machine JSON report files (or glob patterns) to aggregate into a multi-machine rollup report.
.PARAMETER InputReport
  Optional path to an existing report or checklist file (hardening-report.json, .ckl, .cklb, XCCDF XML) to load instead of -Rows.
.PARAMETER CompareWith
  Optional baseline file (any supported format: XCCDF XML, SCC ARF, .ckl, .cklb, Hardening JSON) to diff against.
.PARAMETER MergeExternal
  One or more external result files (.ckl, .cklb, XCCDF XML, SCC ARF) to merge with live results (live scan wins; conflicts are reported).
.PARAMETER OutDir
  Output directory for generated reports.
.PARAMETER Format
  One or more formats to export: Html, Json, Cklb (default: Html, Json, Cklb).
.PARAMETER Language
  en (default) or bg.
.EXAMPLE
  .\Export-HardeningReport.ps1 -MergeReports '.\reports\*\hardening-report.json' -OutDir '.\rollup' -Language bg
.EXAMPLE
  .\Export-HardeningReport.ps1 -InputReport .\report\hardening-report.json -MergeExternal .\manual.ckl -OutDir .\merged
.EXAMPLE
  .\Export-HardeningReport.ps1 -Rows $rows -CompareWith .\last\hardening-report.json -OutDir .\now
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [object[]]$Rows,
    [object[]]$NeedsReviewFiles,
    [string[]]$MergeReports,
    [string]$InputReport,
    [string]$CompareWith,
    [string[]]$MergeExternal,
    [string]$OutDir,
    [ValidateSet('Html', 'Json', 'Cklb')][string[]]$Format = @('Html', 'Json', 'Cklb'),
    [string]$TargetOS = 'Windows',
    [string]$ProfileName = '',
    [string]$Mode = 'Audit',
    [string]$HostName = $env:COMPUTERNAME,
    $Environment,
    [ValidateSet('en', 'bg')][string]$Language = 'en',
    [switch]$PassThru
)
$ErrorActionPreference = 'Stop'

# ---------- pure helpers (unit-testable; dot-source guard below) ----------
function ConvertTo-HtmlEncoded {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function ConvertTo-CklbStatus {
    param([string]$State)
    switch ("$State".Trim().ToUpperInvariant()) {
        { $_ -in 'OK', 'APPLIED' }                 { return 'not_a_finding' }
        { $_ -in 'DIFF', 'FAILED', 'EXCEPTION' }   { return 'open' }
        'NOT_APPLICABLE'                           { return 'not_applicable' }
        'NOT_REVIEWED'                             { return 'not_reviewed' }
        default                                    { return 'not_reviewed' }
    }
}

function ConvertTo-CklbSeverity {
    param([string]$Severity)
    switch ("$Severity".Trim().ToUpperInvariant()) {
        'CAT1' { return 'high' }
        'CAT2' { return 'medium' }
        'CAT3' { return 'low' }
        default { return 'medium' }
    }
}

function Get-ComplianceBucketStat {
    param([object[]]$Items)
    $list = @($Items | Where-Object { $null -ne $_ })
    $total = $list.Count
    $compliant = @($list | Where-Object { $_.State -in 'OK', 'APPLIED' }).Count
    $nonCompliant = @($list | Where-Object { $_.State -in 'DIFF', 'FAILED' }).Count
    $excepted = @($list | Where-Object { $_.State -eq 'EXCEPTION' }).Count
    $notApplicable = @($list | Where-Object { $_.State -eq 'NOT_APPLICABLE' }).Count
    $notReviewed = $total - $compliant - $nonCompliant - $excepted - $notApplicable
    $applicable = $compliant + $nonCompliant
    $pct = if ($applicable -gt 0) {
        [Math]::Round(($compliant * 100.0) / $applicable, 1)
    } elseif ($total -gt 0 -and $notApplicable -eq $total) {
        100.0
    } else {
        0.0
    }
    return [pscustomobject]@{
        Total             = $total
        Compliant         = $compliant
        NonCompliant      = $nonCompliant
        Excepted          = $excepted
        NotApplicable     = $notApplicable
        NotReviewed       = $notReviewed
        ApplicableTotal   = $applicable
        CompliancePercent = $pct
    }
}

function ConvertTo-NormalizedReportRow {
    param(
        [Parameter(Mandatory)]$Row,
        [string]$DefaultMachine = $env:COMPUTERNAME
    )
    $machine = if ($Row.PSObject.Properties.Name -contains 'Machine' -and -not [string]::IsNullOrWhiteSpace("$($Row.Machine)")) {
        "$($Row.Machine)".Trim()
    } else { $DefaultMachine }
    $setName = if ($Row.PSObject.Properties.Name -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($Row.Set)")) {
        "$($Row.Set)".Trim()
    } else { 'OS' }
    $engine = if ($Row.PSObject.Properties.Name -contains 'Engine' -and -not [string]::IsNullOrWhiteSpace("$($Row.Engine)")) {
        "$($Row.Engine)".Trim()
    } else { 'Registry' }
    $type = if ($Row.PSObject.Properties.Name -contains 'Type' -and -not [string]::IsNullOrWhiteSpace("$($Row.Type)")) {
        "$($Row.Type)".Trim()
    } else { $engine }
    $sev = if ($Row.PSObject.Properties.Name -contains 'Severity' -and -not [string]::IsNullOrWhiteSpace("$($Row.Severity)")) {
        "$($Row.Severity)".Trim().ToUpperInvariant()
    } elseif ($Row.PSObject.Properties.Name -contains 'Sev' -and -not [string]::IsNullOrWhiteSpace("$($Row.Sev)")) {
        "$($Row.Sev)".Trim().ToUpperInvariant()
    } else { '' }
    $cur = if ($Row.PSObject.Properties.Name -contains 'DisplayCurrent') {
        "$($Row.DisplayCurrent)"
    } elseif ($Row.PSObject.Properties.Name -contains 'Current') {
        "$($Row.Current)"
    } else { '' }
    $desc = if ($Row.PSObject.Properties.Name -contains 'Description' -and $null -ne $Row.Description) {
        "$($Row.Description)"
    } elseif ($Row.PSObject.Properties.Name -contains 'Rule' -and $null -ne $Row.Rule -and $Row.Rule.PSObject.Properties.Name -contains 'Description') {
        "$($Row.Rule.Description)"
    } else { '' }
    $stigId = if ($Row.PSObject.Properties.Name -contains 'StigId' -and -not [string]::IsNullOrWhiteSpace("$($Row.StigId)")) {
        "$($Row.StigId)".Trim()
    } elseif ($Row.PSObject.Properties.Name -contains 'Rule' -and $null -ne $Row.Rule -and $Row.Rule.PSObject.Properties.Name -contains 'StigId') {
        "$($Row.Rule.StigId)".Trim()
    } else { '' }
    $reason = if ($Row.PSObject.Properties.Name -contains 'Reason' -and $null -ne $Row.Reason) { "$($Row.Reason)" } else { '' }

    $out = [pscustomobject]@{
        Machine     = $machine
        Set         = $setName
        Engine      = $engine
        Type        = $type
        Id          = "$($Row.Id)"
        StigId      = $stigId
        Severity    = $sev
        State       = "$($Row.State)".Trim().ToUpperInvariant()
        Setting     = "$($Row.Setting)"
        Current     = $cur
        Wanted      = "$($Row.Wanted)"
        Reason      = $reason
        Description = $desc
    }
    foreach ($optProp in @('VulnId', 'RuleId', 'Source', 'Comments', 'FindingDetails')) {
        if ($Row.PSObject.Properties.Name -contains $optProp -and -not [string]::IsNullOrWhiteSpace("$($Row.$optProp)")) {
            $out | Add-Member -NotePropertyName $optProp -NotePropertyValue "$($Row.$optProp)" -Force
        }
    }
    return $out
}

function Get-HardeningComplianceSummary {
    param(
        [object[]]$Rows,
        [string]$HostName = $env:COMPUTERNAME
    )
    $norm = @($Rows | Where-Object { $null -ne $_ } | ForEach-Object { ConvertTo-NormalizedReportRow -Row $_ -DefaultMachine $HostName })
    $overall = Get-ComplianceBucketStat -Items $norm

    $bySev = [System.Collections.Generic.List[object]]::new()
    foreach ($sev in @('CAT1', 'CAT2', 'CAT3')) {
        $sub = @($norm | Where-Object { $_.Severity -eq $sev })
        $st = Get-ComplianceBucketStat -Items $sub
        $bySev.Add([pscustomobject]@{
            Severity          = $sev
            Total             = $st.Total
            Compliant         = $st.Compliant
            NonCompliant      = $st.NonCompliant
            Excepted          = $st.Excepted
            NotApplicable     = $st.NotApplicable
            NotReviewed       = $st.NotReviewed
            ApplicableTotal   = $st.ApplicableTotal
            CompliancePercent = $st.CompliancePercent
        })
    }

    $bySet = [System.Collections.Generic.List[object]]::new()
    foreach ($grp in ($norm | Group-Object Set | Sort-Object Name)) {
        $st = Get-ComplianceBucketStat -Items $grp.Group
        $bySet.Add([pscustomobject]@{
            Set               = $grp.Name
            Total             = $st.Total
            Compliant         = $st.Compliant
            NonCompliant      = $st.NonCompliant
            Excepted          = $st.Excepted
            NotApplicable     = $st.NotApplicable
            NotReviewed       = $st.NotReviewed
            ApplicableTotal   = $st.ApplicableTotal
            CompliancePercent = $st.CompliancePercent
        })
    }

    $byMachine = [System.Collections.Generic.List[object]]::new()
    foreach ($grp in ($norm | Group-Object Machine | Sort-Object Name)) {
        $st = Get-ComplianceBucketStat -Items $grp.Group
        $cat1Open = @($grp.Group | Where-Object { $_.Severity -eq 'CAT1' -and $_.State -in 'DIFF', 'FAILED' }).Count
        $cat2Open = @($grp.Group | Where-Object { $_.Severity -eq 'CAT2' -and $_.State -in 'DIFF', 'FAILED' }).Count
        $cat3Open = @($grp.Group | Where-Object { $_.Severity -eq 'CAT3' -and $_.State -in 'DIFF', 'FAILED' }).Count
        $byMachine.Add([pscustomobject]@{
            Machine           = $grp.Name
            Total             = $st.Total
            Compliant         = $st.Compliant
            NonCompliant      = $st.NonCompliant
            Excepted          = $st.Excepted
            NotApplicable     = $st.NotApplicable
            NotReviewed       = $st.NotReviewed
            ApplicableTotal   = $st.ApplicableTotal
            CompliancePercent = $st.CompliancePercent
            Cat1Open          = $cat1Open
            Cat2Open          = $cat2Open
            Cat3Open          = $cat3Open
        })
    }

    return [pscustomobject]@{
        Overall    = $overall
        BySeverity = @($bySev)
        BySet      = @($bySet)
        ByMachine  = @($byMachine)
    }
}

function ConvertTo-HardeningReportDocument {
    param(
        [object[]]$Rows,
        [string]$TargetOS = 'Windows',
        [string]$ProfileName = '',
        [string]$Mode = 'Audit',
        [string]$HostName = $env:COMPUTERNAME,
        $Environment,
        [ValidateSet('en', 'bg')][string]$Language = 'en',
        $Comparison = $null,
        [object[]]$Conflicts = @()
    )
    $normRows = @($Rows | Where-Object { $null -ne $_ } | ForEach-Object { ConvertTo-NormalizedReportRow -Row $_ -DefaultMachine $HostName })
    $summary = Get-HardeningComplianceSummary -Rows $normRows -HostName $HostName

    $envObj = if ($null -ne $Environment) {
        [pscustomobject]@{
            Caption        = if ($Environment.PSObject.Properties.Name -contains 'Caption') { "$($Environment.Caption)" } else { '' }
            Edition        = if ($Environment.PSObject.Properties.Name -contains 'Edition') { "$($Environment.Edition)" } else { '' }
            Release        = if ($Environment.PSObject.Properties.Name -contains 'Release') { "$($Environment.Release)" } else { '' }
            FullBuild      = if ($Environment.PSObject.Properties.Name -contains 'FullBuild') { "$($Environment.FullBuild)" } else { '' }
            RoleName       = if ($Environment.PSObject.Properties.Name -contains 'RoleName') { "$($Environment.RoleName)" } else { '' }
            JoinType       = if ($Environment.PSObject.Properties.Name -contains 'JoinType') { "$($Environment.JoinType)" } else { '' }
            Platform       = if ($Environment.PSObject.Properties.Name -contains 'Platform') { "$($Environment.Platform)" } else { '' }
            InstalledRoles = if ($Environment.PSObject.Properties.Name -contains 'InstalledRoles') { @($Environment.InstalledRoles) } else { @() }
        }
    } else { $null }

    $doc = [pscustomobject]@{
        SchemaVersion   = 1
        ReportType      = 'SingleMachine'
        GeneratedAt     = (Get-Date).ToString('o')
        TargetOS        = $TargetOS
        Profile         = $ProfileName
        Mode            = $Mode
        Language        = $Language
        ComputerName    = $HostName
        Environment     = $envObj
        Summary         = $summary
        TopFailingRules = @()
        Rows            = $normRows
    }
    if ($null -ne $Comparison) {
        $doc | Add-Member -NotePropertyName 'Comparison' -NotePropertyValue $Comparison -Force
    }
    $conflictList = @($Conflicts | Where-Object { $null -ne $_ })
    if ($conflictList.Count -gt 0) {
        $doc | Add-Member -NotePropertyName 'Conflicts' -NotePropertyValue $conflictList -Force
    }
    return $doc
}

function Merge-HardeningMachineReport {
    param(
        [Parameter(Mandatory)][object[]]$Reports,
        [int]$TopFailingCount = 25,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $allRows = [System.Collections.Generic.List[object]]::new()
    $machines = [System.Collections.Generic.List[string]]::new()
    foreach ($rep in @($Reports)) {
        if ($null -eq $rep) { continue }
        $mName = if ($rep.PSObject.Properties.Name -contains 'ComputerName' -and -not [string]::IsNullOrWhiteSpace("$($rep.ComputerName)")) {
            "$($rep.ComputerName)".Trim()
        } else { 'Unknown' }
        if ($machines -notcontains $mName) { $machines.Add($mName) }
        foreach ($r in @($rep.Rows)) {
            if ($null -eq $r) { continue }
            $allRows.Add((ConvertTo-NormalizedReportRow -Row $r -DefaultMachine $mName))
        }
    }

    $summary = Get-HardeningComplianceSummary -Rows @($allRows)
    $machineTotal = [Math]::Max(1, $machines.Count)

    $failingRows = @($allRows | Where-Object { $_.State -in 'DIFF', 'FAILED' })
    $topFailing = @(
        $failingRows |
        Group-Object { "$($_.Set)|$($_.Id)" } |
        ForEach-Object {
            $first = $_.Group[0]
            $affectedMachines = @($_.Group | ForEach-Object { $_.Machine } | Sort-Object -Unique)
            [pscustomobject]@{
                Set          = $first.Set
                Id           = $first.Id
                StigId       = $first.StigId
                Severity     = $first.Severity
                Setting      = $first.Setting
                Description  = $first.Description
                FailCount    = $affectedMachines.Count
                MachineCount = $machines.Count
                FailPercent  = [Math]::Round(($affectedMachines.Count * 100.0) / $machineTotal, 1)
                Machines     = $affectedMachines
            }
        } |
        Sort-Object -Property @{ Expression = 'FailCount'; Descending = $true }, @{ Expression = 'Severity'; Ascending = $true }, @{ Expression = 'Id'; Ascending = $true } |
        Select-Object -First $TopFailingCount
    )

    return [pscustomobject]@{
        SchemaVersion   = 1
        ReportType      = 'MultiMachine'
        GeneratedAt     = (Get-Date).ToString('o')
        TargetOS        = 'MultiMachine'
        Profile         = ''
        Mode            = 'Audit'
        Language        = $Language
        ComputerName    = "$($machines.Count) machine(s)"
        Machines        = @($machines | Sort-Object)
        Environment     = $null
        Summary         = $summary
        TopFailingRules = $topFailing
        Rows            = @($allRows)
    }
}

function ConvertTo-StigChecklistDocument {
    param(
        [object[]]$Rows,
        [object[]]$NeedsReviewRows,
        [string]$TargetOS = 'Windows',
        [string]$HostName = $env:COMPUTERNAME,
        $Environment
    )
    $normRows = @($Rows | Where-Object { $null -ne $_ } | ForEach-Object { ConvertTo-NormalizedReportRow -Row $_ -DefaultMachine $HostName })
    $seenBySetAndId = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $bySet = [ordered]@{}

    foreach ($r in $normRows) {
        if ($r.Id -like 'BASELINE-*') { continue }
        $key = "$($r.Set)|$($r.Id)"
        [void]$seenBySetAndId.Add($key)
        if (-not $bySet.Contains($r.Set)) {
            $bySet[$r.Set] = [System.Collections.Generic.List[object]]::new()
        }
        $rProps = @($r.PSObject.Properties.Name)
        $extComments = if ($rProps -contains 'Comments' -and -not [string]::IsNullOrWhiteSpace("$($r.Comments)")) { "$($r.Comments)" } else { '' }
        $extFd = if ($rProps -contains 'FindingDetails' -and -not [string]::IsNullOrWhiteSpace("$($r.FindingDetails)")) { "$($r.FindingDetails)" } else { '' }
        $extSource = if ($rProps -contains 'Source' -and -not [string]::IsNullOrWhiteSpace("$($r.Source)")) { "$($r.Source)" } else { '' }
        $extRuleId = if ($rProps -contains 'RuleId' -and -not [string]::IsNullOrWhiteSpace("$($r.RuleId)")) { "$($r.RuleId)" } else { '' }

        $details = if ($extFd) {
            $extFd
        } else {
            $d = "Setting: $($r.Setting)`nCurrent: $(if ($r.Current -eq '') { '<Absent>' } else { $r.Current })`nWanted: $($r.Wanted)`nState: $($r.State)"
            if ($r.Reason) { $d += "`nReason: $($r.Reason)" }
            $d
        }
        $commentText = if ($r.Engine -eq 'External' -or $extComments) {
            $parts = [System.Collections.Generic.List[string]]::new()
            if ($extComments) { $parts.Add($extComments) }
            if ($extFd -and $extFd -ne $extComments) { $parts.Add("Finding Details: $extFd") }
            $srcLabel = if ($extSource) { "Source: $extSource" } else { 'Source: External' }
            $parts.Add($srcLabel)
            $parts -join ' | '
        } elseif ($r.State -eq 'EXCEPTION' -and $r.Reason) {
            "Exception: $($r.Reason) | Generated by Hardening ($TargetOS)"
        } elseif ($r.State -eq 'EXCEPTION') {
            "Exception active | Generated by Hardening ($TargetOS)"
        } else {
            "Generated by Hardening ($TargetOS)"
        }
        $bySet[$r.Set].Add([ordered]@{
            group_id        = $r.Id
            rule_id         = if ($extRuleId) { $extRuleId } elseif ($r.StigId) { $r.StigId } else { $r.Id }
            rule_version    = if ($r.StigId) { $r.StigId } else { $r.Id }
            severity        = ConvertTo-CklbSeverity -Severity $r.Severity
            status          = ConvertTo-CklbStatus -State $r.State
            finding_details = $details
            comments        = $commentText
            rule_title      = $r.Description
        })
    }

    foreach ($nr in @($NeedsReviewRows)) {
        if ($null -eq $nr) { continue }
        $nrSet = if ($nr.PSObject.Properties.Name -contains 'Set' -and -not [string]::IsNullOrWhiteSpace("$($nr.Set)")) { "$($nr.Set)".Trim() } else { 'OS' }
        $nrId = "$($nr.Id)".Trim()
        if ([string]::IsNullOrWhiteSpace($nrId)) { continue }
        $key = "$nrSet|$nrId"
        if ($seenBySetAndId.Contains($key)) { continue }
        [void]$seenBySetAndId.Add($key)

        if (-not $bySet.Contains($nrSet)) {
            $bySet[$nrSet] = [System.Collections.Generic.List[object]]::new()
        }
        $nrStigId = if ($nr.PSObject.Properties.Name -contains 'StigId' -and $nr.StigId) { "$($nr.StigId)".Trim() } else { $nrId }
        $nrTitle = if ($nr.PSObject.Properties.Name -contains 'Title' -and $nr.Title) { "$($nr.Title)" } else { '' }
        $nrReason = if ($nr.PSObject.Properties.Name -contains 'Reason' -and $nr.Reason) { "$($nr.Reason)" } else { 'Manual review required' }
        $bySet[$nrSet].Add([ordered]@{
            group_id        = $nrId
            rule_id         = $nrStigId
            rule_version    = $nrStigId
            severity        = ConvertTo-CklbSeverity -Severity "$($nr.Severity)"
            status          = 'not_reviewed'
            finding_details = "Needs manual review: $nrReason"
            comments        = 'Not automated (from *-needs-review.csv)'
            rule_title      = $nrTitle
        })
    }

    $stigs = [System.Collections.Generic.List[object]]::new()
    foreach ($setName in ($bySet.Keys | Sort-Object)) {
        $ruleList = @($bySet[$setName])
        $displayName = if ($setName -eq 'OS') { "$TargetOS STIG" } else { "$setName STIG" }
        $stigs.Add([ordered]@{
            stig_name    = $displayName
            display_name = $displayName
            stig_id      = ($displayName -replace '\s+', '_')
            uuid         = [guid]::NewGuid().ToString()
            size         = $ruleList.Count
            rules        = $ruleList
        })
    }

    $roleHint = if ($null -ne $Environment -and $Environment.PSObject.Properties.Name -contains 'RoleName') { "$($Environment.RoleName)" } else { 'Computing' }
    return [ordered]@{
        title        = "$HostName - $TargetOS Hardening Checklist"
        id           = [guid]::NewGuid().ToString()
        cklb_version = '1.0'
        active       = $false
        mode         = 1
        has_path     = $false
        target_data  = [ordered]@{
            target_type = 'Computing'
            host_name   = $HostName
            fqdn        = $HostName
            role        = $roleHint
            comments    = "Exported on $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        }
        stigs        = @($stigs)
    }
}

function ConvertTo-HardeningHtmlReport {
    param(
        [Parameter(Mandatory)]$ReportDocument,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $t = if ($Language -eq 'bg') {
        @{
            Title         = 'Отчет за съответствие (Windows Hardening)'
            Generated     = 'Генериран'
            Host          = 'Машина'
            TargetOS      = 'Целева ОС'
            Profile       = 'Профил'
            Mode          = 'Режим'
            Compliance    = 'Съответствие'
            Compliant     = 'Съответстващи'
            NonCompliant  = 'Несъответстващи'
            Excepted      = 'Изключения'
            NotApplicable = 'Неприложими'
            NotReviewed   = 'Непрегледани'
            BySeverity    = 'Съответствие по критичност (CAT1 / CAT2 / CAT3)'
            BySet         = 'Съответствие по набор (Baseline)'
            ByMachine     = 'Съответствие по машина'
            TopFailing    = 'Най-често провалящи се правила'
            Findings      = 'Детайлни резултати'
            ColSev        = 'Крит.'
            ColSet        = 'Набор'
            ColMachine    = 'Машина'
            ColId         = 'ID'
            ColState      = 'Статус'
            ColSetting    = 'Настройка'
            ColCurrent    = 'Текущо'
            ColWanted     = 'Изисквано'
            ColDesc       = 'Описание'
            ColTotal      = 'Общо'
            ColExc        = 'Изкл.'
            ColPct        = '%'
            ColFails      = 'Провали (машини)'
            FilterSearch  = 'Търсене (ID, настройка, описание)...'
            FilterAll     = 'Всички статуси'
            CompareTitle  = 'Сравнение с'
            CmpNewFail    = 'Нови несъответствия'
            CmpRemediated = 'Отстранени'
            CmpStillFail  = 'Все още несъответстващи'
            CmpUnchanged  = 'Без промяна (ОК)'
            CmpChanged    = 'Променен статус'
            CmpAdded      = 'Добавени'
            CmpRemoved    = 'Премахнати'
            CmpFilterAll  = 'Всички категории'
            ColCategory   = 'Категория'
            ColBaseline   = 'Базов статус'
            ColCurrentSt  = 'Текущ статус'
            ConflictsHdr  = 'Конфликти при обединяване с външни резултати'
            ColLiveState  = 'Жив скан'
            ColExtState   = 'Външен статус'
            ColSource     = 'Източник'
            ColComment    = 'Коментар'
        }
    } else {
        @{
            Title         = 'Windows Hardening Compliance Report'
            Generated     = 'Generated'
            Host          = 'Host'
            TargetOS      = 'Target OS'
            Profile       = 'Profile'
            Mode          = 'Mode'
            Compliance    = 'Compliance'
            Compliant     = 'Compliant'
            NonCompliant  = 'Non-Compliant'
            Excepted      = 'Excepted'
            NotApplicable = 'Not Applicable'
            NotReviewed   = 'Not Reviewed'
            BySeverity    = 'Compliance by Severity (CAT1 / CAT2 / CAT3)'
            BySet         = 'Compliance by Baseline Set'
            ByMachine     = 'Compliance by Machine'
            TopFailing    = 'Most Frequently Failing Rules'
            Findings      = 'Detailed Findings'
            ColSev        = 'Sev'
            ColSet        = 'Set'
            ColMachine    = 'Machine'
            ColId         = 'ID'
            ColState      = 'State'
            ColSetting    = 'Setting'
            ColCurrent    = 'Current'
            ColWanted     = 'Wanted'
            ColDesc       = 'Description'
            ColTotal      = 'Total'
            ColExc        = 'Exc'
            ColPct        = '%'
            ColFails      = 'Failing Machines'
            FilterSearch  = 'Search (ID, setting, description)...'
            FilterAll     = 'All states'
            CompareTitle  = 'Comparison with'
            CmpNewFail    = 'Newly Failing'
            CmpRemediated = 'Remediated'
            CmpStillFail  = 'Still Failing'
            CmpUnchanged  = 'Unchanged Compliant'
            CmpChanged    = 'Status Changed'
            CmpAdded      = 'Added'
            CmpRemoved    = 'Removed'
            CmpFilterAll  = 'All categories'
            ColCategory   = 'Category'
            ColBaseline   = 'Baseline'
            ColCurrentSt  = 'Current'
            ConflictsHdr  = 'External Merge Conflicts'
            ColLiveState  = 'Live Scan'
            ColExtState   = 'External'
            ColSource     = 'Source'
            ColComment    = 'Comment'
        }
    }
    $stateDisplayMap = if ($Language -eq 'bg') {
        @{
            OK             = 'ОК'
            APPLIED        = 'ПРИЛОЖЕНО'
            DIFF           = 'РАЗЛИКА'
            EXCEPTION      = 'ИЗКЛЮЧЕНИЕ'
            FAILED         = 'НЕУСПЕШНО'
            NOT_APPLICABLE = 'НЕПРИЛОЖИМО'
            NOT_REVIEWED   = 'НЕПРЕГЛЕДАНО'
            SKIPPED        = 'ПРОПУСНАТО'
            NEEDS_ADMIN    = 'НУЖНИ_ПРАВА'
            PENDING_REBOOT = 'ИЗИСКВА_РЕСТАРТ'
        }
    } else {
        @{
            OK             = 'OK'
            APPLIED        = 'APPLIED'
            DIFF           = 'DIFF'
            EXCEPTION      = 'EXCEPTION'
            FAILED         = 'FAILED'
            NOT_APPLICABLE = 'NOT_APPLICABLE'
            NOT_REVIEWED   = 'NOT_REVIEWED'
            SKIPPED        = 'SKIPPED'
            NEEDS_ADMIN    = 'NEEDS_ADMIN'
            PENDING_REBOOT = 'PENDING_REBOOT'
        }
    }
    $cmpCategoryMap = @{
        NewlyFailing       = $t.CmpNewFail
        Remediated         = $t.CmpRemediated
        StillFailing       = $t.CmpStillFail
        UnchangedCompliant = $t.CmpUnchanged
        StatusChanged      = $t.CmpChanged
        Added              = $t.CmpAdded
        Removed            = $t.CmpRemoved
    }

    $ov = $ReportDocument.Summary.Overall
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine("<html lang=`"$Language`">")
    [void]$sb.AppendLine('<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendLine("<title>$(ConvertTo-HtmlEncoded $t.Title) - $(ConvertTo-HtmlEncoded "$($ReportDocument.ComputerName)")</title>")
    [void]$sb.AppendLine(@'
<style>
  :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#e2e8f0; --muted:#94a3b8; --ok:#22c55e; --diff:#eab308; --exc:#06b6d4; --fail:#ef4444; --na:#64748b; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px; font-family:Segoe UI,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.45; }
  h1 { margin:0 0 8px; font-size:1.5rem; }
  h2 { margin:24px 0 10px; font-size:1.1rem; color:var(--accent); }
  .meta { color:var(--muted); font-size:0.9rem; margin-bottom:20px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; }
  .card .label { color:var(--muted); font-size:0.8rem; text-transform:uppercase; }
  .card .val { font-size:1.6rem; font-weight:700; margin-top:4px; }
  .grid2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:16px; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:hidden; font-size:0.86rem; }
  th, td { padding:8px 10px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; word-break:break-word; }
  th { background:#0b1220; color:var(--muted); font-weight:600; }
  .bar { height:8px; background:#0b1220; border-radius:4px; overflow:hidden; min-width:80px; }
  .bar > span { display:block; height:100%; background:var(--ok); }
  .badge { display:inline-block; padding:2px 7px; border-radius:4px; font-size:0.75rem; font-weight:700; }
  .st-OK, .st-APPLIED { background:rgba(34,197,94,.18); color:var(--ok); }
  .st-DIFF, .st-SKIPPED, .st-PENDING_REBOOT { background:rgba(234,179,8,.18); color:var(--diff); }
  .st-EXCEPTION { background:rgba(6,182,212,.18); color:var(--exc); }
  .st-FAILED, .st-NEEDS_ADMIN { background:rgba(239,68,68,.18); color:var(--fail); }
  .st-NOT_APPLICABLE, .st-NOT_REVIEWED { background:rgba(100,116,139,.25); color:var(--muted); }
  .cat-NewlyFailing { background:rgba(239,68,68,.2); color:var(--fail); }
  .cat-Remediated { background:rgba(34,197,94,.2); color:var(--ok); }
  .cat-StillFailing, .cat-StatusChanged { background:rgba(234,179,8,.2); color:var(--diff); }
  .cat-Added, .cat-Removed { background:rgba(56,189,248,.2); color:var(--accent); }
  .controls { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:10px; }
  .controls input, .controls select { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font-size:0.86rem; }
</style>
'@)
    [void]$sb.AppendLine('</head><body>')
    [void]$sb.AppendLine("<h1>$(ConvertTo-HtmlEncoded $t.Title)</h1>")
    $metaLine = "$($t.Host): $($ReportDocument.ComputerName) | $($t.TargetOS): $($ReportDocument.TargetOS) | $($t.Mode): $($ReportDocument.Mode)"
    if ($ReportDocument.Profile) { $metaLine += " | $($t.Profile): $($ReportDocument.Profile)" }
    $metaLine += " | $($t.Generated): $($ReportDocument.GeneratedAt)"
    [void]$sb.AppendLine("<div class=`"meta`">$(ConvertTo-HtmlEncoded $metaLine)</div>")

    # Summary cards
    [void]$sb.AppendLine('<div class="cards">')
    [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.Compliance)</div><div class=`"val`" style=`"color:var(--accent)`">$($ov.CompliancePercent)%</div></div>")
    [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.Compliant)</div><div class=`"val`" style=`"color:var(--ok)`">$($ov.Compliant)</div></div>")
    [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.NonCompliant)</div><div class=`"val`" style=`"color:var(--diff)`">$($ov.NonCompliant)</div></div>")
    $ovExc = if ($ov.PSObject.Properties.Name -contains 'Excepted') { $ov.Excepted } else { 0 }
    [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.Excepted)</div><div class=`"val`" style=`"color:var(--exc)`">$ovExc</div></div>")
    [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.NotApplicable)</div><div class=`"val`" style=`"color:var(--muted)`">$($ov.NotApplicable)</div></div>")
    [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.NotReviewed)</div><div class=`"val`">$($ov.NotReviewed)</div></div>")
    [void]$sb.AppendLine('</div>')

    # CAT1/2/3 and Set breakdown side-by-side
    [void]$sb.AppendLine('<div class="grid2"><div>')
    [void]$sb.AppendLine("<h2>$(ConvertTo-HtmlEncoded $t.BySeverity)</h2>")
    [void]$sb.AppendLine("<table><thead><tr><th>$(ConvertTo-HtmlEncoded $t.ColSev)</th><th>$(ConvertTo-HtmlEncoded $t.ColTotal)</th><th>OK</th><th>DIFF</th><th>$(ConvertTo-HtmlEncoded $t.ColPct)</th><th></th></tr></thead><tbody>")
    foreach ($s in @($ReportDocument.Summary.BySeverity)) {
        [void]$sb.AppendLine("<tr><td>$(ConvertTo-HtmlEncoded $s.Severity)</td><td>$($s.Total)</td><td>$($s.Compliant)</td><td>$($s.NonCompliant)</td><td>$($s.CompliancePercent)%</td><td><div class=`"bar`"><span style=`"width:$($s.CompliancePercent)%`"></span></div></td></tr>")
    }
    [void]$sb.AppendLine('</tbody></table></div><div>')
    [void]$sb.AppendLine("<h2>$(ConvertTo-HtmlEncoded $t.BySet)</h2>")
    [void]$sb.AppendLine("<table><thead><tr><th>$(ConvertTo-HtmlEncoded $t.ColSet)</th><th>$(ConvertTo-HtmlEncoded $t.ColTotal)</th><th>OK</th><th>DIFF</th><th>$(ConvertTo-HtmlEncoded $t.ColPct)</th><th></th></tr></thead><tbody>")
    foreach ($s in @($ReportDocument.Summary.BySet)) {
        [void]$sb.AppendLine("<tr><td>$(ConvertTo-HtmlEncoded $s.Set)</td><td>$($s.Total)</td><td>$($s.Compliant)</td><td>$($s.NonCompliant)</td><td>$($s.CompliancePercent)%</td><td><div class=`"bar`"><span style=`"width:$($s.CompliancePercent)%`"></span></div></td></tr>")
    }
    [void]$sb.AppendLine('</tbody></table></div></div>')

    # Multi-machine breakdown and Top Failing Rules (when >1 machine or MultiMachine report)
    if (@($ReportDocument.Summary.ByMachine).Count -gt 1 -or $ReportDocument.ReportType -eq 'MultiMachine') {
        [void]$sb.AppendLine("<h2>$(ConvertTo-HtmlEncoded $t.ByMachine)</h2>")
        [void]$sb.AppendLine("<table><thead><tr><th>$(ConvertTo-HtmlEncoded $t.ColMachine)</th><th>$(ConvertTo-HtmlEncoded $t.ColTotal)</th><th>OK</th><th>DIFF</th><th>$(ConvertTo-HtmlEncoded $t.ColExc)</th><th>CAT1</th><th>CAT2</th><th>CAT3</th><th>$(ConvertTo-HtmlEncoded $t.ColPct)</th></tr></thead><tbody>")
        foreach ($m in @($ReportDocument.Summary.ByMachine)) {
            $mExc = if ($m.PSObject.Properties.Name -contains 'Excepted') { $m.Excepted } else { 0 }
            [void]$sb.AppendLine("<tr><td>$(ConvertTo-HtmlEncoded $m.Machine)</td><td>$($m.Total)</td><td>$($m.Compliant)</td><td>$($m.NonCompliant)</td><td>$mExc</td><td>$($m.Cat1Open)</td><td>$($m.Cat2Open)</td><td>$($m.Cat3Open)</td><td>$($m.CompliancePercent)%</td></tr>")
        }
        [void]$sb.AppendLine('</tbody></table>')

        if (@($ReportDocument.TopFailingRules).Count -gt 0) {
            [void]$sb.AppendLine("<h2>$(ConvertTo-HtmlEncoded $t.TopFailing)</h2>")
            [void]$sb.AppendLine("<table><thead><tr><th>$(ConvertTo-HtmlEncoded $t.ColSet)</th><th>$(ConvertTo-HtmlEncoded $t.ColId)</th><th>$(ConvertTo-HtmlEncoded $t.ColSev)</th><th>$(ConvertTo-HtmlEncoded $t.ColFails)</th><th>$(ConvertTo-HtmlEncoded $t.ColSetting)</th><th>$(ConvertTo-HtmlEncoded $t.ColDesc)</th></tr></thead><tbody>")
            foreach ($f in @($ReportDocument.TopFailingRules)) {
                [void]$sb.AppendLine("<tr><td>$(ConvertTo-HtmlEncoded $f.Set)</td><td>$(ConvertTo-HtmlEncoded $f.Id)</td><td>$(ConvertTo-HtmlEncoded $f.Severity)</td><td>$($f.FailCount)/$($f.MachineCount) ($($f.FailPercent)%)</td><td>$(ConvertTo-HtmlEncoded $f.Setting)</td><td>$(ConvertTo-HtmlEncoded $f.Description)</td></tr>")
            }
            [void]$sb.AppendLine('</tbody></table>')
        }
    }

    # Comparison section (when -CompareWith was used)
    if ($ReportDocument.PSObject.Properties.Name -contains 'Comparison' -and $null -ne $ReportDocument.Comparison) {
        $cmp = $ReportDocument.Comparison
        $cs = $cmp.Summary
        [void]$sb.AppendLine("<h2>$(ConvertTo-HtmlEncoded $t.CompareTitle) $(ConvertTo-HtmlEncoded "$($cmp.BaselineLabel)")</h2>")
        [void]$sb.AppendLine('<div class="cards">')
        [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.CmpNewFail)</div><div class=`"val`" style=`"color:var(--fail)`">$($cs.NewlyFailing)</div></div>")
        [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.CmpRemediated)</div><div class=`"val`" style=`"color:var(--ok)`">$($cs.Remediated)</div></div>")
        [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.CmpStillFail)</div><div class=`"val`" style=`"color:var(--diff)`">$($cs.StillFailing)</div></div>")
        [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.CmpUnchanged)</div><div class=`"val`" style=`"color:var(--muted)`">$($cs.UnchangedCompliant)</div></div>")
        [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.CmpChanged)</div><div class=`"val`" style=`"color:var(--diff)`">$($cs.StatusChanged)</div></div>")
        [void]$sb.AppendLine("<div class=`"card`"><div class=`"label`">$(ConvertTo-HtmlEncoded $t.CmpAdded) / $(ConvertTo-HtmlEncoded $t.CmpRemoved)</div><div class=`"val`" style=`"color:var(--accent)`">$($cs.Added) / $($cs.Removed)</div></div>")
        [void]$sb.AppendLine('</div>')

        $cmpRows = @(@($cmp.NewlyFailing) + @($cmp.Remediated) + @($cmp.StatusChanged) + @($cmp.Added) + @($cmp.Removed) + @($cmp.StillFailing))
        if ($cmpRows.Count -gt 0) {
            $cmpOptHtml = (@('NewlyFailing', 'Remediated', 'StatusChanged', 'Added', 'Removed', 'StillFailing') | ForEach-Object {
                "<option value=`"$_`">$(ConvertTo-HtmlEncoded $cmpCategoryMap[$_])</option>"
            }) -join ''
            [void]$sb.AppendLine("<div class=`"controls`"><input id=`"cmpQ`" type=`"search`" placeholder=`"$(ConvertTo-HtmlEncoded $t.FilterSearch)`" oninput=`"filterComparison()`"><select id=`"cmpCat`" onchange=`"filterComparison()`"><option value=`"`">$(ConvertTo-HtmlEncoded $t.CmpFilterAll)</option>$cmpOptHtml</select></div>")
            [void]$sb.AppendLine("<table id=`"comparison`"><thead><tr><th>$(ConvertTo-HtmlEncoded $t.ColCategory)</th><th>$(ConvertTo-HtmlEncoded $t.ColId)</th><th>$(ConvertTo-HtmlEncoded $t.ColSev)</th><th>$(ConvertTo-HtmlEncoded $t.ColBaseline)</th><th>$(ConvertTo-HtmlEncoded $t.ColCurrentSt)</th><th>$(ConvertTo-HtmlEncoded $t.ColDesc)</th></tr></thead><tbody>")
            foreach ($ci in $cmpRows) {
                $catLbl = if ($cmpCategoryMap.ContainsKey($ci.Category)) { $cmpCategoryMap[$ci.Category] } else { $ci.Category }
                $bLbl = if ($ci.BaselineState -and $stateDisplayMap.ContainsKey($ci.BaselineState)) { $stateDisplayMap[$ci.BaselineState] } else { "$($ci.BaselineState)" }
                $cLbl = if ($ci.CurrentState -and $stateDisplayMap.ContainsKey($ci.CurrentState)) { $stateDisplayMap[$ci.CurrentState] } else { "$($ci.CurrentState)" }
                [void]$sb.AppendLine("<tr data-cat=`"$(ConvertTo-HtmlEncoded $ci.Category)`"><td><span class=`"badge cat-$(ConvertTo-HtmlEncoded $ci.Category)`">$(ConvertTo-HtmlEncoded $catLbl)</span></td><td>$(ConvertTo-HtmlEncoded "$($ci.Id)")</td><td>$(ConvertTo-HtmlEncoded "$($ci.Severity)")</td><td>$(ConvertTo-HtmlEncoded $bLbl)</td><td>$(ConvertTo-HtmlEncoded $cLbl)</td><td>$(ConvertTo-HtmlEncoded "$($ci.Description)")</td></tr>")
            }
            [void]$sb.AppendLine('</tbody></table>')
        }
    }

    # External Merge Conflicts section (when -MergeExternal had differing statuses)
    if ($ReportDocument.PSObject.Properties.Name -contains 'Conflicts' -and @($ReportDocument.Conflicts).Count -gt 0) {
        [void]$sb.AppendLine("<h2>$(ConvertTo-HtmlEncoded $t.ConflictsHdr)</h2>")
        [void]$sb.AppendLine("<table id=`"conflicts`"><thead><tr><th>$(ConvertTo-HtmlEncoded $t.ColId)</th><th>$(ConvertTo-HtmlEncoded $t.ColSev)</th><th>$(ConvertTo-HtmlEncoded $t.ColSet)</th><th>$(ConvertTo-HtmlEncoded $t.ColLiveState)</th><th>$(ConvertTo-HtmlEncoded $t.ColExtState)</th><th>$(ConvertTo-HtmlEncoded $t.ColSource)</th><th>$(ConvertTo-HtmlEncoded $t.ColComment)</th></tr></thead><tbody>")
        foreach ($cf in @($ReportDocument.Conflicts)) {
            $lLbl = if ($cf.LiveState -and $stateDisplayMap.ContainsKey($cf.LiveState)) { $stateDisplayMap[$cf.LiveState] } else { "$($cf.LiveState)" }
            $eLbl = if ($cf.ExternalState -and $stateDisplayMap.ContainsKey($cf.ExternalState)) { $stateDisplayMap[$cf.ExternalState] } else { "$($cf.ExternalState)" }
            [void]$sb.AppendLine("<tr><td>$(ConvertTo-HtmlEncoded "$($cf.Id)")</td><td>$(ConvertTo-HtmlEncoded "$($cf.Severity)")</td><td>$(ConvertTo-HtmlEncoded "$($cf.Set)")</td><td>$(ConvertTo-HtmlEncoded $lLbl)</td><td>$(ConvertTo-HtmlEncoded $eLbl)</td><td>$(ConvertTo-HtmlEncoded "$($cf.ExternalSource)")</td><td>$(ConvertTo-HtmlEncoded "$($cf.ExternalComment)")</td></tr>")
        }
        [void]$sb.AppendLine('</tbody></table>')
    }

    # Detailed findings table with client-side filter
    [void]$sb.AppendLine("<h2>$(ConvertTo-HtmlEncoded $t.Findings)</h2>")
    $optStates = @('DIFF', 'EXCEPTION', 'FAILED', 'OK', 'APPLIED', 'NOT_APPLICABLE', 'NOT_REVIEWED', 'SKIPPED', 'NEEDS_ADMIN')
    $optHtml = ($optStates | ForEach-Object {
        $lbl = if ($stateDisplayMap.ContainsKey($_)) { $stateDisplayMap[$_] } else { $_ }
        "<option value=`"$_`">$(ConvertTo-HtmlEncoded $lbl)</option>"
    }) -join ''
    [void]$sb.AppendLine("<div class=`"controls`"><input id=`"q`" type=`"search`" placeholder=`"$(ConvertTo-HtmlEncoded $t.FilterSearch)`" oninput=`"filterRows()`"><select id=`"st`" onchange=`"filterRows()`"><option value=`"`">$(ConvertTo-HtmlEncoded $t.FilterAll)</option>$optHtml</select></div>")
    $showMachineCol = (@($ReportDocument.Summary.ByMachine).Count -gt 1)
    [void]$sb.AppendLine('<table id="findings"><thead><tr>')
    if ($showMachineCol) { [void]$sb.AppendLine("<th>$(ConvertTo-HtmlEncoded $t.ColMachine)</th>") }
    [void]$sb.AppendLine("<th>$(ConvertTo-HtmlEncoded $t.ColSet)</th><th>$(ConvertTo-HtmlEncoded $t.ColId)</th><th>$(ConvertTo-HtmlEncoded $t.ColSev)</th><th>$(ConvertTo-HtmlEncoded $t.ColState)</th><th>$(ConvertTo-HtmlEncoded $t.ColSetting)</th><th>$(ConvertTo-HtmlEncoded $t.ColCurrent)</th><th>$(ConvertTo-HtmlEncoded $t.ColWanted)</th><th>$(ConvertTo-HtmlEncoded $t.ColDesc)</th></tr></thead><tbody>")
    foreach ($r in @($ReportDocument.Rows)) {
        $stClass = "st-$($r.State -replace '[^A-Z_]','')"
        $stLabel = if ($stateDisplayMap.ContainsKey($r.State)) { $stateDisplayMap[$r.State] } else { $r.State }
        $descText = if ($r.State -eq 'EXCEPTION' -and -not [string]::IsNullOrWhiteSpace($r.Reason)) {
            if ([string]::IsNullOrWhiteSpace($r.Description)) { $r.Reason } else { "$($r.Reason) — $($r.Description)" }
        } else {
            $r.Description
        }
        if ($r.PSObject.Properties.Name -contains 'Comments' -and -not [string]::IsNullOrWhiteSpace("$($r.Comments)")) {
            $descText = if ([string]::IsNullOrWhiteSpace($descText)) { "$($r.Comments)" } else { "$descText [$($r.Comments)]" }
        }
        [void]$sb.Append("<tr data-state=`"$(ConvertTo-HtmlEncoded $r.State)`">")
        if ($showMachineCol) { [void]$sb.Append("<td>$(ConvertTo-HtmlEncoded $r.Machine)</td>") }
        [void]$sb.Append("<td>$(ConvertTo-HtmlEncoded $r.Set)</td><td>$(ConvertTo-HtmlEncoded $r.Id)</td><td>$(ConvertTo-HtmlEncoded $r.Severity)</td><td><span class=`"badge $stClass`">$(ConvertTo-HtmlEncoded $stLabel)</span></td><td>$(ConvertTo-HtmlEncoded $r.Setting)</td><td>$(ConvertTo-HtmlEncoded $r.Current)</td><td>$(ConvertTo-HtmlEncoded $r.Wanted)</td><td>$(ConvertTo-HtmlEncoded $descText)</td></tr>`r`n")
    }
    [void]$sb.AppendLine('</tbody></table>')
    [void]$sb.AppendLine(@'
<script>
function filterRows(){
  var q=(document.getElementById('q').value||'').toLowerCase();
  var st=document.getElementById('st').value||'';
  var trs=document.querySelectorAll('#findings tbody tr');
  for(var i=0;i<trs.length;i++){
    var r=trs[i];
    var okSt=!st || r.getAttribute('data-state')===st;
    var okQ=!q || r.textContent.toLowerCase().indexOf(q)!==-1;
    r.style.display=(okSt && okQ)?'':'none';
  }
}
function filterComparison(){
  var qEl=document.getElementById('cmpQ');
  var cEl=document.getElementById('cmpCat');
  if(!qEl || !cEl) return;
  var q=(qEl.value||'').toLowerCase();
  var cat=cEl.value||'';
  var trs=document.querySelectorAll('#comparison tbody tr');
  for(var i=0;i<trs.length;i++){
    var r=trs[i];
    var okCat=!cat || r.getAttribute('data-cat')===cat;
    var okQ=!q || r.textContent.toLowerCase().indexOf(q)!==-1;
    r.style.display=(okCat && okQ)?'':'none';
  }
}
</script>
</body></html>
'@)
    return $sb.ToString()
}

function Save-TextFileAtomic {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Content
    )
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, $Content, [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmp -Destination $Path -Force -Confirm:$false
}

if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced for tests

$needsImportHelpers = (
    -not [string]::IsNullOrWhiteSpace($InputReport) -or
    -not [string]::IsNullOrWhiteSpace($CompareWith) -or
    ($MergeExternal -and $MergeExternal.Count -gt 0)
)
if ($needsImportHelpers) {
    $ownParams = @{}
    foreach ($pn in $MyInvocation.MyCommand.Parameters.Keys) {
        $pv = Get-Variable -Name $pn -Scope Local -ErrorAction SilentlyContinue
        if ($null -ne $pv) { $ownParams[$pn] = $pv.Value }
    }
    . (Join-Path $PSScriptRoot 'Import-HardeningResults.ps1')
    foreach ($kv in $ownParams.GetEnumerator()) {
        Set-Variable -Name $kv.Key -Value $kv.Value -Scope Local -WhatIf:$false -Confirm:$false
    }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $PSScriptRoot ("report-{0}-{1}" -f ($TargetOS -replace '\s+', ''), $stamp)
} else {
    $OutDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir))
}

$written = [System.Collections.Generic.List[string]]::new()
$actionWrite = if ($Language -eq 'bg') { 'Запис на отчет' } else { 'Write report' }

if ($MergeReports -and $MergeReports.Count -gt 0) {
    $resolvedFiles = @($MergeReports | ForEach-Object { Get-ChildItem -Path $_ -File -ErrorAction SilentlyContinue } | Sort-Object FullName -Unique)
    if ($resolvedFiles.Count -eq 0) {
        $errMsg = if ($Language -eq 'bg') { 'Не са намерени JSON отчетни файлове за обединяване.' } else { 'No JSON report files found to merge.' }
        throw $errMsg
    }
    $loaded = @(foreach ($f in $resolvedFiles) { Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json })
    $doc = Merge-HardeningMachineReport -Reports $loaded -Language $Language
    if ($Format -contains 'Json') {
        $p = Join-Path $OutDir 'rollup-report.json'
        if ($PSCmdlet.ShouldProcess($p, $actionWrite)) {
            Save-TextFileAtomic -Path $p -Content ($doc | ConvertTo-Json -Depth 10)
            $written.Add($p)
        }
    }
    if ($Format -contains 'Html') {
        $p = Join-Path $OutDir 'rollup-report.html'
        if ($PSCmdlet.ShouldProcess($p, $actionWrite)) {
            Save-TextFileAtomic -Path $p -Content (ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language $Language)
            $written.Add($p)
        }
    }
} else {
    $effectiveRows = @($Rows)
    $currentLabel = "$HostName ($TargetOS)"

    if (-not [string]::IsNullOrWhiteSpace($InputReport)) {
        $imported = Import-HardeningResult -Path $InputReport -Language $Language
        $effectiveRows = @($imported.Rows)
        $currentLabel = [IO.Path]::GetFileName($imported.SourcePath)
        if (-not $PSBoundParameters.ContainsKey('HostName') -and -not [string]::IsNullOrWhiteSpace($imported.HostName)) {
            $HostName = $imported.HostName
        }
        if (-not $PSBoundParameters.ContainsKey('TargetOS') -and -not [string]::IsNullOrWhiteSpace($imported.TargetOS)) {
            $TargetOS = $imported.TargetOS
        }
        if (-not $PSBoundParameters.ContainsKey('ProfileName') -and -not [string]::IsNullOrWhiteSpace($imported.Profile)) {
            $ProfileName = $imported.Profile
        }
        if (-not $PSBoundParameters.ContainsKey('Mode') -and -not [string]::IsNullOrWhiteSpace($imported.Mode)) {
            $Mode = $imported.Mode
        }
        if (-not $PSBoundParameters.ContainsKey('Environment') -and $imported.PSObject.Properties.Name -contains 'Environment' -and $null -ne $imported.Environment) {
            $Environment = $imported.Environment
        }
    }

    $conflicts = @()
    if ($MergeExternal -and $MergeExternal.Count -gt 0) {
        $allExtRows = [System.Collections.Generic.List[object]]::new()
        foreach ($extFile in @($MergeExternal)) {
            if ([string]::IsNullOrWhiteSpace($extFile)) { continue }
            $extData = Import-HardeningResult -Path $extFile -Language $Language
            foreach ($er in @($extData.Rows)) { $allExtRows.Add($er) }
        }
        $mergedExt = Merge-HardeningExternalResult -LiveRows $effectiveRows -ExternalRows @($allExtRows) -Language $Language
        $effectiveRows = @($mergedExt.Rows)
        $conflicts = @($mergedExt.Conflicts)
    }

    $comparison = $null
    if (-not [string]::IsNullOrWhiteSpace($CompareWith)) {
        $baseline = Import-HardeningResult -Path $CompareWith -Language $Language
        $baseLabel = [IO.Path]::GetFileName($baseline.SourcePath)
        $comparison = Compare-HardeningResult -Baseline $baseline.Rows -Current $effectiveRows -BaselineLabel $baseLabel -CurrentLabel $currentLabel -Language $Language
        Write-HardeningComparisonConsole -Comparison $comparison -Language $Language
    }

    $doc = ConvertTo-HardeningReportDocument -Rows $effectiveRows -TargetOS $TargetOS -ProfileName $ProfileName -Mode $Mode -HostName $HostName -Environment $Environment -Language $Language -Comparison $comparison -Conflicts $conflicts
    if ($Format -contains 'Json') {
        $p = Join-Path $OutDir 'hardening-report.json'
        if ($PSCmdlet.ShouldProcess($p, $actionWrite)) {
            Save-TextFileAtomic -Path $p -Content ($doc | ConvertTo-Json -Depth 10)
            $written.Add($p)
        }
    }
    if ($Format -contains 'Html') {
        $p = Join-Path $OutDir 'hardening-report.html'
        if ($PSCmdlet.ShouldProcess($p, $actionWrite)) {
            Save-TextFileAtomic -Path $p -Content (ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language $Language)
            $written.Add($p)
        }
    }
    if ($Format -contains 'Cklb') {
        $nrRows = [System.Collections.Generic.List[object]]::new()
        foreach ($nrEntry in @($NeedsReviewFiles)) {
            if ($null -eq $nrEntry) { continue }
            $nrSet = if ($nrEntry -is [string]) { 'OS' } elseif ($nrEntry.Set) { "$($nrEntry.Set)" } else { 'OS' }
            $nrFile = if ($nrEntry -is [string]) { $nrEntry } else { "$($nrEntry.Path)" }
            if ($nrFile -and (Test-Path -LiteralPath $nrFile)) {
                foreach ($row in (Import-Csv -LiteralPath $nrFile)) {
                    $row | Add-Member -NotePropertyName 'Set' -NotePropertyValue $nrSet -Force
                    $nrRows.Add($row)
                }
            }
        }
        $cklb = ConvertTo-StigChecklistDocument -Rows $effectiveRows -NeedsReviewRows @($nrRows) -TargetOS $TargetOS -HostName $HostName -Environment $Environment
        $p = Join-Path $OutDir ("{0}-{1}.cklb" -f $HostName, ($TargetOS -replace '\s+', ''))
        if ($PSCmdlet.ShouldProcess($p, $actionWrite)) {
            Save-TextFileAtomic -Path $p -Content ($cklb | ConvertTo-Json -Depth 10)
            $written.Add($p)
        }
    }
}

if ($written.Count -gt 0) {
    $savedMsg = if ($Language -eq 'bg') { "Отчетите са записани в: $OutDir" } else { "Reports saved to: $OutDir" }
    Write-Host $savedMsg -ForegroundColor Cyan
    foreach ($w in $written) { Write-Host "  - $w" -ForegroundColor Gray }
}

if ($PassThru) {
    [pscustomobject]@{
        OutDir = $OutDir
        Files  = @($written)
        Document = $doc
    }
}
