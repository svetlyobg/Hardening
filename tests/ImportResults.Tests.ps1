#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    $script:fixturesDir = Join-Path $PSScriptRoot 'fixtures\import'
    $script:importScript = Join-Path $script:repoRoot 'Microsoft\Common\Import-HardeningResults.ps1'
    $script:exportScript = Join-Path $script:repoRoot 'Microsoft\Common\Export-HardeningReport.ps1'
    . $script:exportScript
    . $script:importScript
}

Describe 'External results import, Diff, and Merge (issue #14)' {

    Context 'Parsers and status mapping' {
        It 'parses XCCDF 1.2 TestResult with embedded Benchmark metadata and all result mappings' {
            $res = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'xccdf12-testresult.xml')
            $res.SourceFormat | Should -Be 'XCCDF-1.2'
            $res.HostName | Should -Be 'LAB-WKSTN-01'
            @($res.Rows).Count | Should -Be 6

            $byId = @{}
            foreach ($r in @($res.Rows)) { $byId[$r.Id] = $r }
            $byId['V-253256'].State    | Should -Be 'OK'
            $byId['V-253256'].StigId   | Should -Be 'WN11-SO-000030'
            $byId['V-253256'].Severity | Should -Be 'CAT1'
            $byId['V-253256'].RuleId   | Should -Be 'SV-253256r829164_rule'
            $byId['V-253256'].Engine   | Should -Be 'External'
            $byId['V-253257'].State    | Should -Be 'DIFF'
            $byId['V-253257'].Comments | Should -Match 'Guest account is enabled'
            $byId['V-253258'].State    | Should -Be 'OK'
            $byId['V-253259'].State    | Should -Be 'NOT_APPLICABLE'
            $byId['V-253260'].State    | Should -Be 'NOT_REVIEWED'
            $byId['V-253261'].State    | Should -Be 'FAILED'
        }

        It 'parses standalone XCCDF 1.1 TestResult without embedded Benchmark and extracts SV-id base' {
            $res = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'xccdf11-testresult.xml')
            $res.SourceFormat | Should -Be 'XCCDF-1.1'
            $res.HostName | Should -Be 'LAB-WKSTN-02'
            @($res.Rows).Count | Should -Be 4
            $res.Rows[0].Id     | Should -Be 'SV-253256'
            $res.Rows[0].RuleId | Should -Be 'SV-253256r829164_rule'
            $res.Rows[0].State  | Should -Be 'OK'
            $res.Rows[1].State  | Should -Be 'DIFF'
            $res.Rows[2].State  | Should -Be 'NOT_REVIEWED'
            $res.Rows[3].State  | Should -Be 'NOT_REVIEWED'
        }

        It 'parses SCC ARF (asset-report-collection) with embedded Benchmark and TestResult' {
            $res = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'scc-arf.xml')
            $res.SourceFormat | Should -Be 'SCC-ARF'
            $res.HostName | Should -Be 'LAB-WKSTN-01'
            @($res.Rows).Count | Should -Be 3
            ($res.Rows | Where-Object { $_.VulnId -eq 'V-253256' }).State | Should -Be 'OK'
            ($res.Rows | Where-Object { $_.VulnId -eq 'V-253257' }).State | Should -Be 'DIFF'
            ($res.Rows | Where-Object { $_.VulnId -eq 'V-253262' }).StigId | Should -Be 'WN11-SO-000090'
        }

        It 'parses STIG Viewer Classic .ckl XML with statuses, finding details, and comments' {
            $res = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'checklist.ckl')
            $res.SourceFormat | Should -Be 'CKL'
            $res.HostName | Should -Be 'LAB-WKSTN-01'
            @($res.Rows).Count | Should -Be 4

            $byId = @{}
            foreach ($r in @($res.Rows)) { $byId[$r.VulnId] = $r }
            $byId['V-253256'].State          | Should -Be 'DIFF'
            $byId['V-253256'].Severity       | Should -Be 'CAT1'
            $byId['V-253256'].FindingDetails | Should -Match 'legacy setting'
            $byId['V-253290'].State          | Should -Be 'OK'
            $byId['V-253290'].Comments       | Should -Match 'Checked by auditor'
            $byId['V-253291'].State          | Should -Be 'NOT_APPLICABLE'
            $byId['V-253292'].State          | Should -Be 'NOT_REVIEWED'
        }

        It 'parses STIG Viewer v3 .cklb JSON with all statuses and host metadata' {
            $res = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'checklist.cklb')
            $res.SourceFormat | Should -Be 'CKLB'
            $res.HostName | Should -Be 'LAB-WKSTN-01'
            @($res.Rows).Count | Should -Be 4

            $byId = @{}
            foreach ($r in @($res.Rows)) { $byId[$r.VulnId] = $r }
            $byId['V-253256'].State | Should -Be 'DIFF'
            $byId['V-253257'].State | Should -Be 'OK'
            $byId['V-253259'].State | Should -Be 'NOT_APPLICABLE'
            $byId['V-253263'].State | Should -Be 'NOT_REVIEWED'
        }

        It 'parses Hardening JSON single-machine and rollup reports and validates SchemaVersion' {
            $res = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'hardening-report-old.json')
            $res.SourceFormat | Should -Be 'HardeningReport'
            $res.HostName | Should -Be 'LAB-WKSTN-01'
            @($res.Rows).Count | Should -Be 7

            $rollupPath = Join-Path $TestDrive 'rollup-report.json'
            @{
                SchemaVersion = 1
                ReportType    = 'MultiMachine'
                ComputerName  = '2 machine(s)'
                Rows          = @(
                    @{ Machine = 'M1'; Set = 'OS'; Engine = 'Registry'; Id = 'V-253256'; StigId = 'WN11-SO-000030'; Severity = 'CAT1'; State = 'OK'; Setting = 'A'; Current = '1'; Wanted = '1'; Description = 'd' }
                )
            } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $rollupPath -Encoding UTF8

            $rollup = Import-HardeningResult -Path $rollupPath
            $rollup.SourceFormat | Should -Be 'HardeningRollup'
            @($rollup.Rows).Count | Should -Be 1

            $badSchema = Join-Path $TestDrive 'bad-schema.json'
            '{"SchemaVersion":99,"Rows":[]}' | Set-Content -LiteralPath $badSchema -Encoding UTF8
            { Read-HardeningReportJson -Path $badSchema -Language en } | Should -Throw '*SchemaVersion*'
            { Read-HardeningReportJson -Path $badSchema -Language bg } | Should -Throw '*SchemaVersion*'
        }

        It 'dispatches by document root even when file extension is misleading' {
            $disguised = Join-Path $TestDrive 'renamed-checklist.txt'
            Copy-Item -LiteralPath (Join-Path $script:fixturesDir 'checklist.cklb') -Destination $disguised
            $res = Import-HardeningResult -Path $disguised
            $res.SourceFormat | Should -Be 'CKLB'
            @($res.Rows).Count | Should -Be 4
        }
    }

    Context 'Security and error handling' {
        It 'rejects XML files with DTD declarations (XXE protection)' {
            $dtdPath = Join-Path $script:fixturesDir 'dtd-attack.xml'
            { Import-HardeningResult -Path $dtdPath -Language en } | Should -Throw '*DTD*'
            { Import-HardeningResult -Path $dtdPath -Language bg } | Should -Throw '*DTD*'
        }

        It 'throws clear bilingual errors for unknown format and empty files' {
            $emptyFile = Join-Path $TestDrive 'empty.xml'
            [IO.File]::WriteAllText($emptyFile, '')
            { Import-HardeningResult -Path $emptyFile -Language en } | Should -Throw '*empty*'
            { Import-HardeningResult -Path $emptyFile -Language bg } | Should -Throw '*празен*'

            $unknownTxt = Join-Path $TestDrive 'unknown.dat'
            'just plain text' | Set-Content -LiteralPath $unknownTxt -Encoding UTF8
            { Import-HardeningResult -Path $unknownTxt -Language en } | Should -Throw '*Unrecognized*'
            { Import-HardeningResult -Path $unknownTxt -Language bg } | Should -Throw '*Непознат*'

            $unknownXml = Join-Path $TestDrive 'unknown.xml'
            '<OtherRoot><Item/></OtherRoot>' | Set-Content -LiteralPath $unknownXml -Encoding UTF8
            { Import-HardeningResult -Path $unknownXml -Language en } | Should -Throw '*Unrecognized XML*'
            { Import-HardeningResult -Path $unknownXml -Language bg } | Should -Throw '*Непознат XML*'
        }
    }

    Context 'Rule key matching, -N suffix aggregation, and duplicate handling' {
        It 'matches rules by VulnId, StigId, and RuleIdBase in priority order' {
            $k1 = Get-HardeningResultKey -Row ([pscustomobject]@{ Id = 'V-253256-2'; StigId = 'WN11-SO-000030'; RuleId = 'SV-253256r829164_rule' })
            $k1.VulnId     | Should -Be 'V-253256'
            $k1.StigId     | Should -Be 'WN11-SO-000030'
            $k1.RuleIdBase | Should -Be 'SV-253256'
            $k1.PrimaryKey | Should -Be 'VULN:V-253256'

            $k2 = Get-HardeningResultKey -Row ([pscustomobject]@{ Id = 'SV-253256'; RuleId = 'SV-253256r999999_rule' })
            $k2.VulnId     | Should -Be ''
            $k2.RuleIdBase | Should -Be 'SV-253256'

            $baseRows = @(
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-253256'; StigId = 'WN11-SO-000030'; RuleId = 'SV-253256r829164_rule'; Severity = 'CAT1'; State = 'OK' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-253257'; StigId = 'WN11-SO-000040'; RuleId = 'SV-253257r829167_rule'; Severity = 'CAT2'; State = 'OK' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-253258'; StigId = 'WN11-SO-000050'; RuleId = 'SV-253258r829170_rule'; Severity = 'CAT2'; State = 'OK' }
            )
            $currRows = @(
                [pscustomobject]@{ Engine = 'External'; VulnId = 'V-253256'; Id = 'V-253256'; Severity = 'CAT1'; State = 'DIFF' }
                [pscustomobject]@{ Engine = 'External'; Id = 'OTHER-ID'; StigId = 'WN11-SO-000040'; Severity = 'CAT2'; State = 'DIFF' }
                [pscustomobject]@{ Engine = 'External'; Id = 'SV-253258'; RuleId = 'SV-253258r999999_rule'; Severity = 'CAT2'; State = 'DIFF' }
            )
            $cmp = Compare-HardeningResult -Baseline $baseRows -Current $currRows
            $cmp.Summary.NewlyFailing | Should -Be 3
            $cmp.Summary.Added | Should -Be 0
            $cmp.Summary.Removed | Should -Be 0
            @($cmp.NewlyFailing | ForEach-Object { $_.MatchedBy }) | Should -Contain 'VulnId'
            @($cmp.NewlyFailing | ForEach-Object { $_.MatchedBy }) | Should -Contain 'StigId'
            @($cmp.NewlyFailing | ForEach-Object { $_.MatchedBy }) | Should -Contain 'RuleIdBase'
        }

        It 'aggregates multi-value -N Hardening rows into one rule state' {
            $rows = @(
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-100-1'; Severity = 'CAT1'; State = 'OK' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-100-2'; Severity = 'CAT1'; State = 'DIFF' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-101-1'; Severity = 'CAT2'; State = 'OK' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-101-2'; Severity = 'CAT2'; State = 'APPLIED' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-102-1'; Severity = 'CAT2'; State = 'OK' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-102-2'; Severity = 'CAT2'; State = 'FAILED' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-103-1'; Severity = 'CAT3'; State = 'OK' }
                [pscustomobject]@{ Engine = 'Registry'; Id = 'V-103-2'; Severity = 'CAT3'; State = 'EXCEPTION' }
            )
            $lookup = ConvertTo-HardeningResultLookup -Rows $rows
            @($lookup.Entries).Count | Should -Be 4
            $lookup.ByVulnId['V-100'].State | Should -Be 'DIFF'
            $lookup.ByVulnId['V-101'].State | Should -Be 'OK'
            $lookup.ByVulnId['V-102'].State | Should -Be 'DIFF'
            $lookup.ByVulnId['V-103'].State | Should -Be 'EXCEPTION'
        }

        It 'warns on duplicate keys in an external file and keeps the first entry' {
            $extRows = @(
                [pscustomobject]@{ Engine = 'External'; Id = 'V-253256'; VulnId = 'V-253256'; State = 'OK'; Severity = 'CAT1' }
                [pscustomobject]@{ Engine = 'External'; Id = 'V-253256'; VulnId = 'V-253256'; State = 'DIFF'; Severity = 'CAT1' }
            )
            $warnings = $null
            $lookup = ConvertTo-HardeningResultLookup -Rows $extRows -WarningVariable warnings -WarningAction SilentlyContinue
            @($warnings).Count | Should -Be 1
            $warnings[0] | Should -Match 'V-253256'
            @($lookup.Entries).Count | Should -Be 1
            $lookup.ByVulnId['V-253256'].State | Should -Be 'OK'
        }

        It 'aggregates split -N rows from an external file without a duplicate warning' {
            $extRows = @(
                [pscustomobject]@{ Engine = 'External'; Id = 'V-253256-1'; State = 'OK'; Severity = 'CAT1' }
                [pscustomobject]@{ Engine = 'External'; Id = 'V-253256-2'; State = 'DIFF'; Severity = 'CAT1' }
            )
            $warnings = $null
            $lookup = ConvertTo-HardeningResultLookup -Rows $extRows -WarningVariable warnings -WarningAction SilentlyContinue
            @($warnings).Count | Should -Be 0
            @($lookup.Entries).Count | Should -Be 1
            $lookup.ByVulnId['V-253256'].State | Should -Be 'DIFF'
        }

        It 'compares a Hardening JSON report with its own .cklb as unchanged (no NewlyFailing)' {
            $json = Join-Path $script:fixturesDir 'hardening-report-new.json'
            $out = Join-Path $TestDrive 'self-cklb'
            & $script:exportScript -InputReport $json -OutDir $out -Format Cklb 6>$null | Out-Null
            $cklb = @(Get-ChildItem -Path $out -Filter '*.cklb')[0].FullName
            $base = Import-HardeningResult -Path $cklb
            $curr = Import-HardeningResult -Path $json
            $cmp = Compare-HardeningResult -Baseline $base.Rows -Current $curr.Rows -WarningAction SilentlyContinue
            $cmp.Summary.NewlyFailing | Should -Be 0
            $cmp.Summary.Remediated | Should -Be 0
            $cmp.Summary.Added | Should -Be 0
            $cmp.Summary.Removed | Should -Be 0
            @($cmp.StillFailing | Where-Object { $_.Id -like 'V-253256*' }).Count | Should -Be 1
        }
    }

    Context 'Diff mode (Compare-HardeningResult)' {
        It 'classifies all categories without double-counting and summarizes by CAT' {
            $old = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'hardening-report-old.json')
            $new = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'hardening-report-new.json')

            $cmp = Compare-HardeningResult -Baseline $old.Rows -Current $new.Rows -BaselineLabel 'old.json' -CurrentLabel 'new.json'
            $cmp.Summary.BaselineTotal      | Should -Be 6
            $cmp.Summary.CurrentTotal       | Should -Be 6
            $cmp.Summary.NewlyFailing       | Should -Be 1   # V-253256 (aggregated OK -> DIFF)
            $cmp.Summary.Remediated         | Should -Be 1   # V-253257 (DIFF -> APPLIED)
            $cmp.Summary.StillFailing       | Should -Be 1   # V-253258 (DIFF -> FAILED)
            $cmp.Summary.UnchangedCompliant | Should -Be 1   # V-253259 (OK -> OK)
            $cmp.Summary.StatusChanged      | Should -Be 1   # V-253260 (OK -> EXCEPTION)
            $cmp.Summary.Added              | Should -Be 1   # V-253264
            $cmp.Summary.Removed            | Should -Be 1   # V-253262

            # Zero double-counting check
            $commonCount = $cmp.Summary.NewlyFailing + $cmp.Summary.Remediated + $cmp.Summary.StillFailing + $cmp.Summary.UnchangedCompliant + $cmp.Summary.StatusChanged + $cmp.Summary.UnchangedOther
            ($commonCount + $cmp.Summary.Removed) | Should -Be $cmp.Summary.BaselineTotal
            ($commonCount + $cmp.Summary.Added)   | Should -Be $cmp.Summary.CurrentTotal

            ($cmp.BySeverity | Where-Object Severity -eq 'CAT1').NewlyFailing | Should -Be 1
            ($cmp.BySeverity | Where-Object Severity -eq 'CAT1').Added        | Should -Be 1
            ($cmp.BySeverity | Where-Object Severity -eq 'CAT2').Remediated   | Should -Be 1
            ($cmp.BySeverity | Where-Object Severity -eq 'CAT2').StillFailing | Should -Be 1
        }

        It 'handles single-row inputs cleanly under Windows PowerShell 5.1' {
            $oneOld = @([pscustomobject]@{ Engine = 'Registry'; Id = 'V-1'; Severity = 'CAT1'; State = 'OK' })
            $oneNew = @([pscustomobject]@{ Engine = 'Registry'; Id = 'V-1'; Severity = 'CAT1'; State = 'DIFF' })
            $cmp = Compare-HardeningResult -Baseline $oneOld -Current $oneNew
            @($cmp.NewlyFailing).Count | Should -Be 1
            $cmp.Summary.NewlyFailing | Should -Be 1
        }
    }

    Context 'Merge mode (Merge-HardeningExternalResult) and CKLB comment transfer' {
        It 'gives priority to live scan, records Conflicts, adds external-only rules, and carries comments to CKLB' {
            $live = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'hardening-report-old.json')
            $ext = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'checklist.ckl')

            $merged = Merge-HardeningExternalResult -LiveRows $live.Rows -ExternalRows $ext.Rows
            # V-253256 is OK in live (2 sub-rows) vs Open (DIFF) in CKL -> live wins + 1 Conflict
            @($merged.Conflicts).Count | Should -Be 1
            $merged.Conflicts[0].Id            | Should -Be 'V-253256'
            $merged.Conflicts[0].LiveState     | Should -Be 'OK'
            $merged.Conflicts[0].ExternalState | Should -Be 'DIFF'
            $merged.Conflicts[0].ExternalSource | Should -Be 'checklist.ckl'

            # 3 external-only rules (V-253290, V-253291, V-253292) added with Engine = External
            @($merged.AddedExternalRows).Count | Should -Be 3
            @($merged.AddedExternalRows | Where-Object { $_.Engine -eq 'External' }).Count | Should -Be 3
            @($merged.Rows).Count | Should -Be 10

            # CKLB export carries external comments & finding_details with source and maps NOT_REVIEWED
            ConvertTo-CklbStatus -State 'NOT_REVIEWED' | Should -Be 'not_reviewed'
            $cklb = ConvertTo-StigChecklistDocument -Rows $merged.Rows -TargetOS 'Windows11' -HostName 'LAB-WKSTN-01'
            $allCklbRules = @($cklb.stigs | ForEach-Object { @($_.rules) })
            $r290 = $allCklbRules | Where-Object { $_.group_id -eq 'V-253290' }
            $r290.status          | Should -Be 'not_a_finding'
            $r290.finding_details | Should -Match 'Verified in UEFI menu'
            $r290.comments        | Should -Match 'Checked by auditor'
            $r290.comments        | Should -Match 'Source: checklist.ckl'

            $r292 = $allCklbRules | Where-Object { $_.group_id -eq 'V-253292' }
            $r292.status | Should -Be 'not_reviewed'
        }
    }

    Context 'Bilingual HTML rendering, XSS escaping, CLI, and -WhatIf' {
        It 'renders EN and BG Comparison and Conflicts HTML sections and escapes untrusted external text' {
            $old = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'hardening-report-old.json')
            $new = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'hardening-report-new.json')
            $ext = Import-HardeningResult -Path (Join-Path $script:fixturesDir 'checklist.ckl')

            $merged = Merge-HardeningExternalResult -LiveRows $old.Rows -ExternalRows $ext.Rows
            $cmp = Compare-HardeningResult -Baseline $old.Rows -Current $new.Rows -BaselineLabel 'old.json' -CurrentLabel 'new.json'
            $doc = ConvertTo-HardeningReportDocument -Rows $merged.Rows -TargetOS 'Windows11' -HostName 'LAB-WKSTN-01' -Comparison $cmp -Conflicts $merged.Conflicts

            $htmlEn = ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language en
            $htmlEn | Should -Match 'Comparison with old\.json'
            $htmlEn | Should -Match 'Newly Failing'
            $htmlEn | Should -Match 'External Merge Conflicts'
            $htmlEn | Should -Not -Match "<script>alert\('xss-conflict'\)</script>"
            $htmlEn | Should -Match '&lt;script&gt;alert'
            $htmlEn | Should -Not -Match '<img src=x onerror=alert\(1\)>'
            $htmlEn | Should -Match '&lt;img src=x onerror=alert\(1\)&gt;'

            $htmlBg = ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language bg
            $htmlBg | Should -Match 'Сравнение с old\.json'
            $htmlBg | Should -Match 'Нови несъответствия'
            $htmlBg | Should -Match 'Отстранени'
            $htmlBg | Should -Match 'Конфликти при обединяване с външни резултати'
        }

        It 'runs Import-HardeningResults.ps1 and Export-HardeningReport.ps1 CLI end-to-end and respects -WhatIf' {
            $whatIfDir = Join-Path $TestDrive 'whatif-out'
            & $script:importScript `
                -Path (Join-Path $script:fixturesDir 'checklist.cklb') `
                -CompareWith (Join-Path $script:fixturesDir 'scc-arf.xml') `
                -OutDir $whatIfDir `
                -Language bg `
                -WhatIf 6>$null
            Test-Path -LiteralPath $whatIfDir | Should -BeFalse

            $cmpOut = Join-Path $TestDrive 'cmp-out'
            $res = & $script:importScript `
                -Path (Join-Path $script:fixturesDir 'checklist.cklb') `
                -CompareWith (Join-Path $script:fixturesDir 'scc-arf.xml') `
                -OutDir $cmpOut `
                -Language bg `
                -PassThru 6>$null
            Test-Path -LiteralPath (Join-Path $cmpOut 'hardening-report.json') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $cmpOut 'hardening-report.html') | Should -BeTrue
            $res.Comparison.Summary.NewlyFailing | Should -Be 1   # V-253256 (pass -> open)
            $res.Comparison.Summary.Remediated   | Should -Be 1   # V-253257 (fail -> not_a_finding)
            $res.Comparison.Summary.Removed      | Should -Be 1   # V-253262
            $res.Comparison.Summary.Added        | Should -Be 2   # V-253259, V-253263

            $mergeOut = Join-Path $TestDrive 'merge-out'
            $expRes = & $script:exportScript `
                -InputReport (Join-Path $script:fixturesDir 'hardening-report-old.json') `
                -MergeExternal (Join-Path $script:fixturesDir 'checklist.ckl') `
                -CompareWith (Join-Path $script:fixturesDir 'hardening-report-new.json') `
                -OutDir $mergeOut `
                -Language en `
                -PassThru 6>$null
            $expRes.OutDir | Should -Be $mergeOut
            @($expRes.Files).Count | Should -Be 3
            Test-Path -LiteralPath (Join-Path $mergeOut 'hardening-report.json') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $mergeOut 'hardening-report.html') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $mergeOut 'LAB-WKSTN-01-Windows11.cklb') | Should -BeTrue
            $jsonDoc = Get-Content -LiteralPath (Join-Path $mergeOut 'hardening-report.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            $jsonDoc.SchemaVersion | Should -Be 1
            @($jsonDoc.Conflicts).Count | Should -Be 1
            $jsonDoc.Comparison | Should -Not -BeNullOrEmpty
        }
    }
}
