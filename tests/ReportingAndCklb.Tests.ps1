#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Export-HardeningReport.ps1')
}

Describe 'Reporting, HTML/JSON export, STIG Viewer .cklb, and multi-machine rollup' {

    Context 'CKLB status and severity mapping' {
        It 'maps internal engine states to official STIG Viewer .cklb statuses' {
            ConvertTo-CklbStatus -State 'OK'             | Should -Be 'not_a_finding'
            ConvertTo-CklbStatus -State 'APPLIED'        | Should -Be 'not_a_finding'
            ConvertTo-CklbStatus -State 'DIFF'           | Should -Be 'open'
            ConvertTo-CklbStatus -State 'FAILED'         | Should -Be 'open'
            ConvertTo-CklbStatus -State 'NOT_APPLICABLE' | Should -Be 'not_applicable'
            ConvertTo-CklbStatus -State 'SKIPPED'        | Should -Be 'not_reviewed'
            ConvertTo-CklbStatus -State 'NEEDS_ADMIN'    | Should -Be 'not_reviewed'
            ConvertTo-CklbStatus -State 'PENDING_REBOOT' | Should -Be 'not_reviewed'
        }

        It 'maps CAT1/CAT2/CAT3 to high/medium/low' {
            ConvertTo-CklbSeverity -Severity 'CAT1' | Should -Be 'high'
            ConvertTo-CklbSeverity -Severity 'CAT2' | Should -Be 'medium'
            ConvertTo-CklbSeverity -Severity 'CAT3' | Should -Be 'low'
        }
    }

    Context 'Compliance summary by CAT1/2/3, Set, and Machine' {
        It 'computes exact compliance percentages excluding NOT_APPLICABLE and NOT_REVIEWED from denominator' {
            $rows = @(
                [pscustomobject]@{ Set = 'OS';       Id = 'V-1'; Severity = 'CAT1'; State = 'OK';             Setting = 'A'; DisplayCurrent = '1'; Wanted = '1'; Description = 'd1' }
                [pscustomobject]@{ Set = 'OS';       Id = 'V-2'; Severity = 'CAT1'; State = 'DIFF';           Setting = 'B'; DisplayCurrent = '0'; Wanted = '1'; Description = 'd2' }
                [pscustomobject]@{ Set = 'Firewall'; Id = 'V-3'; Severity = 'CAT2'; State = 'APPLIED';        Setting = 'C'; DisplayCurrent = '1'; Wanted = '1'; Description = 'd3' }
                [pscustomobject]@{ Set = 'Firewall'; Id = 'V-4'; Severity = 'CAT2'; State = 'NOT_APPLICABLE'; Setting = 'D'; DisplayCurrent = '';  Wanted = '1'; Description = 'd4' }
                [pscustomobject]@{ Set = 'IIS';      Id = 'V-5'; Severity = 'CAT3'; State = 'NEEDS_ADMIN';    Setting = 'E'; DisplayCurrent = '';  Wanted = '1'; Description = 'd5' }
            )

            $sum = Get-HardeningComplianceSummary -Rows $rows -HostName 'SRV-01'
            $sum.Overall.Total | Should -Be 5
            $sum.Overall.Compliant | Should -Be 2
            $sum.Overall.NonCompliant | Should -Be 1
            $sum.Overall.NotApplicable | Should -Be 1
            $sum.Overall.NotReviewed | Should -Be 1
            $sum.Overall.ApplicableTotal | Should -Be 3
            $sum.Overall.CompliancePercent | Should -Be 66.7

            ($sum.BySeverity | Where-Object Severity -eq 'CAT1').CompliancePercent | Should -Be 50.0
            ($sum.BySeverity | Where-Object Severity -eq 'CAT2').CompliancePercent | Should -Be 100.0
            ($sum.BySet | Where-Object Set -eq 'Firewall').CompliancePercent | Should -Be 100.0
            ($sum.ByMachine | Where-Object Machine -eq 'SRV-01').Cat1Open | Should -Be 1
        }
    }

    Context 'STIG Viewer .cklb checklist generation' {
        It 'groups rules by Set, skips BASELINE-* summary rows, and appends needs-review rows as not_reviewed without duplicating automated IDs' {
            $rows = @(
                [pscustomobject]@{ Set = 'OS';   Id = 'V-100'; StigId = 'WN11-01'; Severity = 'CAT1'; State = 'OK';             Setting = 'HKLM\A'; DisplayCurrent = '1'; Wanted = '1'; Description = 'Rule 100' }
                [pscustomobject]@{ Set = 'OS';   Id = 'V-101'; StigId = 'WN11-02'; Severity = 'CAT2'; State = 'DIFF';           Setting = 'HKLM\B'; DisplayCurrent = '';  Wanted = '1'; Description = 'Rule 101' }
                [pscustomobject]@{ Set = 'Edge'; Id = 'BASELINE-Edge'; Severity = ''; State = 'NOT_APPLICABLE'; Setting = 'Edge'; DisplayCurrent = ''; Wanted = ''; Description = 'Not installed' }
            )
            $nr = @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-101'; Severity = 'CAT2'; StigId = 'WN11-02'; Title = 'Duplicate'; Reason = 'should be skipped' }
                [pscustomobject]@{ Set = 'OS'; Id = 'V-102'; Severity = 'CAT3'; StigId = 'WN11-03'; Title = 'Manual check'; Reason = 'has an NA/conditional clause' }
            )

            $cklb = ConvertTo-StigChecklistDocument -Rows $rows -NeedsReviewRows $nr -TargetOS 'Windows11' -HostName 'PC-01'
            $cklb.cklb_version | Should -Be '1.0'
            $cklb.target_data.host_name | Should -Be 'PC-01'
            $cklb.stigs.Count | Should -Be 1
            $osStig = $cklb.stigs[0]
            $osStig.size | Should -Be 3
            ($osStig.rules | Where-Object { $_.group_id -eq 'V-100' }).status | Should -Be 'not_a_finding'
            ($osStig.rules | Where-Object { $_.group_id -eq 'V-101' }).status | Should -Be 'open'
            ($osStig.rules | Where-Object { $_.group_id -eq 'V-102' }).status | Should -Be 'not_reviewed'
            ($osStig.rules | Where-Object { $_.group_id -eq 'V-102' }).finding_details | Should -Match 'NA/conditional clause'
        }
    }

    Context 'Bilingual HTML report and XSS escaping' {
        It 'renders EN and BG reports and HTML-escapes untrusted characters' {
            $rows = @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'DIFF'; Setting = 'HKLM\Key<script>alert(1)</script>'; DisplayCurrent = '<a>'; Wanted = '1'; Description = 'Desc & "quote"' }
            )
            $doc = ConvertTo-HardeningReportDocument -Rows $rows -TargetOS 'Windows11' -ProfileName 'Recommended' -HostName 'PC-01'

            $htmlEn = ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language en
            $htmlEn | Should -Match 'Windows Hardening Compliance Report'
            $htmlEn | Should -Not -Match '<script>alert\(1\)</script>'
            $htmlEn | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'
            $htmlEn | Should -Match 'Desc &amp; &quot;quote&quot;'

            $htmlBg = ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language bg
            $htmlBg | Should -Match 'Отчет за съответствие'
            $htmlBg | Should -Match 'Съответствие по критичност'
        }
    }

    Context 'Multi-machine rollup and top failing rules' {
        It 'merges multiple machine reports and ranks the most frequently failing rules first' {
            $r1 = ConvertTo-HardeningReportDocument -HostName 'SRV-01' -Rows @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'DIFF'; Setting = 'S1'; DisplayCurrent = '0'; Wanted = '1'; Description = 'Common fail' }
                [pscustomobject]@{ Set = 'OS'; Id = 'V-2'; Severity = 'CAT2'; State = 'OK';   Setting = 'S2'; DisplayCurrent = '1'; Wanted = '1'; Description = 'Passes on 1' }
            )
            $r2 = ConvertTo-HardeningReportDocument -HostName 'SRV-02' -Rows @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'DIFF'; Setting = 'S1'; DisplayCurrent = '0'; Wanted = '1'; Description = 'Common fail' }
                [pscustomobject]@{ Set = 'OS'; Id = 'V-2'; Severity = 'CAT2'; State = 'DIFF'; Setting = 'S2'; DisplayCurrent = '0'; Wanted = '1'; Description = 'Passes on 1' }
            )
            $r3 = ConvertTo-HardeningReportDocument -HostName 'SRV-03' -Rows @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'DIFF'; Setting = 'S1'; DisplayCurrent = '0'; Wanted = '1'; Description = 'Common fail' }
                [pscustomobject]@{ Set = 'OS'; Id = 'V-2'; Severity = 'CAT2'; State = 'OK';   Setting = 'S2'; DisplayCurrent = '1'; Wanted = '1'; Description = 'Passes on 1' }
            )

            $merged = Merge-HardeningMachineReport -Reports @($r1, $r2, $r3) -Language en
            $merged.ReportType | Should -Be 'MultiMachine'
            $merged.Summary.ByMachine.Count | Should -Be 3
            $merged.TopFailingRules.Count | Should -Be 2
            $merged.TopFailingRules[0].Id | Should -Be 'V-1'
            $merged.TopFailingRules[0].FailCount | Should -Be 3
            $merged.TopFailingRules[0].FailPercent | Should -Be 100.0
            $merged.TopFailingRules[1].Id | Should -Be 'V-2'
            $merged.TopFailingRules[1].FailCount | Should -Be 1

            $html = ConvertTo-HardeningHtmlReport -ReportDocument $merged -Language en
            $html | Should -Match 'Most Frequently Failing Rules'
            $html | Should -Match 'SRV-01'
            $html | Should -Match 'SRV-03'
        }

        It 'exports Json, Html, and Cklb files to disk and merges saved JSON files cleanly' {
            $tmp = Join-Path ([IO.Path]::GetTempPath()) ("rep-test-{0}" -f [guid]::NewGuid())
            New-Item -ItemType Directory -Path $tmp -Force | Out-Null
            try {
                $scriptPath = Join-Path $script:repoRoot 'Microsoft\Common\Export-HardeningReport.ps1'
                $out1 = Join-Path $tmp 'm1'
                $out2 = Join-Path $tmp 'm2'
                $outRollup = Join-Path $tmp 'rollup'

                $rows1 = @([pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'DIFF'; Setting = 'A'; DisplayCurrent = '0'; Wanted = '1'; Description = 'Test' })
                $rows2 = @([pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'OK';   Setting = 'A'; DisplayCurrent = '1'; Wanted = '1'; Description = 'Test' })

                & $scriptPath -Rows $rows1 -OutDir $out1 -HostName 'M1' -TargetOS 'Windows11' -Language en 6>$null
                & $scriptPath -Rows $rows2 -OutDir $out2 -HostName 'M2' -TargetOS 'Windows11' -Language bg 6>$null

                Test-Path (Join-Path $out1 'hardening-report.json') | Should -BeTrue
                Test-Path (Join-Path $out1 'hardening-report.html') | Should -BeTrue
                Test-Path (Join-Path $out1 'M1-Windows11.cklb')     | Should -BeTrue

                & $scriptPath -MergeReports @((Join-Path $out1 'hardening-report.json'), (Join-Path $out2 'hardening-report.json')) -OutDir $outRollup -Format Html, Json -Language bg 6>$null
                Test-Path (Join-Path $outRollup 'rollup-report.json') | Should -BeTrue
                Test-Path (Join-Path $outRollup 'rollup-report.html') | Should -BeTrue

                $roll = Get-Content (Join-Path $outRollup 'rollup-report.json') -Raw | ConvertFrom-Json
                $roll.Summary.Overall.CompliancePercent | Should -Be 50.0
                $roll.TopFailingRules[0].Id | Should -Be 'V-1'
                $roll.TopFailingRules[0].FailCount | Should -Be 1
            } finally {
                Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
