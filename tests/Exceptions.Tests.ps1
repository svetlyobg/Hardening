#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-HardeningProfile.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Export-HardeningReport.ps1')
}

Describe 'Rule waivers / exceptions support' {

    Context 'Resolve-HardeningExceptionFile' {
        It 'returns null when default exceptions.csv does not exist' {
            $dir = Join-Path $TestDrive 'no-default'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Resolve-HardeningExceptionFile -DefaultDir $dir | Should -BeNullOrEmpty
        }

        It 'returns default exceptions.csv when it exists in DefaultDir' {
            $dir = Join-Path $TestDrive 'with-default'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $def = Join-Path $dir 'exceptions.csv'
            Set-Content -LiteralPath $def -Value "Id,Reason,Expires" -Encoding UTF8
            (Resolve-HardeningExceptionFile -DefaultDir $dir) | Should -Be (Resolve-Path -LiteralPath $def).Path
        }

        It 'throws when an explicit -ExceptionFile does not exist' {
            $missing = Join-Path $TestDrive 'does-not-exist.csv'
            { Resolve-HardeningExceptionFile -ExceptionFile $missing } | Should -Throw '*not found*'
        }
    }

    Context 'Import-HardeningException' {
        It 'imports valid rows and ignores comment lines' {
            $csv = Join-Path $TestDrive 'valid.csv'
            @(
                'Id,Reason,Expires'
                '# V-000000,Commented example row,2027-01-01'
                'V-253370,Legacy scanner needs SMBv1 until migration (CHG-1234),2027-03-31'
                'IIS-SITE-008,"Vendor app requires this value; risk accepted by CISO",2027-01-15'
            ) | Set-Content -LiteralPath $csv -Encoding UTF8

            $res = @(Import-HardeningException -Path $csv)
            $res.Count | Should -Be 2
            $res[0].Id | Should -Be 'V-253370'
            $res[0].Reason | Should -Be 'Legacy scanner needs SMBv1 until migration (CHG-1234)'
            $res[0].Expires | Should -Be ([datetime]::new(2027, 3, 31))
            $res[1].Id | Should -Be 'IIS-SITE-008'
            $res[1].Expires | Should -Be ([datetime]::new(2027, 1, 15))
        }

        It 'warns and skips rows with empty Reason, bad dates, or duplicate Id (first row wins)' {
            $csv = Join-Path $TestDrive 'malformed.csv'
            @(
                'Id,Reason,Expires'
                'V-100,Valid first reason,2027-06-01'
                'V-101,,2027-06-01'
                'V-102,Bad month,2027-13-01'
                'V-103,Non-ISO date,31/12/2027'
                'v-100,Duplicate id should be ignored,2028-01-01'
                ',Missing id,2027-06-01'
            ) | Set-Content -LiteralPath $csv -Encoding UTF8

            $warnings = @()
            $res = @(Import-HardeningException -Path $csv -WarningVariable warnings -WarningAction SilentlyContinue)
            $res.Count | Should -Be 1
            $res[0].Id | Should -Be 'V-100'
            $res[0].Reason | Should -Be 'Valid first reason'
            @($warnings).Count | Should -Be 5
        }

        It 'throws when a required column is missing' {
            $csv = Join-Path $TestDrive 'missing-col.csv'
            @(
                'Id,Reason'
                'V-100,No expires column'
            ) | Set-Content -LiteralPath $csv -Encoding UTF8

            { Import-HardeningException -Path $csv } | Should -Throw '*Expires*'
        }

        It 'returns an empty array for an empty file or header-only file' {
            $emptyFile = Join-Path $TestDrive 'empty.csv'
            Set-Content -LiteralPath $emptyFile -Value '' -Encoding UTF8
            @(Import-HardeningException -Path $emptyFile).Count | Should -Be 0

            $hdrOnly = Join-Path $TestDrive 'header-only.csv'
            Set-Content -LiteralPath $hdrOnly -Value 'Id,Reason,Expires' -Encoding UTF8
            @(Import-HardeningException -Path $hdrOnly).Count | Should -Be 0
        }
    }

    Context 'Resolve-RuleException and Get-ExpiredRuleException' {
        BeforeAll {
            $script:now = [datetime]::new(2026, 12, 16, 15, 30, 0)
            $script:exceptions = @(
                [pscustomobject]@{ Id = 'V-253370'; Reason = 'Active by StigId'; Expires = [datetime]::new(2027, 3, 31) }
                [pscustomobject]@{ Id = 'V-253455-2'; Reason = 'Boundary today'; Expires = [datetime]::new(2026, 12, 16) }
                [pscustomobject]@{ Id = 'V-253999'; Reason = 'Expired yesterday'; Expires = [datetime]::new(2026, 12, 15) }
                [pscustomobject]@{ Id = 'IIS-SITE-008'; Reason = 'Modular waiver'; Expires = [datetime]::new(2027, 1, 10) }
            )
        }

        It 'matches an active waiver by Id' {
            $rule = [pscustomobject]@{ Id = 'IIS-SITE-008'; StigId = '' }
            $m = Resolve-RuleException -Rule $rule -Exceptions $script:exceptions -Now $script:now
            $m | Should -Not -BeNullOrEmpty
            $m.Reason | Should -Be 'Modular waiver'
        }

        It 'returns null for an expired waiver (yesterday)' {
            $rule = [pscustomobject]@{ Id = 'V-253999'; StigId = 'WN11-00-999999' }
            Resolve-RuleException -Rule $rule -Exceptions $script:exceptions -Now $script:now | Should -BeNullOrEmpty
        }

        It 'treats expiry == today as still active (through end of day)' {
            $rule = [pscustomobject]@{ Id = 'V-253455-2'; StigId = 'V-253455' }
            $m = Resolve-RuleException -Rule $rule -Exceptions $script:exceptions -Now $script:now
            $m | Should -Not -BeNullOrEmpty
            $m.Reason | Should -Be 'Boundary today'
        }

        It 'matches a split rule by StigId' {
            $rule = [pscustomobject]@{ Id = 'V-253370-1'; StigId = 'V-253370' }
            $m = Resolve-RuleException -Rule $rule -Exceptions $script:exceptions -Now $script:now
            $m | Should -Not -BeNullOrEmpty
            $m.Reason | Should -Be 'Active by StigId'
        }

        It 'matches case-insensitively' {
            $rule = [pscustomobject]@{ Id = 'iis-site-008' }
            $m = Resolve-RuleException -Rule $rule -Exceptions $script:exceptions -Now $script:now
            $m | Should -Not -BeNullOrEmpty
            $m.Id | Should -Be 'IIS-SITE-008'
        }

        It 'returns null when no waiver matches' {
            $rule = [pscustomobject]@{ Id = 'V-111111'; StigId = 'WN11-00-000001' }
            Resolve-RuleException -Rule $rule -Exceptions $script:exceptions -Now $script:now | Should -BeNullOrEmpty
        }

        It 'Get-ExpiredRuleException returns only expired waivers' {
            $expired = @(Get-ExpiredRuleException -Exceptions $script:exceptions -Now $script:now)
            $expired.Count | Should -Be 1
            $expired[0].Id | Should -Be 'V-253999'
        }
    }

    Context 'Engine-level state resolution (Resolve-RuleExceptionState)' {
        BeforeAll {
            $script:waiver = [pscustomobject]@{
                Id      = 'V-253370'
                Reason  = 'Legacy scanner needs SMBv1'
                Expires = [datetime]::new(2027, 3, 31)
            }
        }

        It 'turns DIFF with active waiver into EXCEPTION, skips Apply, and formats reason (EN and BG)' {
            $en = Resolve-RuleExceptionState -State 'DIFF' -Exception $script:waiver -Language en
            $en.State | Should -Be 'EXCEPTION'
            $en.SkipApply | Should -BeTrue
            $en.Reason | Should -Be 'Legacy scanner needs SMBv1 (expires 2027-03-31)'

            $bg = Resolve-RuleExceptionState -State 'DIFF' -Exception $script:waiver -Language bg
            $bg.State | Should -Be 'EXCEPTION'
            $bg.SkipApply | Should -BeTrue
            $bg.Reason | Should -Be 'Legacy scanner needs SMBv1 (изтича 2027-03-31)'
        }

        It 'keeps OK as OK and NOT_APPLICABLE as NOT_APPLICABLE even when waived' {
            $okRes = Resolve-RuleExceptionState -State 'OK' -Exception $script:waiver
            $okRes.State | Should -Be 'OK'
            $okRes.SkipApply | Should -BeTrue

            $naRes = Resolve-RuleExceptionState -State 'NOT_APPLICABLE' -Exception $script:waiver
            $naRes.State | Should -Be 'NOT_APPLICABLE'
            $naRes.SkipApply | Should -BeTrue
        }

        It 'leaves DIFF unchanged and allows Apply when there is no waiver' {
            $res = Resolve-RuleExceptionState -State 'DIFF' -Exception $null
            $res.State | Should -Be 'DIFF'
            $res.SkipApply | Should -BeFalse
            $res.Reason | Should -Be ''
        }
    }

    Context 'Reporting for EXCEPTION state' {
        It 'maps EXCEPTION to open in CKLB and records reason/expiry in comments and finding_details' {
            ConvertTo-CklbStatus -State 'EXCEPTION' | Should -Be 'open'

            $rows = @(
                [pscustomobject]@{
                    Set            = 'OS'
                    Id             = 'V-253370'
                    StigId         = 'WN11-CC-000001'
                    Severity       = 'CAT1'
                    State          = 'EXCEPTION'
                    Setting        = 'HKLM\Test\Val'
                    DisplayCurrent = '0'
                    Wanted         = '1'
                    Reason         = 'Legacy scanner (expires 2027-03-31)'
                    Description    = 'Test rule'
                }
            )
            $cklb = ConvertTo-StigChecklistDocument -Rows $rows -TargetOS 'Windows11' -HostName 'PC-01'
            $rule = $cklb.stigs[0].rules[0]
            $rule.status | Should -Be 'open'
            $rule.comments | Should -Match 'Legacy scanner \(expires 2027-03-31\)'
            $rule.finding_details | Should -Match 'Legacy scanner \(expires 2027-03-31\)'
        }

        It 'counts Excepted separately, excludes it from CAT open and compliant counts, and excludes it from TopFailingRules' {
            $rows = @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'OK';        Setting = 'A'; DisplayCurrent = '1'; Wanted = '1'; Description = 'd1' }
                [pscustomobject]@{ Set = 'OS'; Id = 'V-2'; Severity = 'CAT1'; State = 'DIFF';      Setting = 'B'; DisplayCurrent = '0'; Wanted = '1'; Description = 'd2' }
                [pscustomobject]@{ Set = 'OS'; Id = 'V-3'; Severity = 'CAT1'; State = 'EXCEPTION'; Setting = 'C'; DisplayCurrent = '0'; Wanted = '1'; Reason = 'Waived (expires 2027-03-31)'; Description = 'd3' }
                [pscustomobject]@{ Set = 'OS'; Id = 'V-4'; Severity = 'CAT2'; State = 'EXCEPTION'; Setting = 'D'; DisplayCurrent = '0'; Wanted = '1'; Reason = 'Waived 2 (expires 2027-03-31)'; Description = 'd4' }
            )

            $sum = Get-HardeningComplianceSummary -Rows $rows -HostName 'SRV-01'
            $sum.Overall.Total | Should -Be 4
            $sum.Overall.Compliant | Should -Be 1
            $sum.Overall.NonCompliant | Should -Be 1
            $sum.Overall.Excepted | Should -Be 2
            $sum.Overall.NotReviewed | Should -Be 0
            $sum.Overall.ApplicableTotal | Should -Be 2
            $sum.Overall.CompliancePercent | Should -Be 50.0

            $m = $sum.ByMachine | Where-Object Machine -eq 'SRV-01'
            $m.Excepted | Should -Be 2
            $m.Cat1Open | Should -Be 1
            $m.Cat2Open | Should -Be 0

            $doc = ConvertTo-HardeningReportDocument -Rows $rows -TargetOS 'Windows11' -HostName 'SRV-01'
            $merged = Merge-HardeningMachineReport -Reports @($doc) -Language en
            @($merged.TopFailingRules | ForEach-Object { $_.Id }) | Should -Not -Contain 'V-3'
            @($merged.TopFailingRules | ForEach-Object { $_.Id }) | Should -Not -Contain 'V-4'
            @($merged.TopFailingRules | ForEach-Object { $_.Id }) | Should -Contain 'V-2'
        }

        It 'renders st-EXCEPTION styling and bilingual labels in HTML' {
            $rows = @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-3'; Severity = 'CAT1'; State = 'EXCEPTION'; Setting = 'C'; DisplayCurrent = '0'; Wanted = '1'; Reason = 'Waived (expires 2027-03-31)'; Description = 'd3' }
            )
            $doc = ConvertTo-HardeningReportDocument -Rows $rows -TargetOS 'Windows11' -HostName 'PC-01'

            $htmlEn = ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language en
            $htmlEn | Should -Match 'st-EXCEPTION'
            $htmlEn | Should -Match '<option value="EXCEPTION">'
            $htmlEn | Should -Match 'Excepted'

            $htmlBg = ConvertTo-HardeningHtmlReport -ReportDocument $doc -Language bg
            $htmlBg | Should -Match 'st-EXCEPTION'
            $htmlBg | Should -Match 'ИЗКЛЮЧЕНИЕ'
            $htmlBg | Should -Match 'Изключения'
        }
    }
}
