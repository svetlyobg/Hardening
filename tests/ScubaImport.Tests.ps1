BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:ScubaScript = Join-Path $script:RepoRoot 'Microsoft\M365\Import-ScubaResults.ps1'
    $script:FixturePath = Join-Path $script:RepoRoot 'tests\fixtures\scuba\ScubaResults-sample.json'
    . $script:ScubaScript
}

Describe 'ScubaGear 2.0 Results Importer (Import-ScubaResults.ps1)' {
    Context 'File encoding and dot-source safety' {
        It 'saves Import-ScubaResults.ps1 as UTF-8 with BOM (contains Cyrillic)' {
            $bytes = [System.IO.File]::ReadAllBytes($script:ScubaScript)
            $bytes.Length | Should -BeGreaterThan 3
            $bytes[0] | Should -Be 0xEF
            $bytes[1] | Should -Be 0xBB
            $bytes[2] | Should -Be 0xBF
        }
    }

    Context 'ConvertFrom-ScubaHtml' {
        It 'removes policy-indicators div block before stripping remaining tags' {
            $html = "Legacy authentication SHALL be blocked.<div class='policy-indicators'><a href='https://example.invalid'>Automated Check</a></div>"
            ConvertFrom-ScubaHtml -Text $html | Should -Be 'Legacy authentication SHALL be blocked.'
        }

        It 'removes policy-indicators div with double quotes and multiline content' {
            $html = "Require phishing-resistant MFA.<div class=`"policy-indicators`">`n<span>Manual</span>`n</div>"
            ConvertFrom-ScubaHtml -Text $html | Should -Be 'Require phishing-resistant MFA.'
        }

        It 'turns <br> tags into a single space, strips tags, decodes HTML entities, and trims' {
            $html = "  DKIM SHOULD be enabled &amp; monitored.<br>Line 2<br/>Line 3 <a href='#caps'>View &lt;all&gt;</a>  "
            ConvertFrom-ScubaHtml -Text $html | Should -Be 'DKIM SHOULD be enabled & monitored. Line 2 Line 3 View <all>'
        }

        It 'returns empty string for null or empty input' {
            ConvertFrom-ScubaHtml -Text $null | Should -Be ''
            ConvertFrom-ScubaHtml -Text '' | Should -Be ''
        }
    }

    Context 'Get-ScubaRowState' {
        It 'maps every known ScubaGear Result value accurately' {
            Get-ScubaRowState -Result 'Pass' | Should -Be 'OK'
            Get-ScubaRowState -Result 'Fail' | Should -Be 'DIFF'
            Get-ScubaRowState -Result 'Warning' | Should -Be 'DIFF'
            Get-ScubaRowState -Result 'N/A' | Should -Be 'MANUAL_REVIEW'
            Get-ScubaRowState -Result 'Omitted' | Should -Be 'EXCEPTION'
            Get-ScubaRowState -Result 'Incorrect result' | Should -Be 'MANUAL_REVIEW'
            Get-ScubaRowState -Result 'Error' | Should -Be 'MANUAL_REVIEW'
            Get-ScubaRowState -Result 'Error - Test results missing' | Should -Be 'MANUAL_REVIEW'
            Get-ScubaRowState -Result '-' | Should -BeNullOrEmpty
        }

        It 'maps unknown Result to MANUAL_REVIEW and emits a warning in EN and BG' {
            $warnEn = $null
            $stateEn = Get-ScubaRowState -Result 'UnexpectedStatus' -Language en -WarningVariable warnEn -WarningAction SilentlyContinue
            $stateEn | Should -Be 'MANUAL_REVIEW'
            @($warnEn).Count | Should -BeGreaterThan 0
            "$($warnEn[0])" | Should -Match 'UnexpectedStatus'

            $warnBg = $null
            $stateBg = Get-ScubaRowState -Result 'UnexpectedStatus' -Language bg -WarningVariable warnBg -WarningAction SilentlyContinue
            $stateBg | Should -Be 'MANUAL_REVIEW'
            @($warnBg).Count | Should -BeGreaterThan 0
            "$($warnBg[0])" | Should -Match 'UnexpectedStatus'
        }
    }

    Context 'Get-ScubaRowSeverity' {
        It 'maps Shall* to CAT2, Should* to CAT3, and anything else to CAT2' {
            Get-ScubaRowSeverity -Criticality 'Shall' | Should -Be 'CAT2'
            Get-ScubaRowSeverity -Criticality 'Shall/Not-Implemented' | Should -Be 'CAT2'
            Get-ScubaRowSeverity -Criticality 'Should' | Should -Be 'CAT3'
            Get-ScubaRowSeverity -Criticality 'Should/Not-Implemented' | Should -Be 'CAT3'
            Get-ScubaRowSeverity -Criticality '-' | Should -Be 'CAT2'
            Get-ScubaRowSeverity -Criticality '' | Should -Be 'CAT2'
            Get-ScubaRowSeverity -Criticality $null | Should -Be 'CAT2'
            Get-ScubaRowSeverity -Criticality 'Custom' | Should -Be 'CAT2'
        }
    }

    Context 'Sample fixture conversion' {
        It 'produces 8 rows with expected state and severity counts and skips deleted controls' {
            $doc = Read-ScubaResultsFile -Path $script:FixturePath
            $rows = @(ConvertTo-ScubaReportRow -Document $doc)

            $rows.Count | Should -Be 8
            @($rows | Where-Object { $_.Id -eq 'MS.EXO.5.1v1' }).Count | Should -Be 0

            @($rows | Where-Object { $_.State -eq 'OK' }).Count | Should -Be 1
            @($rows | Where-Object { $_.State -eq 'DIFF' }).Count | Should -Be 2
            @($rows | Where-Object { $_.State -eq 'MANUAL_REVIEW' }).Count | Should -Be 4
            @($rows | Where-Object { $_.State -eq 'EXCEPTION' }).Count | Should -Be 1

            @($rows | Where-Object { $_.Severity -eq 'CAT2' }).Count | Should -Be 5
            @($rows | Where-Object { $_.Severity -eq 'CAT3' }).Count | Should -Be 3
        }

        It 'populates all row properties, cleans HTML, and formats Comments + ResolutionDate' {
            $doc = Read-ScubaResultsFile -Path $script:FixturePath
            $rows = @(ConvertTo-ScubaReportRow -Document $doc)

            $r1 = @($rows | Where-Object { $_.Id -eq 'MS.AAD.1.1v1' })[0]
            $r1.Machine | Should -Be 'contoso.onmicrosoft.com'
            $r1.Set | Should -Be 'SCuBA-AAD'
            $r1.Engine | Should -Be 'ScubaGear'
            $r1.Type | Should -Be 'ScubaGear'
            $r1.StigId | Should -Be ''
            $r1.Severity | Should -Be 'CAT2'
            $r1.State | Should -Be 'DIFF'
            $r1.Setting | Should -Be 'Legacy Authentication'
            $r1.Current | Should -Be '0 policy(s) found. View all CA policies.'
            $r1.Wanted | Should -Be 'Shall'
            $r1.Description | Should -Be 'Legacy authentication SHALL be blocked.'
            $r1.Reason | Should -Be 'Fail'
            $r1.Comments | Should -Be ''

            $r3 = @($rows | Where-Object { $_.Id -eq 'MS.AAD.3.7v1' })[0]
            $r3.State | Should -Be 'DIFF'
            $r3.Severity | Should -Be 'CAT3'
            $r3.Reason | Should -Be 'Warning'
            $r3.Comments | Should -Match 'Planned for Q2'
            $r3.Comments | Should -Match '2026-06-30'

            $rExo1 = @($rows | Where-Object { $_.Id -eq 'MS.EXO.1.1v2' })[0]
            $rExo1.Set | Should -Be 'SCuBA-EXO'
            $rExo1.State | Should -Be 'EXCEPTION'
            $rExo1.Comments | Should -Be 'Accepted risk'

            $rExo3 = @($rows | Where-Object { $_.Id -eq 'MS.EXO.3.1v1' })[0]
            $rExo3.Description | Should -Be 'DKIM SHOULD be enabled & monitored.'
        }

        It 'falls back to MetaData.TenantId when MetaData.DomainName is empty' {
            $doc = [pscustomobject]@{
                MetaData = [pscustomobject]@{
                    TenantId   = '22222222-2222-2222-2222-222222222222'
                    DomainName = ''
                }
                Results = [pscustomobject]@{
                    Teams = @(
                        [pscustomobject]@{
                            GroupName   = 'Meeting Policies'
                            GroupNumber = '1'
                            Controls    = @(
                                [pscustomobject]@{
                                    'Control ID'   = 'MS.TEAMS.1.1v1'
                                    Requirement    = 'Anonymous users SHALL not start meetings.'
                                    Result         = 'Pass'
                                    Criticality    = 'Shall'
                                    Details        = 'Requirement met'
                                    Comments       = @()
                                    ResolutionDate = $null
                                }
                            )
                        }
                    )
                }
            }
            $rows = @(ConvertTo-ScubaReportRow -Document $doc)
            $rows.Count | Should -Be 1
            $rows[0].Machine | Should -Be '22222222-2222-2222-2222-222222222222'
            $rows[0].Set | Should -Be 'SCuBA-Teams'
        }
    }

    Context 'UTF-8 BOM handling and PowerShell 5.1 single-object safety' {
        It 'reads input both with and without a UTF-8 BOM identically' {
            $rawJson = [System.IO.File]::ReadAllText($script:FixturePath, [System.Text.UTF8Encoding]::new($false))
            $withBomPath = Join-Path $TestDrive 'scuba-with-bom.json'
            $noBomPath = Join-Path $TestDrive 'scuba-no-bom.json'

            [System.IO.File]::WriteAllText($withBomPath, $rawJson, [System.Text.UTF8Encoding]::new($true))
            [System.IO.File]::WriteAllText($noBomPath, $rawJson, [System.Text.UTF8Encoding]::new($false))

            $bomBytes = [System.IO.File]::ReadAllBytes($withBomPath)
            $bomBytes[0] | Should -Be 0xEF
            $bomBytes[1] | Should -Be 0xBB
            $bomBytes[2] | Should -Be 0xBF

            $rowsBom = @(ConvertTo-ScubaReportRow -Document (Read-ScubaResultsFile -Path $withBomPath))
            $rowsNoBom = @(ConvertTo-ScubaReportRow -Document (Read-ScubaResultsFile -Path $noBomPath))

            $rowsBom.Count | Should -Be 8
            $rowsNoBom.Count | Should -Be 8
            $rowsBom[0].Id | Should -Be $rowsNoBom[0].Id
        }

        It 'handles a file with a single product, single group, and single control' {
            $singleJson = @'
{
  "MetaData": {
    "TenantId": "33333333-3333-3333-3333-333333333333",
    "DomainName": "single.onmicrosoft.com",
    "Tool": "ScubaGear",
    "ToolVersion": "2.0.0"
  },
  "Results": {
    "SharePoint": [
      {
        "GroupName": "External Sharing",
        "GroupNumber": "1",
        "Controls": [
          {
            "Control ID": "MS.SHAREPOINT.1.1v1",
            "Requirement": "External sharing SHALL be limited.",
            "Result": "Pass",
            "Criticality": "Shall",
            "Details": "Requirement met",
            "Comments": ["Verified"],
            "ResolutionDate": null
          }
        ]
      }
    ]
  }
}
'@
            $singlePath = Join-Path $TestDrive 'scuba-single.json'
            [System.IO.File]::WriteAllText($singlePath, $singleJson, [System.Text.UTF8Encoding]::new($false))

            $rows = @(& $script:ScubaScript -Path $singlePath -PassThru)
            $rows.Count | Should -Be 1
            $rows[0].Set | Should -Be 'SCuBA-SharePoint'
            $rows[0].Id | Should -Be 'MS.SHAREPOINT.1.1v1'
            $rows[0].State | Should -Be 'OK'
            $rows[0].Comments | Should -Be 'Verified'
        }
    }

    Context 'Error handling in EN and BG' {
        It 'throws clear errors for missing file in EN and BG' {
            $missing = Join-Path $TestDrive 'does-not-exist.json'
            { Read-ScubaResultsFile -Path $missing -Language en } | Should -Throw '*not found*'
            { Read-ScubaResultsFile -Path $missing -Language bg } | Should -Throw '*не е намерен*'
        }

        It 'throws clear errors for invalid JSON in EN and BG' {
            $badJson = Join-Path $TestDrive 'invalid.json'
            [System.IO.File]::WriteAllText($badJson, '{not valid json', [System.Text.UTF8Encoding]::new($false))
            { Read-ScubaResultsFile -Path $badJson -Language en } | Should -Throw '*Invalid JSON*'
            { Read-ScubaResultsFile -Path $badJson -Language bg } | Should -Throw '*Невалиден JSON*'
        }

        It 'throws clear errors for JSON missing the Results section in EN and BG' {
            $noResults = Join-Path $TestDrive 'no-results.json'
            [System.IO.File]::WriteAllText($noResults, '{"MetaData":{"TenantId":"0000"}}', [System.Text.UTF8Encoding]::new($false))
            { Read-ScubaResultsFile -Path $noResults -Language en } | Should -Throw '*Results*'
            { Read-ScubaResultsFile -Path $noResults -Language bg } | Should -Throw '*Results*'
        }

        It 'throws clear errors when script is invoked without -Path in EN and BG' {
            { & $script:ScubaScript -Language en } | Should -Throw '*-Path*'
            { & $script:ScubaScript -Language bg } | Should -Throw '*-Path*'
        }
    }

    Context 'Raw section exclusion and end-to-end report export' {
        It 'never leaks Raw section data into rows or exported HTML, JSON, and .cklb reports' {
            $marker = 'SECRET-RAW-TENANT-MARKER-9F4A2C'
            $rawObj = Get-Content -LiteralPath $script:FixturePath -Raw -Encoding UTF8 | ConvertFrom-Json
            $rawObj.Raw = [pscustomobject]@{
                tenant_details = [pscustomobject]@{
                    secret_user = "alice@$marker.example"
                    api_config  = $marker
                }
            }
            $copyPath = Join-Path $TestDrive 'scuba-with-raw.json'
            $rawObj | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $copyPath -Encoding UTF8

            $outDir = Join-Path $TestDrive 'reports-en'
            $rows = @(& $script:ScubaScript -Path $copyPath -ReportDir $outDir -ReportFormat Html, Json, Cklb -Language en -PassThru)

            $rows.Count | Should -Be 8
            ($rows | ConvertTo-Json -Depth 5) | Should -Not -Match $marker

            $htmlPath = Join-Path $outDir 'hardening-report.html'
            $jsonPath = Join-Path $outDir 'hardening-report.json'
            $cklbPath = Join-Path $outDir 'contoso.onmicrosoft.com-Microsoft365.cklb'

            Test-Path -LiteralPath $htmlPath | Should -BeTrue
            Test-Path -LiteralPath $jsonPath | Should -BeTrue
            Test-Path -LiteralPath $cklbPath | Should -BeTrue

            $htmlText = Get-Content -LiteralPath $htmlPath -Raw -Encoding UTF8
            $jsonText = Get-Content -LiteralPath $jsonPath -Raw -Encoding UTF8
            $cklbText = Get-Content -LiteralPath $cklbPath -Raw -Encoding UTF8

            $htmlText | Should -Not -Match $marker
            $jsonText | Should -Not -Match $marker
            $cklbText | Should -Not -Match $marker

            $jsonDoc = $jsonText | ConvertFrom-Json
            $jsonDoc.TargetOS | Should -Be 'Microsoft 365'
            $jsonDoc.Profile | Should -Be 'SCuBA-2.0.0'
            $jsonDoc.Mode | Should -Be 'Audit'
            $jsonDoc.ComputerName | Should -Be 'contoso.onmicrosoft.com'
            @($jsonDoc.Rows).Count | Should -Be 8

            $cklbDoc = $cklbText | ConvertFrom-Json
            @($cklbDoc.stigs).Count | Should -Be 2
            $rules = @($cklbDoc.stigs | ForEach-Object { @($_.rules) })
            $rules.Count | Should -Be 8
            @($rules | Where-Object { $_.status -eq 'not_a_finding' }).Count | Should -Be 1
            @($rules | Where-Object { $_.status -eq 'open' }).Count | Should -Be 3
            @($rules | Where-Object { $_.status -eq 'not_reviewed' }).Count | Should -Be 4
        }

        It 'exports reports cleanly in Bulgarian (-Language bg)' {
            $outDirBg = Join-Path $TestDrive 'reports-bg'
            $rows = @(& $script:ScubaScript -Path $script:FixturePath -ReportDir $outDirBg -ReportFormat Html, Json, Cklb -Language bg -PassThru)
            $rows.Count | Should -Be 8
            Test-Path -LiteralPath (Join-Path $outDirBg 'hardening-report.html') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $outDirBg 'hardening-report.json') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $outDirBg 'contoso.onmicrosoft.com-Microsoft365.cklb') | Should -BeTrue
        }
    }
}
