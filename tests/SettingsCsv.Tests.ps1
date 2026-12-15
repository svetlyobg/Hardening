#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeDiscovery {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $osDirs = @(
        (Join-Path $repoRoot 'Microsoft\Windows 10'),
        (Join-Path $repoRoot 'Microsoft\Windows 11'),
        (Join-Path $repoRoot 'Microsoft\Windows Server 2016'),
        (Join-Path $repoRoot 'Microsoft\Windows Server 2019'),
        (Join-Path $repoRoot 'Microsoft\Windows Server 2022'),
        (Join-Path $repoRoot 'Microsoft\Windows Server 2025')
    )

    $allCsvCases = @()
    $registryCsvCases = @()
    $policyCsvCases = @()
    $modularCsvCases = @()
    $osFolderCases = @()
    $baselineCases = @()

    foreach ($dir in $osDirs) {
        $osName = Split-Path -Leaf $dir
        $osFolderCases += @{ OsName = $osName; Dir = $dir }
        foreach ($file in (Get-ChildItem -LiteralPath $dir -Filter '*-settings.csv' | Sort-Object Name)) {
            $entry = @{
                Label  = "$osName/$($file.Name)"
                OsName = $osName
                Path   = $file.FullName
                Name   = $file.Name
            }
            $allCsvCases += $entry
            if ($file.Name -eq 'policy-settings.csv') {
                $policyCsvCases += $entry
            } elseif ($file.Name -eq 'modular-settings.csv') {
                $modularCsvCases += $entry
            } else {
                $registryCsvCases += $entry
            }
        }
    }

    $baselinesRoot = Join-Path $repoRoot 'Microsoft\Baselines'
    if (Test-Path -LiteralPath $baselinesRoot) {
        foreach ($bDir in (Get-ChildItem -LiteralPath $baselinesRoot -Directory | Sort-Object Name)) {
            $bName = $bDir.Name
            $baselineCases += @{ BaselineName = $bName; Dir = $bDir.FullName; RepoRoot = $repoRoot }
            foreach ($file in (Get-ChildItem -LiteralPath $bDir.FullName -Filter '*-settings.csv' | Sort-Object Name)) {
                $entry = @{
                    Label  = "Baselines/$bName/$($file.Name)"
                    OsName = "Baseline-$bName"
                    Path   = $file.FullName
                    Name   = $file.Name
                }
                $allCsvCases += $entry
                if ($file.Name -eq 'modular-settings.csv') {
                    $modularCsvCases += $entry
                } else {
                    $registryCsvCases += $entry
                }
            }
        }
    }
}

Describe 'Settings CSV validation' {

    It 'discovers *-settings.csv files in both OS folders' {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'Microsoft\Windows 11') -Filter '*-settings.csv').Count | Should -BeGreaterThan 0
        @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'Microsoft\Windows Server 2025') -Filter '*-settings.csv').Count | Should -BeGreaterThan 0
    }

    Context 'Common rules (<Label>)' -ForEach $allCsvCases {
        BeforeAll {
            $script:rows = @(Import-Csv -LiteralPath $Path)
        }

        It 'is non-empty' {
            $script:rows.Count | Should -BeGreaterThan 0
        }

        It 'has non-empty unique Id values' {
            $emptyIds = @($script:rows | Where-Object { [string]::IsNullOrWhiteSpace($_.Id) })
            $emptyIds.Count | Should -Be 0

            $duplicates = @($script:rows | Group-Object Id | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
            $duplicates | Should -BeNullOrEmpty
        }

        It 'uses only allowed Severity values (CAT1, CAT2, CAT3)' {
            $allowed = @('CAT1', 'CAT2', 'CAT3')
            $invalid = @($script:rows | Where-Object { $_.Severity -notin $allowed } | ForEach-Object { "$($_.Id): '$($_.Severity)'" })
            $invalid | Should -BeNullOrEmpty
        }

        It 'uses only allowed Risk values (Low, Medium, High) when Risk column is present' {
            $allowedRisk = @('Low', 'Medium', 'High')
            $invalid = @($script:rows | Where-Object {
                $_.PSObject.Properties.Name -contains 'Risk' -and -not [string]::IsNullOrWhiteSpace("$($_.Risk)") -and "$($_.Risk)".Trim() -notin $allowedRisk
            } | ForEach-Object { "$($_.Id): '$($_.Risk)'" })
            $invalid | Should -BeNullOrEmpty
        }
    }

    Context 'Cross-CSV uniqueness (<OsName>)' -ForEach $osFolderCases {
        It 'has unique Id values across all *-settings.csv files in the OS folder' {
            $allRows = @(Get-ChildItem -LiteralPath $Dir -Filter '*-settings.csv' | ForEach-Object {
                $fn = $_.Name
                Import-Csv -LiteralPath $_.FullName | ForEach-Object { [pscustomobject]@{ Id = $_.Id; File = $fn } }
            })
            $dups = @($allRows | Group-Object Id | Where-Object { $_.Count -gt 1 } | ForEach-Object {
                "$($_.Name) ($((@($_.Group.File) -join ', ')))"
            })
            $dups | Should -BeNullOrEmpty
        }
    }

    Context 'Registry CSV rules (<Label>)' -ForEach $registryCsvCases {
        BeforeAll {
            $script:rows = @(Import-Csv -LiteralPath $Path)
            $script:columns = @($script:rows[0].PSObject.Properties.Name)
        }

        It 'contains all required registry columns' {
            $required = @('Id', 'Severity', 'Path', 'Name', 'Type', 'Value', 'Description')
            $missing = @($required | Where-Object { $_ -notin $script:columns })
            $missing | Should -BeNullOrEmpty
        }

        It 'uses only allowed registry Type values' {
            $allowedTypes = @('DWord', 'QWord', 'String', 'ExpandString', 'Binary', 'MultiString')
            $invalid = @($script:rows | Where-Object { $_.Type -notin $allowedTypes } | ForEach-Object { "$($_.Id): '$($_.Type)'" })
            $invalid | Should -BeNullOrEmpty
        }

        It 'has registry paths starting with HKLM\ or HKCU\' {
            $invalid = @($script:rows | Where-Object { $_.Path -notlike 'HKLM\*' -and $_.Path -notlike 'HKCU\*' } | ForEach-Object { "$($_.Id): '$($_.Path)'" })
            $invalid | Should -BeNullOrEmpty
        }

        It 'has non-empty registry value Name' {
            $invalid = @($script:rows | Where-Object { [string]::IsNullOrWhiteSpace($_.Name) } | ForEach-Object { $_.Id })
            $invalid | Should -BeNullOrEmpty
        }

        It 'has clean registry paths and names without parentheses, double spaces, trailing punctuation, or leading/trailing segment spaces' {
            $badPaths = @($script:rows | Where-Object {
                $p = "$($_.Path)"
                $hasBadChars = ($p -match '\(') -or ($p -match '\s{2,}') -or ($p -match '[.,;:!?]$')
                $segs = $p.Trim('\') -split '\\'
                $hasBadSeg = @($segs | Where-Object { [string]::IsNullOrEmpty($_) -or ($_ -ne $_.Trim()) }).Count -gt 0
                $hasBadChars -or $hasBadSeg
            } | ForEach-Object { "$($_.Id): '$($_.Path)'" })
            $badPaths | Should -BeNullOrEmpty

            $badNames = @($script:rows | Where-Object {
                $n = "$($_.Name)"
                ($n -match '\(') -or ($n -match '\s{2,}') -or ($n -ne $n.Trim())
            } | ForEach-Object { "$($_.Id): '$($_.Name)'" })
            $badNames | Should -BeNullOrEmpty
        }
    }

    Context 'Policy CSV rules (<Label>)' -ForEach $policyCsvCases {
        BeforeAll {
            $script:rows = @(Import-Csv -LiteralPath $Path)
            $script:columns = @($script:rows[0].PSObject.Properties.Name)
        }

        It 'contains all required policy columns' {
            $required = @('Type', 'Id', 'Severity', 'Role', 'Key', 'Op', 'Value', 'Description')
            $missing = @($required | Where-Object { $_ -notin $script:columns })
            $missing | Should -BeNullOrEmpty
        }

        It 'uses only allowed policy Type values (Audit, Account, Right)' {
            $allowedTypes = @('Audit', 'Account', 'Right')
            $invalid = @($script:rows | Where-Object { $_.Type -notin $allowedTypes } | ForEach-Object { "$($_.Id): '$($_.Type)'" })
            $invalid | Should -BeNullOrEmpty
        }

        It 'uses only allowed Op values for Account rows (eq, ge, le, le_nz, ge_or0)' {
            $allowedAccountOps = @('eq', 'ge', 'le', 'le_nz', 'ge_or0')
            $invalid = @($script:rows | Where-Object { $_.Type -eq 'Account' -and $_.Op -notin $allowedAccountOps } | ForEach-Object { "$($_.Id): '$($_.Op)'" })
            $invalid | Should -BeNullOrEmpty
        }

        It 'uses allowed Op and Value for Audit rows' {
            $allowedAuditVals = @('Success', 'Failure', 'Success and Failure')
            $badOp = @($script:rows | Where-Object { $_.Type -eq 'Audit' -and $_.Op -ne 'include' } | ForEach-Object { "$($_.Id): '$($_.Op)'" })
            $badVal = @($script:rows | Where-Object { $_.Type -eq 'Audit' -and $_.Value -notin $allowedAuditVals } | ForEach-Object { "$($_.Id): '$($_.Value)'" })
            $badOp | Should -BeNullOrEmpty
            $badVal | Should -BeNullOrEmpty
        }

        It 'uses exact Op for Right rows' {
            $badOp = @($script:rows | Where-Object { $_.Type -eq 'Right' -and $_.Op -ne 'exact' } | ForEach-Object { "$($_.Id): '$($_.Op)'" })
            $badOp | Should -BeNullOrEmpty
        }

        It 'uses only allowed Role values (All, MS, DC, or empty)' {
            $allowedRoles = @('All', 'MS', 'DC', '')
            $invalid = @($script:rows | Where-Object { $_.Role -notin $allowedRoles } | ForEach-Object { "$($_.Id): '$($_.Role)'" })
            $invalid | Should -BeNullOrEmpty
        }
    }

    Context 'Modular CSV rules (<Label>)' -ForEach $modularCsvCases {
        BeforeAll {
            $repoRoot = Split-Path -Parent $PSScriptRoot
            $script:rows = @(Import-Csv -LiteralPath $Path)
            $script:columns = @($script:rows[0].PSObject.Properties.Name)
            $script:providerNames = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'Microsoft\Common\Providers') -Filter '*.ps1' | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_.Name) })
        }

        It 'contains all required modular columns (including Risk and StigId)' {
            $required = @('Type', 'Id', 'Severity', 'AppliesTo', 'Target', 'Property', 'Op', 'Value', 'Risk', 'Description', 'StigId')
            $missing = @($required | Where-Object { $_ -notin $script:columns })
            $missing | Should -BeNullOrEmpty
        }

        It 'references only existing modular provider types' {
            $invalid = @($script:rows | Where-Object { $_.Type -notin $script:providerNames } | ForEach-Object { "$($_.Id): '$($_.Type)'" })
            $invalid | Should -BeNullOrEmpty
        }

        It 'has non-empty Target, Value, and allowed Risk (Low/Medium/High)' {
            $badTarget = @($script:rows | Where-Object { [string]::IsNullOrWhiteSpace($_.Target) } | ForEach-Object { $_.Id })
            $badValue  = @($script:rows | Where-Object { [string]::IsNullOrWhiteSpace($_.Value) }  | ForEach-Object { $_.Id })
            $badRisk   = @($script:rows | Where-Object { $_.Risk -notin 'Low', 'Medium', 'High' } | ForEach-Object { "$($_.Id): '$($_.Risk)'" })
            $badTarget | Should -BeNullOrEmpty
            $badValue  | Should -BeNullOrEmpty
            $badRisk   | Should -BeNullOrEmpty
        }

        It 'does not include OS-mismatched starter rules (no Spooler/DC in Win11, no Fax/Workstation in Server 2025)' {
            if ($OsName -eq 'Windows 11') {
                @($script:rows | Where-Object { $_.Target -eq 'Spooler' }) | Should -BeNullOrEmpty
            } elseif ($OsName -eq 'Windows Server 2025') {
                @($script:rows | Where-Object { $_.Target -eq 'Fax' }) | Should -BeNullOrEmpty
            }
        }

        It 'limits LocalAccount rules to member machines and known properties' {
            $acc = @($script:rows | Where-Object { $_.Type -eq 'LocalAccount' })
            @($acc | Where-Object { $_.AppliesTo -ne 'Member' } | ForEach-Object { $_.Id }) | Should -BeNullOrEmpty
            @($acc | Where-Object { $_.Property -notin 'Enabled', 'Name', 'MaxInactiveDays' } | ForEach-Object { $_.Id }) | Should -BeNullOrEmpty
        }

        It 'maps the Server 2025 local-account STIG rules to LocalAccount rows (and they exist in the STIG)' {
            if ($OsName -ne 'Windows Server 2025') { return }
            $acc = @($script:rows | Where-Object { $_.Type -eq 'LocalAccount' })
            $stigIds = @($acc | ForEach-Object { $_.StigId })
            foreach ($id in 'WN25-SO-000010', 'WN25-SO-000030', 'WN25-SO-000040', 'WN25-00-000190') {
                $stigIds | Should -Contain $id
            }
            $known = @(Import-Csv -LiteralPath (Join-Path (Split-Path -Parent $Path) 'stig-needs-review.csv') | ForEach-Object { $_.StigId })
            @($stigIds | Where-Object { $_ -notin $known }) | Should -BeNullOrEmpty
        }
    }

    Context 'Baseline manifest and cross-folder Id uniqueness (<BaselineName>)' -ForEach $baselineCases {
        It 'has a valid baseline.psd1 with required keys and an existing StigFile in files/' {
            $manifestPath = Join-Path $Dir 'baseline.psd1'
            Test-Path -LiteralPath $manifestPath | Should -BeTrue
            $meta = Import-PowerShellDataFile -LiteralPath $manifestPath
            $meta.Name | Should -Be $BaselineName
            $meta.DisplayName | Should -Not -BeNullOrEmpty
            $meta.DisplayName.en | Should -Not -BeNullOrEmpty
            $meta.DisplayName.bg | Should -Not -BeNullOrEmpty
            $meta.StigFile | Should -Not -BeNullOrEmpty
            $meta.Detect | Should -Not -BeNullOrEmpty

            $stigZipPath = Join-Path (Join-Path $RepoRoot 'files') $meta.StigFile
            Test-Path -LiteralPath $stigZipPath | Should -BeTrue
        }

        It 'has unique Id values within the baseline and no Id collisions with OS folders or other baselines' {
            $bRows = @(Get-ChildItem -LiteralPath $Dir -Filter '*-settings.csv' | ForEach-Object {
                $fn = $_.Name
                Import-Csv -LiteralPath $_.FullName | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Source = "$BaselineName/$fn" } }
            })
            $withinDups = @($bRows | Group-Object Id | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
            $withinDups | Should -BeNullOrEmpty

            $bIdSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($r in $bRows) { [void]$bIdSet.Add($r.Id) }

            foreach ($osDir in @(
                (Join-Path $RepoRoot 'Microsoft\Windows 10'),
                (Join-Path $RepoRoot 'Microsoft\Windows 11'),
                (Join-Path $RepoRoot 'Microsoft\Windows Server 2016'),
                (Join-Path $RepoRoot 'Microsoft\Windows Server 2019'),
                (Join-Path $RepoRoot 'Microsoft\Windows Server 2022'),
                (Join-Path $RepoRoot 'Microsoft\Windows Server 2025')
            )) {
                $osName = Split-Path -Leaf $osDir
                $collisions = @(Get-ChildItem -LiteralPath $osDir -Filter '*-settings.csv' | ForEach-Object {
                    Import-Csv -LiteralPath $_.FullName | Where-Object { $bIdSet.Contains($_.Id) } | ForEach-Object { "$($_.Id) ($osName)" }
                })
                $collisions | Should -BeNullOrEmpty
            }

            $baselinesRoot = Join-Path $RepoRoot 'Microsoft\Baselines'
            foreach ($otherDir in (Get-ChildItem -LiteralPath $baselinesRoot -Directory | Where-Object { $_.Name -ne $BaselineName })) {
                $otherCollisions = @(Get-ChildItem -LiteralPath $otherDir.FullName -Filter '*-settings.csv' | ForEach-Object {
                    Import-Csv -LiteralPath $_.FullName | Where-Object { $bIdSet.Contains($_.Id) } | ForEach-Object { "$($_.Id) ($($otherDir.Name))" }
                })
                $otherCollisions | Should -BeNullOrEmpty
            }
        }
    }
}
