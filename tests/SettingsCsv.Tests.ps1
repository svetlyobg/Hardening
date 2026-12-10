#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeDiscovery {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $osDirs = @(
        (Join-Path $repoRoot 'Microsoft\Windows 11'),
        (Join-Path $repoRoot 'Microsoft\Windows Server 2025')
    )

    $allCsvCases = @()
    $registryCsvCases = @()
    $policyCsvCases = @()

    foreach ($dir in $osDirs) {
        $osName = Split-Path -Leaf $dir
        foreach ($file in (Get-ChildItem -LiteralPath $dir -Filter '*-settings.csv' | Sort-Object Name)) {
            $entry = @{
                Label = "$osName/$($file.Name)"
                Path  = $file.FullName
                Name  = $file.Name
            }
            $allCsvCases += $entry
            if ($file.Name -eq 'policy-settings.csv') {
                $policyCsvCases += $entry
            } else {
                $registryCsvCases += $entry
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

        It 'has registry paths starting with HKLM\' {
            $invalid = @($script:rows | Where-Object { $_.Path -notlike 'HKLM\*' } | ForEach-Object { "$($_.Id): '$($_.Path)'" })
            $invalid | Should -BeNullOrEmpty
        }

        It 'has non-empty registry value Name' {
            $invalid = @($script:rows | Where-Object { [string]::IsNullOrWhiteSpace($_.Name) } | ForEach-Object { $_.Id })
            $invalid | Should -BeNullOrEmpty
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
}
