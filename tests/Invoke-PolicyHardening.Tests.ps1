#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $policyScript = Join-Path $repoRoot 'Microsoft\Common\Invoke-PolicyHardening.ps1'
    . $policyScript -PolicyFile 'x'
}

Describe 'Invoke-PolicyHardening pure helpers' {

    Context 'Test-Compliant' {
        It 'returns false when Current is null or empty (<Op>)' -TestCases @(
            @{ Op = 'eq';     Current = $null; Wanted = 1 }
            @{ Op = 'eq';     Current = '';    Wanted = 1 }
            @{ Op = 'ge';     Current = $null; Wanted = 14 }
            @{ Op = 'le_nz';  Current = '';    Wanted = 3 }
            @{ Op = 'ge_or0'; Current = $null; Wanted = 15 }
        ) {
            param($Op, $Current, $Wanted)
            Test-Compliant -Op $Op -Current $Current -Wanted $Wanted | Should -BeFalse
        }

        It 'evaluates eq: <Current> eq <Wanted> -> <Expected>' -TestCases @(
            @{ Current = 1;    Wanted = 1;    Expected = $true }
            @{ Current = 0;    Wanted = 0;    Expected = $true }
            @{ Current = '14'; Wanted = '14'; Expected = $true }
            @{ Current = 0;    Wanted = 1;    Expected = $false }
            @{ Current = 2;    Wanted = 1;    Expected = $false }
        ) {
            param($Current, $Wanted, $Expected)
            Test-Compliant -Op 'eq' -Current $Current -Wanted $Wanted | Should -Be $Expected
        }

        It 'evaluates ge: <Current> ge <Wanted> -> <Expected>' -TestCases @(
            @{ Current = 24; Wanted = 14; Expected = $true }
            @{ Current = 14; Wanted = 14; Expected = $true }
            @{ Current = 13; Wanted = 14; Expected = $false }
            @{ Current = 0;  Wanted = 1;  Expected = $false }
        ) {
            param($Current, $Wanted, $Expected)
            Test-Compliant -Op 'ge' -Current $Current -Wanted $Wanted | Should -Be $Expected
        }

        It 'evaluates le: <Current> le <Wanted> -> <Expected>' -TestCases @(
            @{ Current = 2; Wanted = 3; Expected = $true }
            @{ Current = 3; Wanted = 3; Expected = $true }
            @{ Current = 0; Wanted = 3; Expected = $true }
            @{ Current = 4; Wanted = 3; Expected = $false }
        ) {
            param($Current, $Wanted, $Expected)
            Test-Compliant -Op 'le' -Current $Current -Wanted $Wanted | Should -Be $Expected
        }

        It 'evaluates le_nz: <Current> le_nz <Wanted> -> <Expected>' -TestCases @(
            @{ Current = 1;   Wanted = 3;   Expected = $true }
            @{ Current = 3;   Wanted = 3;   Expected = $true }
            @{ Current = 4;   Wanted = 3;   Expected = $false }
            @{ Current = 0;   Wanted = 3;   Expected = $false }
            @{ Current = -1;  Wanted = 180; Expected = $false }
            @{ Current = 60;  Wanted = 60;  Expected = $true }
        ) {
            param($Current, $Wanted, $Expected)
            Test-Compliant -Op 'le_nz' -Current $Current -Wanted $Wanted | Should -Be $Expected
        }

        It 'evaluates ge_or0: <Current> ge_or0 <Wanted> -> <Expected>' -TestCases @(
            @{ Current = 30; Wanted = 15; Expected = $true }
            @{ Current = 15; Wanted = 15; Expected = $true }
            @{ Current = 0;  Wanted = 15; Expected = $true }
            @{ Current = -1; Wanted = 15; Expected = $true }
            @{ Current = 10; Wanted = 15; Expected = $false }
            @{ Current = 1;  Wanted = 15; Expected = $false }
        ) {
            param($Current, $Wanted, $Expected)
            Test-Compliant -Op 'ge_or0' -Current $Current -Wanted $Wanted | Should -Be $Expected
        }

        It 'throws on an unknown operator' {
            { Test-Compliant -Op 'gt' -Current 5 -Wanted 3 } | Should -Throw '*Unknown op gt*'
        }
    }

    Context 'ConvertTo-SidSet' {
        It 'strips leading asterisks, deduplicates, and sorts SIDs' {
            $result = ConvertTo-SidSet '*S-1-5-32-544,*S-1-5-19,*S-1-5-32-544'
            $result | Should -Be @('S-1-5-19', 'S-1-5-32-544')
        }

        It 'splits on both commas and semicolons and trims whitespace' {
            $result = ConvertTo-SidSet ' *S-1-5-20 ; S-1-5-19 , *S-1-5-20 '
            $result | Should -Be @('S-1-5-19', 'S-1-5-20')
        }

        It 'translates well-known Windows account names to SIDs' {
            $result = ConvertTo-SidSet 'Administrators,*S-1-5-19'
            $result | Should -Be @('S-1-5-19', 'S-1-5-32-544')
        }

        It 'returns an empty array for null or empty input' {
            @(ConvertTo-SidSet $null).Count | Should -Be 0
            @(ConvertTo-SidSet '').Count | Should -Be 0
            @(ConvertTo-SidSet ' , ; ').Count | Should -Be 0
        }

        It 'preserves unresolvable account names without throwing' {
            $result = ConvertTo-SidSet 'NonExistentAccount_HardeningTest_XYZ'
            $result | Should -Be @('NonExistentAccount_HardeningTest_XYZ')
        }
    }

    Context 'Test-AuditCompliant' {
        It 'evaluates <Current> against wanted <Wanted> -> <Expected>' -TestCases @(
            @{ Current = 'Success';             Wanted = 'Success';             Expected = $true }
            @{ Current = 'Success and Failure'; Wanted = 'Success';             Expected = $true }
            @{ Current = 'Failure';             Wanted = 'Success';             Expected = $false }
            @{ Current = 'No Auditing';         Wanted = 'Success';             Expected = $false }
            @{ Current = 'Failure';             Wanted = 'Failure';             Expected = $true }
            @{ Current = 'Success and Failure'; Wanted = 'Failure';             Expected = $true }
            @{ Current = 'Success';             Wanted = 'Failure';             Expected = $false }
            @{ Current = 'No Auditing';         Wanted = 'Failure';             Expected = $false }
            @{ Current = 'Success and Failure'; Wanted = 'Success and Failure'; Expected = $true }
            @{ Current = 'Success';             Wanted = 'Success and Failure'; Expected = $false }
            @{ Current = 'Failure';             Wanted = 'Success and Failure'; Expected = $false }
            @{ Current = 'No Auditing';         Wanted = 'Success and Failure'; Expected = $false }
        ) {
            param($Current, $Wanted, $Expected)
            Test-AuditCompliant -Current $Current -Wanted $Wanted | Should -Be $Expected
        }
    }

    Context 'Get-SecPolicyDifference' {
        It 'returns empty when System Access and Privilege Rights match' {
            $backup = @{
                'System Access|MinimumPasswordLength'     = '14'
                'System Access|PasswordComplexity'        = '1'
                'Privilege Rights|SeNetworkLogonRight'    = '*S-1-5-32-544,*S-1-5-11'
                'Version|signature'                       = '$CHICAGO$'
            }
            $current = @{
                'System Access|MinimumPasswordLength'     = '14'
                'System Access|PasswordComplexity'        = '1'
                'Privilege Rights|SeNetworkLogonRight'    = 'S-1-5-11, *S-1-5-32-544'
                'Version|signature'                       = '$OTHER$'
            }
            @(Get-SecPolicyDifference -Backup $backup -Current $current).Count | Should -Be 0
        }

        It 'detects differing System Access values' {
            $backup = @{
                'System Access|MinimumPasswordLength' = '14'
                'System Access|LockoutBadCount'       = '3'
            }
            $current = @{
                'System Access|MinimumPasswordLength' = '8'
                'System Access|LockoutBadCount'       = '3'
            }
            $diff = @(Get-SecPolicyDifference -Backup $backup -Current $current)
            $diff | Should -Be @('System Access|MinimumPasswordLength')
        }

        It 'detects differing Privilege Rights SID sets' {
            $backup = @{
                'Privilege Rights|SeDebugPrivilege' = '*S-1-5-32-544'
            }
            $current = @{
                'Privilege Rights|SeDebugPrivilege' = '*S-1-5-32-544,*S-1-5-32-545'
            }
            $diff = @(Get-SecPolicyDifference -Backup $backup -Current $current)
            $diff | Should -Be @('Privilege Rights|SeDebugPrivilege')
        }

        It 'detects a Privilege Right present only in Current (empty in Backup)' {
            $backup = @{}
            $current = @{
                'Privilege Rights|SeTcbPrivilege' = '*S-1-5-32-544'
            }
            $diff = @(Get-SecPolicyDifference -Backup $backup -Current $current)
            $diff | Should -Be @('Privilege Rights|SeTcbPrivilege')
        }

        It 'detects a Privilege Right present only in Backup (missing in Current)' {
            $backup = @{
                'Privilege Rights|SeBackupPrivilege' = '*S-1-5-32-544'
            }
            $current = @{}
            $diff = @(Get-SecPolicyDifference -Backup $backup -Current $current)
            $diff | Should -Be @('Privilege Rights|SeBackupPrivilege')
        }
    }
}
