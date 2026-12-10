#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Unit tests for the pure helpers in Get-StigUpdates.ps1. No network calls.

BeforeAll {
    . (Join-Path $PSScriptRoot '..\Microsoft\Common\Get-StigUpdates.ps1')

    function Get-TestEntry([string]$Name, [string]$FileName, [string]$Date, [string]$Link, [string]$Type = 'STIGs') {
        [pscustomobject]@{ Name = $Name; FileName = $FileName; DownloadType = $Type; UploadDate = $Date; DownloadLink = $Link }
    }
}

Describe 'ConvertTo-StigCleanText / ConvertTo-StigCatalogEntry' {
    It 'removes zero-width spaces and trims' {
        ConvertTo-StigCleanText ([string][char]0x200B + ' Windows 11 STIG ') | Should -Be 'Windows 11 STIG'
    }
    It 'returns an empty string for null' {
        ConvertTo-StigCleanText $null | Should -Be ''
    }
    It 'keeps only the five report fields, cleaned' {
        $raw = [pscustomobject]@{ Name = 'File-1'; FileName = ([string][char]0x200B + 'X'); DownloadType = 'STIGs'; UploadDate = '2025-01-01'; DownloadLink = 'https://dl.dod.cyber.mil/a.zip'; Topic = 'ignored' }
        $e = ConvertTo-StigCatalogEntry $raw
        $e.FileName | Should -Be 'X'
        @($e.PSObject.Properties.Name) | Should -Be @('Name', 'FileName', 'DownloadType', 'UploadDate', 'DownloadLink')
    }
}

Describe 'ConvertFrom-StigBaselineJson' {
    It 'reads the raw API response written by the old check_stigs scripts' {
        $json = '{ "returnValue": [ { "Name": "File-1", "FileName": "A", "UploadDate": "2025-01-01", "DownloadLink": "x" } ] }'
        $r = @(ConvertFrom-StigBaselineJson $json)
        $r.Count | Should -Be 1
        $r[0].Name | Should -Be 'File-1'
    }
    It 'reads a plain array' {
        $r = @(ConvertFrom-StigBaselineJson '[ { "Name": "File-1" }, { "Name": "File-2" } ]')
        $r.Count | Should -Be 2
    }
    It 'returns nothing for empty input' {
        @(ConvertFrom-StigBaselineJson '').Count | Should -Be 0
    }
}

Describe 'Test-StigKeywordMatch' {
    BeforeAll { $script:e = Get-TestEntry 'File-1' 'Microsoft Windows 11 STIG - Ver 2, Rel 11' '2025-01-01' 'x' 'Operating Systems, STIGs' }
    It 'matches case-insensitively in FileName' { Test-StigKeywordMatch -Entry $script:e -Keyword 'windows 11' | Should -BeTrue }
    It 'matches in DownloadType' { Test-StigKeywordMatch -Entry $script:e -Keyword 'operating systems' | Should -BeTrue }
    It 'does not match unrelated words' { Test-StigKeywordMatch -Entry $script:e -Keyword 'vmware', 'oracle' | Should -BeFalse }
    It 'matches everything when no keyword is given' { Test-StigKeywordMatch -Entry $script:e -Keyword @() | Should -BeTrue }
    It 'treats a dot literally (no regex)' { Test-StigKeywordMatch -Entry $script:e -Keyword '.NET' | Should -BeFalse }
}

Describe 'Compare-StigCatalog' {
    BeforeAll {
        $script:old = @(
            Get-TestEntry 'File-1' 'Win 11 V2R10' '2025-01-01' 'https://dl.dod.cyber.mil/U_MS_Windows_11_V2R10_STIG.zip'
            Get-TestEntry 'File-2' 'Edge V2R5' '2025-02-01' 'https://dl.dod.cyber.mil/U_MS_Edge_V2R5_STIG.zip'
        )
    }
    It 'reports a new Name as NEW' {
        $new = $script:old + @(Get-TestEntry 'File-3' 'IIS' '2025-03-01' 'y')
        $c = @(Compare-StigCatalog -Old $script:old -New $new)
        $c.Count | Should -Be 1
        $c[0].Status | Should -Be 'NEW'
        $c[0].Name | Should -Be 'File-3'
    }
    It 'reports a changed date or link as UPDATED with the old date' {
        $new = @(
            Get-TestEntry 'File-1' 'Win 11 V2R11' '2025-06-01' 'https://dl.dod.cyber.mil/U_MS_Windows_11_V2R11_STIG.zip'
            $script:old[1]
        )
        $c = @(Compare-StigCatalog -Old $script:old -New $new)
        $c.Count | Should -Be 1
        $c[0].Status | Should -Be 'UPDATED'
        $c[0].OldDate | Should -Be '2025-01-01'
        $c[0].UploadDate | Should -Be '2025-06-01'
    }
    It 'reports nothing when the catalog is unchanged' {
        @(Compare-StigCatalog -Old $script:old -New $script:old).Count | Should -Be 0
    }
    It 'reports everything as NEW on the first run' {
        @(Compare-StigCatalog -Old @() -New $script:old | Where-Object Status -eq 'NEW').Count | Should -Be 2
    }
}

Describe 'Get-StigPackageVersion / Get-StigPackageKey' {
    It 'parses the version from a repo file name' {
        $v = Get-StigPackageVersion 'U_MS_Windows_11_V2R11_STIG.zip'
        $v.Major | Should -Be 2
        $v.Release | Should -Be 11
        $v.Text | Should -Be 'V2R11'
    }
    It 'parses the version from a download URL' {
        (Get-StigPackageVersion 'https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_Server_2025_V1R4_STIG.zip').Text | Should -Be 'V1R4'
    }
    It 'returns null when there is no VxRy' {
        Get-StigPackageVersion 'U_STIGViewer_2-15_Win64.zip' | Should -BeNullOrEmpty
        Get-StigPackageKey 'scc-5.4.2_Windows_bundle.zip' | Should -BeNullOrEmpty
    }
    It 'gives the same key to different versions of one package' {
        Get-StigPackageKey 'U_MS_Windows_11_V2R11_STIG.zip' | Should -Be (Get-StigPackageKey 'https://dl.dod.cyber.mil/x/U_MS_Windows_11_V2R12_STIG.zip')
    }
    It 'keeps the STIG and the SCAP benchmark apart' {
        Get-StigPackageKey 'U_MS_Windows_10_V2R2_STIG.zip' | Should -Not -Be (Get-StigPackageKey 'U_MS_Windows_10_V2R2_STIG_SCAP_1-2_Benchmark.zip')
    }
    It 'decodes %20 in URLs' {
        Get-StigPackageKey 'https://dl.dod.cyber.mil/U_Some%20Thing_V1R1_STIG.zip' | Should -Be 'u_some thing_stig.zip'
    }
}

Describe 'Compare-RepoStigVersion' {
    BeforeAll {
        $script:catalog = @(
            Get-TestEntry 'File-1' 'Win 11' '2025-06-01' 'https://dl.dod.cyber.mil/U_MS_Windows_11_V2R12_STIG.zip'
            Get-TestEntry 'File-2' 'Server 2025' '2025-05-01' 'https://dl.dod.cyber.mil/U_MS_Windows_Server_2025_V1R4_STIG.zip'
            Get-TestEntry 'File-3' 'Edge old' '2024-01-01' 'https://dl.dod.cyber.mil/U_MS_Edge_V2R4_STIG.zip'
            Get-TestEntry 'File-4' 'Edge new' '2025-01-01' 'https://dl.dod.cyber.mil/U_MS_Edge_V2R5_STIG.zip'
        )
    }
    It 'flags an older repo zip as UpdateAvailable' {
        $r = @(Compare-RepoStigVersion -RepoFile 'U_MS_Windows_11_V2R11_STIG.zip' -Catalog $script:catalog)
        $r[0].Status | Should -Be 'UpdateAvailable'
        $r[0].RepoVersion | Should -Be 'V2R11'
        $r[0].LatestVersion | Should -Be 'V2R12'
        $r[0].DownloadLink | Should -Match 'V2R12'
    }
    It 'flags a matching version as UpToDate' {
        (@(Compare-RepoStigVersion -RepoFile 'U_MS_Windows_Server_2025_V1R4_STIG.zip' -Catalog $script:catalog))[0].Status | Should -Be 'UpToDate'
    }
    It 'compares release numbers numerically (V2R10 is newer than V2R9)' {
        $cat = @(Get-TestEntry 'F' 'x' 'd' 'https://dl.dod.cyber.mil/U_X_V2R10_STIG.zip')
        (@(Compare-RepoStigVersion -RepoFile 'U_X_V2R9_STIG.zip' -Catalog $cat))[0].Status | Should -Be 'UpdateAvailable'
    }
    It 'uses the newest catalog version when several exist' {
        (@(Compare-RepoStigVersion -RepoFile 'U_MS_Edge_V2R4_STIG.zip' -Catalog $script:catalog))[0].LatestVersion | Should -Be 'V2R5'
    }
    It 'reports RepoNewer and NotInCatalog' {
        (@(Compare-RepoStigVersion -RepoFile 'U_MS_Edge_V3R1_STIG.zip' -Catalog $script:catalog))[0].Status | Should -Be 'RepoNewer'
        (@(Compare-RepoStigVersion -RepoFile 'U_MS_Windows_10_V2R2_STIG.zip' -Catalog $script:catalog))[0].Status | Should -Be 'NotInCatalog'
    }
    It 'ignores repo files without a version' {
        @(Compare-RepoStigVersion -RepoFile 'U_STIGViewer_2-15_Win64.zip', 'scc-5.4.2_Windows_bundle.zip' -Catalog $script:catalog).Count | Should -Be 0
    }
}

Describe 'Test-StigDownloadHost' {
    It 'allows the DoD download hosts over https' {
        Test-StigDownloadHost 'https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_X.zip' | Should -BeTrue
        Test-StigDownloadHost 'https://dl.cyber.mil/a b.zip' | Should -BeTrue
    }
    It 'rejects other hosts, look-alike hosts and plain http' {
        Test-StigDownloadHost 'https://marketplace.fedramp.gov/x.pdf' | Should -BeFalse
        Test-StigDownloadHost 'https://dl.dod.cyber.mil.evil.example/a.zip' | Should -BeFalse
        Test-StigDownloadHost 'http://dl.dod.cyber.mil/a.zip' | Should -BeFalse
        Test-StigDownloadHost 'not a url' | Should -BeFalse
    }
}
