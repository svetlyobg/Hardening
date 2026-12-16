#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    $script:compareScript = Join-Path $script:repoRoot 'Microsoft\Common\Compare-StigRelease.ps1'
    . $script:compareScript

    function script:New-TestXccdfXml {
        param(
            [string]$Title = 'Test Windows STIG',
            [string]$Version = '1',
            [string]$ReleaseInfo = 'Release: 1 Benchmark Date: 01 Jan 2025',
            [object[]]$Groups = @()
        )
        $groupXml = [System.Collections.Generic.List[string]]::new()
        foreach ($g in @($Groups)) {
            $vid = $g.VulnId
            $rid = if ($g.RuleId) { $g.RuleId } else { "SV-$($vid -replace '^V-','')r100_rule" }
            $sev = if ($g.Severity) { $g.Severity } else { 'medium' }
            $stigId = if ($g.StigId) { $g.StigId } else { "TEST-$vid" }
            $rTitle = [System.Security.SecurityElement]::Escape($(if ($g.Title) { $g.Title } else { "Title for $vid" }))
            $check = [System.Security.SecurityElement]::Escape($(if ($g.CheckText) { $g.CheckText } else { "Check for $vid" }))
            $fix = [System.Security.SecurityElement]::Escape($(if ($g.FixText) { $g.FixText } else { "Fix for $vid" }))
            $groupXml.Add(@"
  <Group id="$vid">
    <Rule id="$rid" severity="$sev">
      <version>$stigId</version>
      <title>$rTitle</title>
      <fixtext fixref="F-$vid">$fix</fixtext>
      <check system="C-$vid">
        <check-content>$check</check-content>
      </check>
    </Rule>
  </Group>
"@)
        }

        return @"
<?xml version="1.0" encoding="utf-8"?>
<Benchmark id="Test_STIG" xmlns="http://checklists.nist.gov/xccdf/1.1">
  <title>$([System.Security.SecurityElement]::Escape($Title))</title>
  <version>$([System.Security.SecurityElement]::Escape($Version))</version>
  <plain-text id="release-info">$([System.Security.SecurityElement]::Escape($ReleaseInfo))</plain-text>
$($groupXml -join "`n")
</Benchmark>
"@
    }

    function script:New-TestStigZip {
        param(
            [Parameter(Mandatory)][string]$ZipPath,
            [Parameter(Mandatory)][hashtable]$Entries
        )
        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        if (Test-Path -LiteralPath $ZipPath) {
            Remove-Item -LiteralPath $ZipPath -Force
        }
        $zip = [System.IO.Compression.ZipFile]::Open($ZipPath, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            $utf8 = [System.Text.UTF8Encoding]::new($false)
            foreach ($entryName in $Entries.Keys) {
                $entry = $zip.CreateEntry($entryName)
                $stream = $entry.Open()
                try {
                    $bytes = $utf8.GetBytes([string]$Entries[$entryName])
                    $stream.Write($bytes, 0, $bytes.Length)
                } finally {
                    $stream.Dispose()
                }
            }
        } finally {
            $zip.Dispose()
        }
        return $ZipPath
    }
}

Describe 'STIG release diff tool (Compare-StigRelease.ps1)' {

    Context 'Rule classification (Compare-StigReleaseRule)' {
        It 'classifies added, removed, unchanged, severity up/down, modified with ChangedFields, revision-only, and ignores whitespace re-wrapping' {
            $oldXml = New-TestXccdfXml -Version '1' -ReleaseInfo 'Release: 1 Benchmark Date: 01 Jan 2025' -Groups @(
                @{ VulnId = 'V-100'; RuleId = 'SV-100r1_rule'; Severity = 'medium'; StigId = 'T-100'; Title = 'Unchanged rule'; CheckText = "Line one`r`n  Line   two"; FixText = 'Keep' }
                @{ VulnId = 'V-101'; RuleId = 'SV-101r1_rule'; Severity = 'low';    StigId = 'T-101'; Title = 'Removed rule' }
                @{ VulnId = 'V-102'; RuleId = 'SV-102r1_rule'; Severity = 'medium'; StigId = 'T-102'; Title = 'Sev up rule' }
                @{ VulnId = 'V-103'; RuleId = 'SV-103r1_rule'; Severity = 'high';   StigId = 'T-103'; Title = 'Sev down rule' }
                @{ VulnId = 'V-104'; RuleId = 'SV-104r1_rule'; Severity = 'medium'; StigId = 'T-104'; Title = 'Old Title'; CheckText = 'Old Check'; FixText = 'Old Fix' }
                @{ VulnId = 'V-105'; RuleId = 'SV-105r1_rule'; Severity = 'low';    StigId = 'T-105'; Title = 'Rev only rule'; CheckText = 'Same check'; FixText = 'Same fix' }
            )
            $newXml = New-TestXccdfXml -Version '2' -ReleaseInfo 'Release: 2 Benchmark Date: 01 Jan 2026' -Groups @(
                @{ VulnId = 'V-100'; RuleId = 'SV-100r1_rule'; Severity = 'medium'; StigId = 'T-100'; Title = 'Unchanged rule'; CheckText = "Line one Line two`n"; FixText = 'Keep' }
                @{ VulnId = 'V-102'; RuleId = 'SV-102r2_rule'; Severity = 'high';   StigId = 'T-102'; Title = 'Sev up rule' }
                @{ VulnId = 'V-103'; RuleId = 'SV-103r2_rule'; Severity = 'medium'; StigId = 'T-103'; Title = 'Sev down rule' }
                @{ VulnId = 'V-104'; RuleId = 'SV-104r2_rule'; Severity = 'medium'; StigId = 'T-104'; Title = 'New Title'; CheckText = 'New Check'; FixText = 'New Fix' }
                @{ VulnId = 'V-105'; RuleId = 'SV-105r9_rule'; Severity = 'low';    StigId = 'T-105'; Title = 'Rev only rule'; CheckText = 'Same check'; FixText = 'Same fix' }
                @{ VulnId = 'V-106'; RuleId = 'SV-106r1_rule'; Severity = 'high';   StigId = 'T-106'; Title = 'Added rule' }
            )

            $oldDoc = Read-StigReleaseXccdf -XmlContent $oldXml -FileName 'old.xml'
            $newDoc = Read-StigReleaseXccdf -XmlContent $newXml -FileName 'new.xml'
            $diff = Compare-StigReleaseRule -OldRules $oldDoc.Rules -NewRules $newDoc.Rules

            @($diff.Added).Count | Should -Be 1
            $diff.Added[0].VulnId | Should -Be 'V-106'
            @($diff.Removed).Count | Should -Be 1
            $diff.Removed[0].VulnId | Should -Be 'V-101'
            $diff.UnchangedCount | Should -Be 1

            @($diff.SeverityChanged).Count | Should -Be 2
            $diff.SeverityChanged[0].VulnId | Should -Be 'V-102'
            $diff.SeverityChanged[0].Direction | Should -Be 'Up'
            $diff.SeverityChanged[0].OldSeverity | Should -Be 'CAT2'
            $diff.SeverityChanged[0].NewSeverity | Should -Be 'CAT1'
            $diff.SeverityChanged[1].VulnId | Should -Be 'V-103'
            $diff.SeverityChanged[1].Direction | Should -Be 'Down'
            $diff.SeverityChanged[1].OldSeverity | Should -Be 'CAT1'
            $diff.SeverityChanged[1].NewSeverity | Should -Be 'CAT2'

            @($diff.Modified).Count | Should -Be 1
            $diff.Modified[0].VulnId | Should -Be 'V-104'
            @($diff.Modified[0].ChangedFields) | Should -Be @('Title', 'CheckText', 'FixText')
            $diff.ModifiedCount | Should -Be 1

            @($diff.RevisionOnly).Count | Should -Be 1
            $diff.RevisionOnly[0].VulnId | Should -Be 'V-105'
            $diff.RevisionOnly[0].OldRevision | Should -Be '1'
            $diff.RevisionOnly[0].NewRevision | Should -Be '9'
        }

        It 'puts a rule with both severity and text change in both lists but counts it once in totals' {
            $oldXml = New-TestXccdfXml -Groups @(
                @{ VulnId = 'V-200'; Severity = 'medium'; Title = 'Original title'; CheckText = 'Check A' }
            )
            $newXml = New-TestXccdfXml -Groups @(
                @{ VulnId = 'V-200'; Severity = 'high'; Title = 'Updated title'; CheckText = 'Check A' }
            )
            $oldDoc = Read-StigReleaseXccdf -XmlContent $oldXml
            $newDoc = Read-StigReleaseXccdf -XmlContent $newXml
            $diff = Compare-StigReleaseRule -OldRules $oldDoc.Rules -NewRules $newDoc.Rules

            @($diff.SeverityChanged).Count | Should -Be 1
            @($diff.Modified).Count | Should -Be 1
            $diff.Modified[0].PrimaryCategory | Should -Be 'SeverityChanged'
            $diff.ModifiedCount | Should -Be 0
            ($diff.SeverityChanged.Count + $diff.ModifiedCount + $diff.RevisionOnly.Count + $diff.UnchangedCount) | Should -Be 1
        }

        It 'warns on duplicate VulnId and keeps the first occurrence' {
            $xml = New-TestXccdfXml -Groups @(
                @{ VulnId = 'V-300'; Severity = 'high'; Title = 'First title' }
                @{ VulnId = 'V-300'; Severity = 'low';  Title = 'Second title' }
            )
            $warnings = @()
            $doc = Read-StigReleaseXccdf -XmlContent $xml -FileName 'dup.xml' -WarningVariable warnings -WarningAction SilentlyContinue
            @($doc.Rules).Count | Should -Be 1
            $doc.Rules[0].Title | Should -Be 'First title'
            $doc.Rules[0].Severity | Should -Be 'CAT1'
            @($warnings).Count | Should -BeGreaterThan 0
            ($warnings -join ' ') | Should -Match 'V-300'
        }
    }

    Context 'Zip and XML input handling' {
        BeforeEach {
            $script:workDir = Join-Path $TestDrive ("zip-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:workDir -Force | Out-Null
        }

        It 'reads a single XCCDF from a zip without extracting any files to disk' {
            $xml = New-TestXccdfXml -Title 'Zip Test STIG' -Version '2' -ReleaseInfo 'Release: 3 Benchmark Date: 10 Feb 2026' -Groups @(
                @{ VulnId = 'V-400'; Severity = 'high'; Title = 'From zip' }
            )
            $zipPath = Join-Path $script:workDir 'single.zip'
            $null = New-TestStigZip -ZipPath $zipPath -Entries @{
                'Manual_STIG/U_Test_Manual-xccdf.xml' = $xml
                'Supporting_Documents/Extra-xccdf.xml' = '<ignored/>'
                'Nested/inner.zip' = 'not-a-zip'
            }
            $beforeFiles = @(Get-ChildItem -LiteralPath $script:workDir -Recurse | Select-Object -ExpandProperty FullName)
            $doc = Read-StigReleaseXccdf -Path $zipPath
            $afterFiles = @(Get-ChildItem -LiteralPath $script:workDir -Recurse | Select-Object -ExpandProperty FullName)

            $doc.Header.Title | Should -Be 'Zip Test STIG'
            $doc.Header.Label | Should -Be 'V2R3 (10 Feb 2026)'
            @($doc.Rules).Count | Should -Be 1
            $afterFiles | Should -Be $beforeFiles
        }

        It 'errors listing entries when a zip has several XCCDFs and -Benchmark is omitted, and picks one with -Benchmark' {
            $entries = @(
                'IIS_Server/U_MS_IIS_10-0_Server_Manual-xccdf.xml'
                'IIS_Site/U_MS_IIS_10-0_Site_Manual-xccdf.xml'
                'Supporting_Documents/DOD_EP_V3.xml'
            )

            { Get-StigReleaseXccdfEntry -EntryNames $entries } | Should -Throw '*Server*Site*'
            (Get-StigReleaseXccdfEntry -EntryNames $entries -Benchmark 'Site') | Should -Be 'IIS_Site/U_MS_IIS_10-0_Site_Manual-xccdf.xml'
            { Get-StigReleaseXccdfEntry -EntryNames $entries -Benchmark 'Missing' } | Should -Throw '*Missing*'
            { Get-StigReleaseXccdfEntry -EntryNames $entries -Benchmark 'IIS_10-0' } | Should -Throw '*Multiple*'
        }

        It 'reads standalone .xml files and rejects XML containing a DTD' {
            $xmlPath = Join-Path $script:workDir 'plain-xccdf.xml'
            [IO.File]::WriteAllText($xmlPath, (New-TestXccdfXml -Groups @(@{ VulnId = 'V-410'; Severity = 'low' })), [Text.UTF8Encoding]::new($false))
            $doc = Read-StigReleaseXccdf -Path $xmlPath
            @($doc.Rules).Count | Should -Be 1
            $doc.Rules[0].VulnId | Should -Be 'V-410'

            $dtdXml = @'
<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE Benchmark [
  <!ENTITY xxe "blocked">
]>
<Benchmark id="Bad" xmlns="http://checklists.nist.gov/xccdf/1.1"><title>&xxe;</title></Benchmark>
'@
            { Read-StigReleaseXccdf -XmlContent $dtdXml } | Should -Throw '*DTD*'
        }
    }

    Context 'Settings CSV comparison (Registry and Policy)' {
        It 'compares Registry CSVs: Added, Removed, Value/Type/Path changes, case-only Path ignored, and Renumbered' {
            $oldRows = @(
                [pscustomobject]@{ Id = 'V-1'; Severity = 'CAT2'; Path = 'HKLM\SOFTWARE\Policies\Test'; Name = 'KeepCase'; Type = 'DWord'; Value = '1'; Description = 'Case test'; StigId = 'S-1' }
                [pscustomobject]@{ Id = 'V-2'; Severity = 'CAT2'; Path = 'HKLM\SOFTWARE\Policies\Test'; Name = 'ValChange'; Type = 'DWord'; Value = '0'; Description = 'Val test'; StigId = 'S-2' }
                [pscustomobject]@{ Id = 'V-3'; Severity = 'CAT2'; Path = 'HKLM\SOFTWARE\Policies\OldPath'; Name = 'MoveMe'; Type = 'String'; Value = 'A'; Description = 'Path+Type test'; StigId = 'S-3' }
                [pscustomobject]@{ Id = 'V-4'; Severity = 'CAT3'; Path = 'HKLM\SOFTWARE\Policies\Test'; Name = 'RemovedName'; Type = 'DWord'; Value = '1'; Description = 'Removed'; StigId = 'S-4' }
                [pscustomobject]@{ Id = 'V-5'; Severity = 'CAT2'; Path = 'HKLM\SOFTWARE\Policies\Ren'; Name = 'SameTarget'; Type = 'DWord'; Value = '1'; Description = 'Renumbered'; StigId = 'S-5' }
            )
            $newRows = @(
                [pscustomobject]@{ Id = 'V-1'; Severity = 'CAT2'; Path = 'hklm\software\policies\test'; Name = 'keepcase'; Type = 'DWord'; Value = '1'; Description = 'Case test'; StigId = 'S-1' }
                [pscustomobject]@{ Id = 'V-2'; Severity = 'CAT1'; Path = 'HKLM\SOFTWARE\Policies\Test'; Name = 'ValChange'; Type = 'DWord'; Value = '1'; Description = 'Val test'; StigId = 'S-2' }
                [pscustomobject]@{ Id = 'V-3'; Severity = 'CAT2'; Path = 'HKLM\SOFTWARE\Policies\NewPath'; Name = 'MoveMe'; Type = 'DWord'; Value = '1'; Description = 'Path+Type test'; StigId = 'S-3' }
                [pscustomobject]@{ Id = 'V-5-1'; Severity = 'CAT2'; Path = 'HKLM\SOFTWARE\Policies\Ren'; Name = 'SameTarget'; Type = 'DWord'; Value = '1'; Description = 'Renumbered'; StigId = 'S-5' }
                [pscustomobject]@{ Id = 'V-6'; Severity = 'CAT1'; Path = 'HKLM\SOFTWARE\Policies\Test'; Name = 'AddedName'; Type = 'DWord'; Value = '2'; Description = 'Added'; StigId = 'S-6' }
            )

            $diff = Compare-StigSettingsCsv -OldRows $oldRows -NewRows $newRows -OldFormat Registry -NewFormat Registry

            $diff.Format | Should -Be 'Registry'
            @($diff.Added).Count | Should -Be 1
            $diff.Added[0].Id | Should -Be 'V-6'
            @($diff.Removed).Count | Should -Be 1
            $diff.Removed[0].Id | Should -Be 'V-4'
            @($diff.Renumbered).Count | Should -Be 1
            $diff.Renumbered[0].OldId | Should -Be 'V-5'
            $diff.Renumbered[0].NewId | Should -Be 'V-5-1'

            @($diff.SeverityChanged).Count | Should -Be 1
            $diff.SeverityChanged[0].Id | Should -Be 'V-2'
            $diff.SeverityChanged[0].OldSeverity | Should -Be 'CAT2'
            $diff.SeverityChanged[0].NewSeverity | Should -Be 'CAT1'

            # V-1 (case-only Path/Name) must NOT appear in ValueChanged
            @($diff.ValueChanged | Where-Object { $_.Id -eq 'V-1' }).Count | Should -Be 0
            @($diff.ValueChanged).Count | Should -Be 2

            $v2 = $diff.ValueChanged | Where-Object { $_.Id -eq 'V-2' }
            @($v2.Changes).Count | Should -Be 1
            $v2.Changes[0].Field | Should -Be 'Value'
            $v2.Changes[0].Old | Should -Be '0'
            $v2.Changes[0].New | Should -Be '1'

            $v3 = $diff.ValueChanged | Where-Object { $_.Id -eq 'V-3' }
            @($v3.Changes | ForEach-Object { $_.Field }) | Should -Be @('Path', 'Type', 'Value')
        }

        It 'compares Policy CSVs and detects Op and Value changes' {
            $oldRows = @(
                [pscustomobject]@{ Type = 'Account'; Id = 'V-10'; Severity = 'CAT2'; Role = 'All'; Key = 'MinimumPasswordLength'; Op = 'ge'; Value = '14'; Description = 'Min len'; StigId = 'P-10' }
            )
            $newRows = @(
                [pscustomobject]@{ Type = 'Account'; Id = 'V-10'; Severity = 'CAT2'; Role = 'All'; Key = 'MinimumPasswordLength'; Op = 'eq'; Value = '16'; Description = 'Min len'; StigId = 'P-10' }
            )
            $diff = Compare-StigSettingsCsv -OldRows $oldRows -NewRows $newRows -OldFormat Policy -NewFormat Policy

            $diff.Format | Should -Be 'Policy'
            @($diff.ValueChanged).Count | Should -Be 1
            @($diff.ValueChanged[0].Changes | ForEach-Object { $_.Field }) | Should -Be @('Op', 'Value')
            $diff.ValueChanged[0].Changes[0].Old | Should -Be 'ge'
            $diff.ValueChanged[0].Changes[0].New | Should -Be 'eq'
            $diff.ValueChanged[0].Changes[1].Old | Should -Be '14'
            $diff.ValueChanged[0].Changes[1].New | Should -Be '16'
        }

        It 'rejects mismatched or unknown CSV headers' {
            { Get-StigSettingsCsvFormat -Headers @('Foo', 'Bar', 'Baz') } | Should -Throw '*Unknown CSV header*'
            { Compare-StigSettingsCsv -OldRows @() -NewRows @() -OldFormat Registry -NewFormat Policy } | Should -Throw '*Mismatched CSV formats*'
        }
    }

    Context 'Markdown formatting and atomic file write' {
        BeforeEach {
            $script:mdDir = Join-Path $TestDrive ("md-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:mdDir -Force | Out-Null
        }

        It 'renders exact headings, escapes pipes, writes UTF-8 without BOM, leaves no .tmp, respects -WhatIf, and errors on missing folder' {
            $oldXml = New-TestXccdfXml -Title 'Demo STIG' -Version '1' -ReleaseInfo 'Release: 1 Benchmark Date: 01 Jan 2025' -Groups @(
                @{ VulnId = 'V-1'; RuleId = 'SV-1r1_rule'; Severity = 'medium'; StigId = 'D-1'; Title = 'Rule A | Pipe' }
                @{ VulnId = 'V-2'; RuleId = 'SV-2r1_rule'; Severity = 'low';    StigId = 'D-2'; Title = 'Rev Only' }
            )
            $newXml = New-TestXccdfXml -Title 'Demo STIG' -Version '1' -ReleaseInfo 'Release: 2 Benchmark Date: 01 Feb 2025' -Groups @(
                @{ VulnId = 'V-1'; RuleId = 'SV-1r2_rule'; Severity = 'high';   StigId = 'D-1'; Title = 'Rule A | Pipe' }
                @{ VulnId = 'V-2'; RuleId = 'SV-2r3_rule'; Severity = 'low';    StigId = 'D-2'; Title = 'Rev Only' }
                @{ VulnId = 'V-3'; RuleId = 'SV-3r1_rule'; Severity = 'medium'; StigId = 'D-3'; Title = 'Added | Rule' }
            )
            $oldDoc = Read-StigReleaseXccdf -XmlContent $oldXml
            $newDoc = Read-StigReleaseXccdf -XmlContent $newXml
            $diff = [pscustomobject]@{
                Old      = $oldDoc.Header
                New      = $newDoc.Header
                Rules    = Compare-StigReleaseRule -OldRules $oldDoc.Rules -NewRules $newDoc.Rules
                Settings = $null
            }

            $arrow = [string][char]0x2192
            $md = ConvertTo-StigReleaseMarkdown -Diff $diff
            $lines = @($md -split "`n")
            $lines[0] | Should -Be "# STIG changes: Demo STIG V1R1 (01 Jan 2025) $arrow V1R2 (01 Feb 2025)"
            $lines | Should -Contain '## Severity Changed'
            $lines | Should -Contain "| V-1 | D-1 | CAT2 $arrow CAT1 | Rule A \| Pipe |"
            $lines | Should -Contain '## Added'
            $lines | Should -Contain '| V-3 | D-3 | CAT2 | Added \| Rule |'
            $lines | Should -Not -Contain '## Revision Only'

            $mdWithRev = ConvertTo-StigReleaseMarkdown -Diff $diff -IncludeRevisionOnly
            @($mdWithRev -split "`n") | Should -Contain '## Revision Only'

            # -WhatIf writes nothing
            $outPath = Join-Path $script:mdDir 'diff.md'
            $null = Save-StigReleaseMarkdown -Path $outPath -Content $md -WhatIf
            Test-Path -LiteralPath $outPath | Should -BeFalse

            # Actual write: UTF-8 without BOM, no .tmp left behind
            $null = Save-StigReleaseMarkdown -Path $outPath -Content $md
            Test-Path -LiteralPath $outPath | Should -BeTrue
            Test-Path -LiteralPath "$outPath.tmp" | Should -BeFalse
            $rawBytes = [IO.File]::ReadAllBytes($outPath)
            ($rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) | Should -BeFalse

            # Missing target folder must error and not create the folder
            $missingFolder = Join-Path $script:mdDir 'does-not-exist'
            $missingFile = Join-Path $missingFolder 'diff.md'
            { Save-StigReleaseMarkdown -Path $missingFile -Content $md } | Should -Throw '*does not exist*'
            Test-Path -LiteralPath $missingFolder | Should -BeFalse
        }
    }

    Context 'Relative paths, parameters, and bilingual output' {
        It 'resolves relative -Old, -New, and -MarkdownPath against Push-Location rather than process CurrentDirectory' {
            $locDir = Join-Path $TestDrive ("loc-{0}" -f [guid]::NewGuid().ToString('N'))
            $otherDir = Join-Path $TestDrive ("other-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $locDir, $otherDir -Force | Out-Null

            [IO.File]::WriteAllText((Join-Path $locDir 'old.xml'), (New-TestXccdfXml -Version '1' -Groups @(@{ VulnId = 'V-1' })), [Text.UTF8Encoding]::new($false))
            [IO.File]::WriteAllText((Join-Path $locDir 'new.xml'), (New-TestXccdfXml -Version '2' -Groups @(@{ VulnId = 'V-1' }, @{ VulnId = 'V-2' })), [Text.UTF8Encoding]::new($false))

            $origProcDir = [Environment]::CurrentDirectory
            Push-Location -LiteralPath $locDir
            try {
                [Environment]::CurrentDirectory = $otherDir
                $res = & $script:compareScript -Old '.\old.xml' -New '.\new.xml' -MarkdownPath '.\out.md' -PassThru
                @($res.Rules.Added).Count | Should -Be 1
                Test-Path -LiteralPath (Join-Path $locDir 'out.md') | Should -BeTrue
                Test-Path -LiteralPath (Join-Path $otherDir 'out.md') | Should -BeFalse
            } finally {
                [Environment]::CurrentDirectory = $origProcDir
                Pop-Location
            }
        }

        It 'returns a clear parameter error in EN and BG when neither pair is given, and prints Bulgarian labels under -Language bg' {
            $errEn = Get-StigReleaseParameterError -Language en
            $errBg = Get-StigReleaseParameterError -Language bg
            $errEn | Should -Match '-Old'
            $errBg | Should -Match 'Подайте'

            $oldDoc = Read-StigReleaseXccdf -XmlContent (New-TestXccdfXml -Groups @(@{ VulnId = 'V-1'; Severity = 'medium' }))
            $newDoc = Read-StigReleaseXccdf -XmlContent (New-TestXccdfXml -Groups @(@{ VulnId = 'V-1'; Severity = 'high' }, @{ VulnId = 'V-2'; Severity = 'low' }))
            $diff = [pscustomobject]@{
                Old      = $oldDoc.Header
                New      = $newDoc.Header
                Rules    = Compare-StigReleaseRule -OldRules $oldDoc.Rules -NewRules $newDoc.Rules
                Settings = $null
            }
            $bgLines = [System.Collections.Generic.List[string]]::new()
            Mock Write-Host { $bgLines.Add("$Object") }
            Write-StigReleaseDiff -Diff $diff -Language bg
            $joined = $bgLines -join "`n"
            $joined | Should -Match 'Правила:'
            $joined | Should -Match 'Повишена критичност'
            $joined | Should -Match 'Добавени правила'
        }
    }

    Context 'Real Windows 10 STIG zips (V2R2 vs V3R6)' -Tag 'RealData' {
        It 'reports 15 added, 33 removed, 2 renumbered, and 4 severity changes' {
            $oldZip = Join-Path $script:repoRoot 'files\U_MS_Windows_10_V2R2_STIG.zip'
            $newZip = Join-Path $script:repoRoot 'files\U_MS_Windows_10_V3R6_STIG.zip'
            # files/*.zip are Git LFS: a checkout without LFS (CI) has small text pointers, not zips
            $isRealZip = {
                param($p)
                if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $false }
                $fs = [System.IO.File]::OpenRead($p)
                try { return ($fs.ReadByte() -eq 0x50 -and $fs.ReadByte() -eq 0x4B) } finally { $fs.Dispose() }
            }
            if (-not (& $isRealZip $oldZip) -or -not (& $isRealZip $newZip)) {
                Set-ItResult -Skipped -Because 'the Windows 10 STIG zips are missing or are Git LFS pointers (checkout without LFS).'
                return
            }
            $oldDoc = Read-StigReleaseXccdf -Path $oldZip
            $newDoc = Read-StigReleaseXccdf -Path $newZip
            $diff = Compare-StigReleaseRule -OldRules $oldDoc.Rules -NewRules $newDoc.Rules

            $diff.OldCount | Should -Be 285
            $diff.NewCount | Should -Be 267
            @($diff.Added).Count | Should -Be 15
            @($diff.Removed).Count | Should -Be 33
            @($diff.Renumbered).Count | Should -Be 2
            (@($diff.Renumbered | ForEach-Object { '{0}>{1}' -f $_.OldVulnId, $_.NewVulnId }) | Sort-Object) | Should -Be @('V-220804>V-250319', 'V-230220>V-252896')
            @($diff.SeverityChanged).Count | Should -Be 4
        }
    }

    Context 'Renumbered rules and settings labels' {
        It 'pairs a removed and an added rule with the same STIG ID as Renumbered, with severity and text changes' {
            $old = @(
                [pscustomobject]@{ VulnId = 'V-100'; RuleId = 'SV-100r1_rule'; RuleRevision = '1'; StigId = 'WN-001'; Severity = 'CAT2'; Title = 'Same rule'; CheckText = 'Check A'; FixText = 'Fix' }
                [pscustomobject]@{ VulnId = 'V-200'; RuleId = 'SV-200r1_rule'; RuleRevision = '1'; StigId = 'WN-002'; Severity = 'CAT2'; Title = 'Really removed'; CheckText = 'c'; FixText = 'f' }
                [pscustomobject]@{ VulnId = 'V-300'; RuleId = 'SV-300r1_rule'; RuleRevision = '1'; StigId = ''; Severity = 'CAT3'; Title = 'No STIG ID'; CheckText = 'c'; FixText = 'f' }
            )
            $new = @(
                [pscustomobject]@{ VulnId = 'V-900'; RuleId = 'SV-900r5_rule'; RuleRevision = '5'; StigId = 'wn-001'; Severity = 'CAT1'; Title = 'Same rule'; CheckText = 'Check B'; FixText = 'Fix' }
                [pscustomobject]@{ VulnId = 'V-950'; RuleId = 'SV-950r1_rule'; RuleRevision = '1'; StigId = 'WN-003'; Severity = 'CAT2'; Title = 'Really added'; CheckText = 'c'; FixText = 'f' }
                [pscustomobject]@{ VulnId = 'V-960'; RuleId = 'SV-960r1_rule'; RuleRevision = '1'; StigId = ''; Severity = 'CAT3'; Title = 'No STIG ID'; CheckText = 'c'; FixText = 'f' }
            )
            $diff = Compare-StigReleaseRule -OldRules $old -NewRules $new

            @($diff.Renumbered).Count | Should -Be 1
            $rn = $diff.Renumbered[0]
            $rn.OldVulnId | Should -Be 'V-100'
            $rn.NewVulnId | Should -Be 'V-900'
            $rn.OldSeverity | Should -Be 'CAT2'
            $rn.NewSeverity | Should -Be 'CAT1'
            $rn.Direction | Should -Be 'Up'
            @($rn.ChangedFields) | Should -Be @('CheckText')
            # an empty STIG ID never pairs
            (@($diff.Removed | ForEach-Object VulnId) | Sort-Object) | Should -Be @('V-200', 'V-300')
            (@($diff.Added | ForEach-Object VulnId) | Sort-Object) | Should -Be @('V-950', 'V-960')

            $md = ConvertTo-StigReleaseMarkdown -Diff ([pscustomobject]@{ Old = $null; New = $null; Rules = $diff; Settings = $null })
            $arrow = [string][char]0x2192
            $md | Should -Match '\| Renumbered \| 1 \|'
            $md | Should -Match '## Renumbered'
            $md.Contains("| V-100 | V-900 | wn-001 | CAT2 $arrow CAT1 | CheckText | Same rule |") | Should -BeTrue
        }

        It 'labels settings files with their folder, since both are usually called stig-settings.csv' {
            Get-StigSettingsFileLabel -Path 'C:\Repo\Microsoft\Windows 10\stig-settings.csv' | Should -Be 'Windows 10\stig-settings.csv'
            Get-StigSettingsFileLabel -Path 'C:\stig-settings.csv' | Should -Be 'stig-settings.csv'

            $csv = '"Id","Severity","Path","Name","Type","Value","Description","StigId"' + "`r`n" + '"V-1","CAT2","HKLM\SOFTWARE\X","A","DWord","1","d","S-1"'
            $oldDir = Join-Path $TestDrive 'Windows 10'
            $newDir = Join-Path $TestDrive 'regen'
            $null = New-Item -ItemType Directory -Path $oldDir, $newDir -Force
            Set-Content -LiteralPath (Join-Path $oldDir 'stig-settings.csv') -Value $csv -Encoding UTF8
            Set-Content -LiteralPath (Join-Path $newDir 'stig-settings.csv') -Value $csv -Encoding UTF8
            $out = & $script:compareScript -OldSettings (Join-Path $oldDir 'stig-settings.csv') -NewSettings (Join-Path $newDir 'stig-settings.csv') 6>&1 | Out-String
            $out | Should -Match ([regex]::Escape('Windows 10\stig-settings.csv -> regen\stig-settings.csv'))
        }
    }
}
