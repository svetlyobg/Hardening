BeforeDiscovery {
    $locRoot = Join-Path (Split-Path -Parent $PSScriptRoot) 'Microsoft\Common\Localization'
    $script:TableCases = @(
        Get-ChildItem -Path (Join-Path $locRoot '*\*.psd1') | ForEach-Object { $_.BaseName } |
            Sort-Object -Unique | ForEach-Object { @{ Name = $_ } }
    )
}

BeforeAll {
    $script:CommonDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'Microsoft\Common'
    . (Join-Path $script:CommonDir 'Get-HardeningString.ps1')

    function Get-Placeholder([string]$Value) {
        @([regex]::Matches($Value, '\{\d+[^}]*\}') | ForEach-Object { $_.Value } | Sort-Object) -join ' '
    }

    # Scripts that load the table <Name>; each must keep the result in $text.
    function Get-TableUser([string]$Name) {
        @(Get-ChildItem -Path (Split-Path $script:CommonDir) -Recurse -Filter '*.ps1' -File |
            Where-Object { (Get-Content -LiteralPath $_.FullName -Raw) -match "Get-HardeningStringTable -Name '$Name'" })
    }
}

Describe 'String table <Name>' -ForEach $TableCases {
    BeforeAll {
        $script:en = Get-HardeningStringTable -Name $Name -Language en
        $script:bg = Get-HardeningStringTable -Name $Name -Language bg
    }

    It 'exists for both cultures' {
        foreach ($culture in 'en-US', 'bg-BG') {
            Join-Path $script:CommonDir "Localization\$culture\$Name.psd1" | Should -Exist
        }
    }

    It 'has the same keys in en and bg' {
        (@($script:bg.Keys) | Sort-Object) -join ',' | Should -Be ((@($script:en.Keys) | Sort-Object) -join ',')
    }

    It 'has no empty values' {
        foreach ($table in $script:en, $script:bg) {
            @($table.Keys | Where-Object { [string]::IsNullOrWhiteSpace($table[$_]) }) | Should -BeNullOrEmpty
        }
    }

    It 'uses the same placeholders in en and bg' {
        foreach ($key in $script:en.Keys) {
            Get-Placeholder $script:bg[$key] | Should -Be (Get-Placeholder $script:en[$key]) -Because $key
        }
    }

    It 'is saved as UTF-8 with BOM for Bulgarian' {
        $bytes = [System.IO.File]::ReadAllBytes((Join-Path $script:CommonDir "Localization\bg-BG\$Name.psd1"))
        ($bytes[0..2] -join ',') | Should -Be '239,187,191'
    }

    It 'matches the keys its scripts use, with none missing or unused' {
        $users = @(Get-TableUser $Name)
        $users.Count | Should -BeGreaterThan 0
        $used = @($users | ForEach-Object {
                [regex]::Matches((Get-Content -LiteralPath $_.FullName -Raw), '\$text\.(\w+)') | ForEach-Object { $_.Groups[1].Value }
            } | Sort-Object -Unique)
        ($used -join ',') | Should -Be ((@($script:en.Keys) | Sort-Object) -join ',')
    }
}

Describe 'Get-HardeningStringTable' {
    It 'follows -Language, not the Windows display language' {
        $before = [System.Threading.Thread]::CurrentThread.CurrentUICulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentUICulture = 'bg-BG'
            (Get-HardeningStringTable -Name 'Backup' -Language en).NoBackups | Should -Be 'No backups found.'
            [System.Threading.Thread]::CurrentThread.CurrentUICulture = 'en-US'
            (Get-HardeningStringTable -Name 'Backup' -Language bg).NoBackups | Should -Be 'Не са намерени архиви.'
        } finally {
            [System.Threading.Thread]::CurrentThread.CurrentUICulture = $before
        }
    }

    It 'throws for a table that does not exist' {
        { Get-HardeningStringTable -Name 'NoSuchTable' -Language en } | Should -Throw
    }

    It 'keeps the string tables in the remote (WinRM) stage' {
        . {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile(
                (Join-Path $script:CommonDir 'Invoke-Hardening.ps1'), [ref]$null, [ref]$null)
            $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-RemoteStageExcludedPath' }, $true)
            . ([scriptblock]::Create($fn.Extent.Text))
            Test-RemoteStageExcludedPath -RelativePath 'Common/Localization/bg-BG/Backup.psd1' | Should -BeFalse
        }
    }
}
