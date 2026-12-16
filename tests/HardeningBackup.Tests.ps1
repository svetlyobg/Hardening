#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Get-HardeningBackup.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Invoke-Hardening.ps1')

    function script:New-FakeRegistryBackup {
        param(
            [Parameter(Mandatory)][string]$Root,
            [Parameter(Mandatory)][string]$Name,
            [string]$Content
        )
        $path = Join-Path $Root $Name
        if (-not $PSBoundParameters.ContainsKey('Content')) {
            $Content = ConvertTo-Json -InputObject @(
                [ordered]@{ Path = 'HKLM\SOFTWARE\Policies\Test'; Name = 'Enabled'; Type = 'DWord'; Old = 0 }
                [ordered]@{ Path = 'HKCU\Software\Policies\Test'; Name = 'Mode'; Type = 'String'; Old = $null; Scope = 'DefaultUser'; RelativePath = 'Software\Policies\Test' }
            )
        }
        [IO.File]::WriteAllText($path, $Content, [Text.UTF8Encoding]::new($false))
        return $path
    }

    function script:New-FakePolicyBackup {
        param(
            [Parameter(Mandatory)][string]$Root,
            [Parameter(Mandatory)][string]$Name,
            [switch]$SkipAudit,
            [switch]$SkipSecpol,
            [string]$AuditContent,
            [string]$SecpolContent
        )
        $dir = Join-Path $Root $Name
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        if (-not $SkipAudit) {
            $aText = if ($PSBoundParameters.ContainsKey('AuditContent')) {
                $AuditContent
            } else {
                @(
                    'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value'
                    'HOST1,System,Credential Validation,{0CCE923F-69AE-11D9-BED3-505054503030},Success and Failure,,3'
                ) -join "`r`n"
            }
            [IO.File]::WriteAllText((Join-Path $dir 'audit.csv'), $aText, [Text.UTF8Encoding]::new($false))
        }
        if (-not $SkipSecpol) {
            $sText = if ($PSBoundParameters.ContainsKey('SecpolContent')) {
                $SecpolContent
            } else {
                @(
                    '[Unicode]'
                    'Unicode=yes'
                    '[System Access]'
                    'MinimumPasswordLength = 14'
                    'LockoutBadCount = 3'
                    '[Version]'
                    'signature="$CHICAGO$"'
                ) -join "`r`n"
            }
            [IO.File]::WriteAllText((Join-Path $dir 'secpol.inf'), $sText, [Text.UTF8Encoding]::new($false))
        }
        return $dir
    }

    function script:New-FakeModularBackup {
        param(
            [Parameter(Mandatory)][string]$Root,
            [Parameter(Mandatory)][string]$Name,
            [string]$ManifestContent
        )
        $dir = Join-Path $Root $Name
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $mText = if ($PSBoundParameters.ContainsKey('ManifestContent')) {
            $ManifestContent
        } else {
            [ordered]@{
                CreatedAt   = '2026-12-15T10:00:00Z'
                Environment = @{ Caption = 'Windows 11 Pro' }
                Entries     = @(
                    [ordered]@{ Provider = 'Service'; Id = 'SVC-1'; Target = 'Spooler'; Property = 'StartType'; PreviousState = @{ Exists = $true; StartType = 'Automatic' }; AppliedValue = 'Disabled' }
                )
            } | ConvertTo-Json -Depth 6
        }
        [IO.File]::WriteAllText((Join-Path $dir 'manifest.json'), $mText, [Text.UTF8Encoding]::new($false))
        return $dir
    }
}

Describe 'Backup management (Get-HardeningBackup.ps1)' {

    Context 'Get-HardeningBackup discovery, ordering, filtering, and warnings' {
        BeforeEach {
            $script:rootA = Join-Path $TestDrive ("bk-a-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:rootA -Force | Out-Null
            $null = New-FakeRegistryBackup -Root $script:rootA -Name 'backup-20261201-080000.json'
            $null = New-FakePolicyBackup   -Root $script:rootA -Name 'policy-backup-20261205-093000'
            $null = New-FakeModularBackup  -Root $script:rootA -Name 'modular-backup-20261210-141530'
            # Non-matching items must be ignored
            [IO.File]::WriteAllText((Join-Path $script:rootA 'notes.txt'), 'ignore', [Text.UTF8Encoding]::new($false))
            [IO.File]::WriteAllText((Join-Path $script:rootA 'backup-20261201-080000.json.tmp'), 'tmp', [Text.UTF8Encoding]::new($false))
            New-Item -ItemType Directory -Path (Join-Path $script:rootA 'report-20261210-141530') -Force | Out-Null
        }

        It 'detects all three engines, parses timestamps from names, sorts newest first, and ignores non-matching files' {
            $list = @(Get-HardeningBackup -Root @($script:rootA))
            $list.Count | Should -Be 3

            $list[0].Engine | Should -Be 'Modular'
            $list[0].Timestamp | Should -Be ([datetime]::new(2026, 12, 10, 14, 15, 30))
            $list[0].EntryCount | Should -Be 1
            $list[0].IsValid | Should -BeTrue

            $list[1].Engine | Should -Be 'Policy'
            $list[1].Timestamp | Should -Be ([datetime]::new(2026, 12, 5, 9, 30, 0))
            $list[1].EntryCount | Should -BeGreaterThan 0
            $list[1].IsValid | Should -BeTrue

            $list[2].Engine | Should -Be 'Registry'
            $list[2].Timestamp | Should -Be ([datetime]::new(2026, 12, 1, 8, 0, 0))
            $list[2].EntryCount | Should -Be 2
            # Leftover .tmp is NOT listed as a backup, but IS reported as a problem on its backup
            $list[2].IsValid | Should -BeFalse
            (@($list[2].Problems) -join ' ') | Should -Match '\.tmp'
        }

        It 'filters by -Engine' {
            $pol = @(Get-HardeningBackup -Root @($script:rootA) -Engine Policy)
            $pol.Count | Should -Be 1
            $pol[0].Engine | Should -Be 'Policy'
        }

        It 'warns without throwing when a root does not exist (EN and BG)' {
            $missing = Join-Path $TestDrive 'does-not-exist-root'
            $enWarns = @()
            $resEn = @(Get-HardeningBackup -Root @($missing) -Language en -WarningVariable enWarns -WarningAction SilentlyContinue)
            $resEn.Count | Should -Be 0
            $enWarns.Count | Should -Be 1
            "$($enWarns[0])" | Should -Match 'does not exist'

            $bgWarns = @()
            $resBg = @(Get-HardeningBackup -Root @($missing) -Language bg -WarningVariable bgWarns -WarningAction SilentlyContinue)
            $resBg.Count | Should -Be 0
            $bgWarns.Count | Should -Be 1
            "$($bgWarns[0])" | Should -Match 'не съществува'
        }
    }

    Context 'Test-HardeningBackupIntegrity (valid and broken cases, EN and BG)' {
        BeforeEach {
            $script:tRoot = Join-Path $TestDrive ("int-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:tRoot -Force | Out-Null
        }

        It 'accepts valid Registry, Policy, and Modular backups' {
            $regPath = New-FakeRegistryBackup -Root $script:tRoot -Name 'backup-20261210-100000.json'
            $polPath = New-FakePolicyBackup   -Root $script:tRoot -Name 'policy-backup-20261210-100000'
            $modPath = New-FakeModularBackup  -Root $script:tRoot -Name 'modular-backup-20261210-100000'

            (Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Registry'; Path = $regPath })).IsValid | Should -BeTrue
            (Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Policy';   Path = $polPath })).IsValid | Should -BeTrue
            (Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Modular';  Path = $modPath })).IsValid | Should -BeTrue
        }

        It 'rejects invalid Registry JSON, empty array, missing Path, and leftover .tmp (EN and BG)' {
            $badJson = New-FakeRegistryBackup -Root $script:tRoot -Name 'backup-20261210-100001.json' -Content '{ broken json'
            $r1En = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Registry'; Path = $badJson }) -Language en
            $r1Bg = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Registry'; Path = $badJson }) -Language bg
            $r1En.IsValid | Should -BeFalse
            (@($r1En.Problems) -join ' ') | Should -Match 'Invalid JSON'
            $r1Bg.IsValid | Should -BeFalse
            (@($r1Bg.Problems) -join ' ') | Should -Match 'Невалиден JSON'

            $emptyArr = New-FakeRegistryBackup -Root $script:tRoot -Name 'backup-20261210-100002.json' -Content '[]'
            $r2 = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Registry'; Path = $emptyArr }) -Language en
            $r2.IsValid | Should -BeFalse
            (@($r2.Problems) -join ' ') | Should -Match 'no entries'

            $noPath = New-FakeRegistryBackup -Root $script:tRoot -Name 'backup-20261210-100003.json' -Content '[{"Name":"Val","Type":"DWord","Old":1}]'
            $r3En = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Registry'; Path = $noPath }) -Language en
            $r3Bg = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Registry'; Path = $noPath }) -Language bg
            $r3En.IsValid | Should -BeFalse
            (@($r3En.Problems) -join ' ') | Should -Match 'Path'
            $r3Bg.IsValid | Should -BeFalse
            (@($r3Bg.Problems) -join ' ') | Should -Match 'Path'

            $withTmp = New-FakeRegistryBackup -Root $script:tRoot -Name 'backup-20261210-100004.json'
            [IO.File]::WriteAllText("$withTmp.tmp", 'partial', [Text.UTF8Encoding]::new($false))
            $r4En = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Registry'; Path = $withTmp }) -Language en
            $r4Bg = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Registry'; Path = $withTmp }) -Language bg
            $r4En.IsValid | Should -BeFalse
            (@($r4En.Problems) -join ' ') | Should -Match 'Leftover temporary file'
            $r4Bg.IsValid | Should -BeFalse
            (@($r4Bg.Problems) -join ' ') | Should -Match 'остатъчен временен файл'
        }

        It 'rejects Policy backup missing secpol.inf, invalid audit.csv header, or missing [Section]' {
            $noSec = New-FakePolicyBackup -Root $script:tRoot -Name 'policy-backup-20261210-110001' -SkipSecpol
            $r1En = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Policy'; Path = $noSec }) -Language en
            $r1Bg = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Policy'; Path = $noSec }) -Language bg
            $r1En.IsValid | Should -BeFalse
            (@($r1En.Problems) -join ' ') | Should -Match 'Missing secpol\.inf'
            $r1Bg.IsValid | Should -BeFalse
            (@($r1Bg.Problems) -join ' ') | Should -Match 'Липсва файл secpol\.inf'

            $badAudit = New-FakePolicyBackup -Root $script:tRoot -Name 'policy-backup-20261210-110002' -AuditContent 'not,a,valid,header'
            $r2 = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Policy'; Path = $badAudit }) -Language en
            $r2.IsValid | Should -BeFalse
            (@($r2.Problems) -join ' ') | Should -Match 'auditpol header'

            $badSec = New-FakePolicyBackup -Root $script:tRoot -Name 'policy-backup-20261210-110003' -SecpolContent 'MinimumPasswordLength = 14'
            $r3 = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Policy'; Path = $badSec }) -Language en
            $r3.IsValid | Should -BeFalse
            (@($r3.Problems) -join ' ') | Should -Match '\[Section\]'
        }

        It 'rejects Modular backup with empty Entries, unknown provider, leftover .tmp, or missing config snapshot' {
            $emptyMod = New-FakeModularBackup -Root $script:tRoot -Name 'modular-backup-20261210-120001' -ManifestContent '{"CreatedAt":"2026-12-10","Entries":[]}'
            $r1 = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Modular'; Path = $emptyMod }) -Language en
            $r1.IsValid | Should -BeFalse
            (@($r1.Problems) -join ' ') | Should -Match 'empty Entries'

            $unknownProv = New-FakeModularBackup -Root $script:tRoot -Name 'modular-backup-20261210-120002' -ManifestContent '{"Entries":[{"Provider":"NoSuchProvider","Id":"X-1"}]}'
            $r2 = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Modular'; Path = $unknownProv }) -Language en
            $r2.IsValid | Should -BeFalse
            (@($r2.Problems) -join ' ') | Should -Match 'unknown provider'

            $snapMod = New-FakeModularBackup -Root $script:tRoot -Name 'modular-backup-20261210-120003'
            $iisDir = Join-Path $snapMod 'iis-config'
            New-Item -ItemType Directory -Path $iisDir -Force | Out-Null
            $idxJson = [ordered]@{
                CreatedAt = '2026-12-10'
                Files     = @(
                    [ordered]@{ Path = 'C:\Windows\System32\inetsrv\config\applicationHost.config'; Existed = $true; Copy = '01-applicationHost.config' }
                )
            } | ConvertTo-Json -Depth 4
            [IO.File]::WriteAllText((Join-Path $iisDir 'index.json'), $idxJson, [Text.UTF8Encoding]::new($false))
            $r3En = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Modular'; Path = $snapMod }) -Language en
            $r3Bg = Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Modular'; Path = $snapMod }) -Language bg
            $r3En.IsValid | Should -BeFalse
            (@($r3En.Problems) -join ' ') | Should -Match '01-applicationHost\.config'
            $r3Bg.IsValid | Should -BeFalse
            (@($r3Bg.Problems) -join ' ') | Should -Match 'Липсващ IIS конфигурационен файл'

            # Once the snapshot file is present, it becomes valid
            [IO.File]::WriteAllText((Join-Path $iisDir '01-applicationHost.config'), '<configuration/>', [Text.UTF8Encoding]::new($false))
            (Test-HardeningBackupIntegrity -Backup ([pscustomobject]@{ Engine = 'Modular'; Path = $snapMod })).IsValid | Should -BeTrue
        }

        It 'rejects explicit backup paths that do not match the backup name pattern' {
            $badName = New-FakeRegistryBackup -Root $script:tRoot -Name 'custom-backup.json'
            { Confirm-HardeningRollbackBackup -Path $badName -Engine Registry -Language en } | Should -Throw '*naming pattern*'
            { Confirm-HardeningRollbackBackup -Path $badName -Engine Registry -Language bg } | Should -Throw '*формат*'
        }
    }

    Context 'Select-LatestHardeningBackup' {
        It 'skips a newer invalid backup and picks the newest valid one, or returns $null when none' {
            $root = Join-Path $TestDrive ("sel-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $root -Force | Out-Null
            $null = New-FakeRegistryBackup -Root $root -Name 'backup-20261201-100000.json'
            $null = New-FakeRegistryBackup -Root $root -Name 'backup-20261205-100000.json'
            $null = New-FakeRegistryBackup -Root $root -Name 'backup-20261210-100000.json' -Content '{ broken'

            $all = @(Get-HardeningBackup -Root @($root))
            $picked = Select-LatestHardeningBackup -Backups $all -Engine Registry
            $picked | Should -Not -BeNullOrEmpty
            $picked.Name | Should -Be 'backup-20261205-100000.json'

            Select-LatestHardeningBackup -Backups $all -Engine Policy | Should -BeNullOrEmpty
        }
    }

    Context 'Remove-HardeningBackup retention and safety' {
        BeforeEach {
            $script:rmRoot = Join-Path $TestDrive ("rm-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:rmRoot -Force | Out-Null
            $script:fixedNow = [datetime]::new(2026, 12, 16, 12, 0, 0)
        }

        It 'deletes only old backups, always keeps the newest per engine even when all are old, and respects -WhatIf' {
            # Registry: 2 old (100d, 60d) and 1 recent (5d) -> deletes 100d and 60d, keeps 5d
            $rOld1 = New-FakeRegistryBackup -Root $script:rmRoot -Name 'backup-20260901-100000.json'
            $rOld2 = New-FakeRegistryBackup -Root $script:rmRoot -Name 'backup-20261015-100000.json'
            $rNew  = New-FakeRegistryBackup -Root $script:rmRoot -Name 'backup-20261211-100000.json'
            # Policy: BOTH are old (100d, 60d) -> deletes 100d, MUST keep 60d as newest Policy backup
            $pOld1 = New-FakePolicyBackup -Root $script:rmRoot -Name 'policy-backup-20260901-100000'
            $pOld2 = New-FakePolicyBackup -Root $script:rmRoot -Name 'policy-backup-20261015-100000'

            $all = @(Get-HardeningBackup -Root @($script:rmRoot))

            # -WhatIf deletes nothing
            $wi = Remove-HardeningBackup -Backups $all -OlderThanDays 30 -AllowedRoots @($script:rmRoot) -Now $script:fixedNow -WhatIf
            @($wi.Deleted).Count | Should -Be 0
            Test-Path -LiteralPath $rOld1 | Should -BeTrue
            Test-Path -LiteralPath $pOld1 | Should -BeTrue

            # Actual run with -Confirm:$false
            $res = Remove-HardeningBackup -Backups $all -OlderThanDays 30 -AllowedRoots @($script:rmRoot) -Now $script:fixedNow -Confirm:$false
            @($res.Deleted).Count | Should -Be 3
            @($res.Kept).Count | Should -Be 2

            Test-Path -LiteralPath $rOld1 | Should -BeFalse
            Test-Path -LiteralPath $rOld2 | Should -BeFalse
            Test-Path -LiteralPath $rNew  | Should -BeTrue
            Test-Path -LiteralPath $pOld1 | Should -BeFalse
            Test-Path -LiteralPath $pOld2 | Should -BeTrue
        }

        It 'throws when -OlderThanDays is 0 or negative' {
            { Remove-HardeningBackup -Backups @() -OlderThanDays 0 -Confirm:$false } | Should -Throw '*at least 1*'
            { Remove-HardeningBackup -Backups @() -OlderThanDays 0 -Language bg -Confirm:$false } | Should -Throw '*поне 1*'
        }

        It 'refuses paths outside the scanned roots or with non-matching names' {
            $outsideDir = Join-Path $TestDrive ("out-{0}" -f [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $outsideDir -Force | Out-Null
            $outsideFile = New-FakeRegistryBackup -Root $outsideDir -Name 'backup-20260101-100000.json'
            $badNameFile = Join-Path $script:rmRoot 'important.json'
            [IO.File]::WriteAllText($badNameFile, 'keep', [Text.UTF8Encoding]::new($false))

            $tamperedRoot = [pscustomobject]@{
                Engine = 'Registry'; Name = 'backup-20260101-100000.json'; Path = $outsideFile
                Timestamp = [datetime]::new(2026, 1, 1, 10, 0, 0); Root = $script:rmRoot; IsValid = $true
            }
            { Remove-HardeningBackup -Backups @($tamperedRoot) -OlderThanDays 30 -AllowedRoots @($script:rmRoot) -Now $script:fixedNow -Confirm:$false } | Should -Throw '*outside*'
            Test-Path -LiteralPath $outsideFile | Should -BeTrue

            $tamperedName = [pscustomobject]@{
                Engine = 'Registry'; Name = 'important.json'; Path = $badNameFile
                Timestamp = [datetime]::new(2026, 1, 1, 10, 0, 0); Root = $script:rmRoot; IsValid = $true
            }
            { Remove-HardeningBackup -Backups @($tamperedName) -OlderThanDays 30 -AllowedRoots @($script:rmRoot) -Now $script:fixedNow -Confirm:$false } | Should -Throw '*pattern*'
            Test-Path -LiteralPath $badNameFile | Should -BeTrue
        }
    }

    Context 'Wrapper and Remote argument rules (Get-WrapperModeError, Get-RemoteModeError)' {
        It 'rejects -Latest without -Mode Rollback and -Latest combined with -BackupFile/-BackupDir' {
            Get-WrapperModeError -Mode Audit -Latest $true -Language en | Should -Match '-Mode Rollback'
            Get-WrapperModeError -Mode Audit -Latest $true -Language bg | Should -Match '-Mode Rollback'
            Get-WrapperModeError -Mode Rollback -Latest $true -BackupFile 'x.json' -Language en | Should -Match 'cannot be combined'
            Get-WrapperModeError -Mode Rollback -Latest $true -BackupDir 'x' -Language bg | Should -Match 'не може да се комбинира'
            Get-WrapperModeError -Mode Rollback -Latest $true | Should -BeNullOrEmpty
        }

        It 'enforces mutual exclusivity for -ListBackups and -RemoveBackupsOlderThan' {
            Get-WrapperModeError -ListBackups $true -Review $true -Language en | Should -Match 'mutually exclusive'
            Get-WrapperModeError -ListBackups $true -Mode Rollback -Language bg | Should -Match 'взаимно изключващи'
            Get-WrapperModeError -HasRemoveBackupsOlderThan $true -RemoveBackupsOlderThan 30 -ExportIntune $true | Should -Match 'mutually exclusive'
            Get-WrapperModeError -HasRemoveBackupsOlderThan $true -RemoveBackupsOlderThan 0 | Should -Match 'at least 1'
            Get-WrapperModeError -Mode Apply -ListBackups $true | Should -Match '-Mode Apply'
            Get-WrapperModeError -ListBackups $true | Should -BeNullOrEmpty
            Get-WrapperModeError -HasRemoveBackupsOlderThan $true -RemoveBackupsOlderThan 30 | Should -BeNullOrEmpty
        }

        It 'accepts remote Rollback -Latest on one target and rejects invalid remote combinations' {
            Get-RemoteModeError -Mode Rollback -TargetCount 1 -Latest $true | Should -BeNullOrEmpty
            Get-RemoteModeError -Mode Rollback -TargetCount 2 -Latest $true | Should -Match 'exactly one target'
            Get-RemoteModeError -Mode Rollback -TargetCount 1 -Latest $true -BackupFile 'x.json' | Should -Match 'cannot be combined'
            Get-RemoteModeError -Mode Audit -TargetCount 1 -Latest $true | Should -Match '-Mode Rollback'
            Get-RemoteModeError -Mode Audit -TargetCount 1 -Unsupported $true -Language en | Should -Match '-ListBackups'
            Get-RemoteModeError -Mode Audit -TargetCount 1 -Unsupported $true -Language bg | Should -Match '-ListBackups'
        }
    }

    Context 'Relative paths resolve against the PowerShell location, not the process directory' {
        BeforeEach {
            # cd into the test folder but point the process working directory elsewhere: the two differ
            # in an interactive session after Set-Location, which [IO.Path]::GetFullPath alone gets wrong
            $script:relBase = Join-Path $TestDrive ("rel-{0}" -f [guid]::NewGuid().ToString('N'))
            $script:relRoot = Join-Path $script:relBase 'bk'
            $script:otherDir = Join-Path $script:relBase 'elsewhere'
            New-Item -ItemType Directory -Path $script:relRoot, $script:otherDir -Force | Out-Null
            $script:savedProcessDir = [Environment]::CurrentDirectory
            Push-Location -LiteralPath $script:relBase
            [Environment]::CurrentDirectory = $script:otherDir
        }
        AfterEach {
            [Environment]::CurrentDirectory = $script:savedProcessDir
            Pop-Location
        }

        It 'Resolve-HardeningBackupFullPath uses the current location' {
            Resolve-HardeningBackupFullPath -Path '.\bk' | Should -Be $script:relRoot
            Resolve-HardeningBackupFullPath -Path 'bk\..\bk\backup-20261201-100000.json' | Should -Be (Join-Path $script:relRoot 'backup-20261201-100000.json')
            Resolve-HardeningBackupFullPath -Path $script:relRoot | Should -Be $script:relRoot
        }

        It 'Get-HardeningBackup finds backups under a relative -Root' {
            $null = New-FakeRegistryBackup -Root $script:relRoot -Name 'backup-20261201-100000.json'
            $found = @(Get-HardeningBackup -Root @('.\bk') -WarningAction SilentlyContinue)
            $found.Count | Should -Be 1
            $found[0].Root | Should -Be $script:relRoot
            $found[0].IsValid | Should -BeTrue
        }

        It 'Remove-HardeningBackup deletes inside a relative root and nowhere else' {
            $old = New-FakeRegistryBackup -Root $script:relRoot -Name 'backup-20260901-100000.json'
            $new = New-FakeRegistryBackup -Root $script:relRoot -Name 'backup-20261211-100000.json'
            # a same-named backup in the process directory must never be touched
            $decoyDir = Join-Path $script:otherDir 'bk'
            New-Item -ItemType Directory -Path $decoyDir -Force | Out-Null
            $decoy = New-FakeRegistryBackup -Root $decoyDir -Name 'backup-20260901-100000.json'

            $all = @(Get-HardeningBackup -Root @('.\bk'))
            $res = Remove-HardeningBackup -Backups $all -OlderThanDays 30 -AllowedRoots @('.\bk') -Now ([datetime]::new(2026, 12, 16)) -Confirm:$false
            @($res.Deleted).Count | Should -Be 1
            Test-Path -LiteralPath $old | Should -BeFalse
            Test-Path -LiteralPath $new | Should -BeTrue
            Test-Path -LiteralPath $decoy | Should -BeTrue
        }

        It 'accepts a valid modular backup given as a relative -BackupDir (snapshot check)' {
            $mod = New-FakeModularBackup -Root $script:relRoot -Name 'modular-backup-20261210-120003'
            $iisDir = Join-Path $mod 'iis-config'
            New-Item -ItemType Directory -Path $iisDir -Force | Out-Null
            $idxJson = [ordered]@{
                Files = @([ordered]@{ Path = 'C:\Windows\System32\inetsrv\config\applicationHost.config'; Existed = $true; Copy = '01-applicationHost.config' })
            } | ConvertTo-Json -Depth 4
            [IO.File]::WriteAllText((Join-Path $iisDir 'index.json'), $idxJson, [Text.UTF8Encoding]::new($false))
            [IO.File]::WriteAllText((Join-Path $iisDir '01-applicationHost.config'), '<configuration/>', [Text.UTF8Encoding]::new($false))

            $check = Confirm-HardeningRollbackBackup -Path '.\bk\modular-backup-20261210-120003' -Engine Modular
            $check.IsValid | Should -BeTrue
        }
    }
}
