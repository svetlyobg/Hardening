#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'tests\vm\Invoke-VmRoundTrip.ps1')

    function Get-TestRow {
        param([string]$Id, [string]$State, [string]$Current, [string]$Set = 'OS', [string]$Engine = 'Registry', [string]$Setting = '')
        if (-not $Setting) { $Setting = "HKLM\SOFTWARE\Test\$Id" }
        [pscustomobject]@{ Engine = $Engine; Set = $Set; Id = $Id; Setting = $Setting; State = $State; Current = $Current }
    }
}

Describe 'VM round-trip verification (tests/vm/Invoke-VmRoundTrip.ps1)' {

    Context 'Host safety gate (Test-RoundTripHostAllowed)' {
        It 'allows an elevated virtual machine' {
            (Test-RoundTripHostAllowed -IsVirtual $true -IsElevated $true -AllowPhysicalHost $false -WhatIfMode $false).Allowed | Should -BeTrue
        }
        It 'refuses a non-elevated session with a bilingual reason' {
            $en = Test-RoundTripHostAllowed -IsVirtual $true -IsElevated $false -AllowPhysicalHost $false -WhatIfMode $false -Language en
            $en.Allowed | Should -BeFalse
            $en.Reason | Should -Match 'Administrator'
            (Test-RoundTripHostAllowed -IsVirtual $true -IsElevated $false -AllowPhysicalHost $false -WhatIfMode $false -Language bg).Reason | Should -Match 'администратор'
        }
        It 'refuses a physical host unless -AllowPhysicalHost is given' {
            $res = Test-RoundTripHostAllowed -IsVirtual $false -IsElevated $true -AllowPhysicalHost $false -WhatIfMode $false
            $res.Allowed | Should -BeFalse
            $res.Reason | Should -Match 'virtual machine'
            (Test-RoundTripHostAllowed -IsVirtual $false -IsElevated $true -AllowPhysicalHost $true -WhatIfMode $false).Allowed | Should -BeTrue
        }
        It 'always allows -WhatIf (read-only dry run)' {
            (Test-RoundTripHostAllowed -IsVirtual $false -IsElevated $false -AllowPhysicalHost $false -WhatIfMode $true).Allowed | Should -BeTrue
        }
    }

    Context 'Row keys and state comparison (Compare-RoundTripState)' {
        It 'builds a case-insensitive Engine|Set|Id|Setting key' {
            $k1 = Get-RoundTripRowKey -Row (Get-TestRow -Id 'V-1' -State OK -Current 1 -Setting 'HKLM\A\B')
            $k2 = Get-RoundTripRowKey -Row (Get-TestRow -Id 'v-1' -State OK -Current 1 -Setting 'hklm\a\b')
            $k1 | Should -Be $k2
            $k1 | Should -Be 'registry|os|v-1|hklm\a\b'
        }
        It 'reports no differences when the rollback restored every row exactly' {
            $before = @((Get-TestRow -Id 'V-1' -State DIFF -Current '0'), (Get-TestRow -Id 'V-2' -State OK -Current '1'))
            $after = @((Get-TestRow -Id 'V-2' -State OK -Current '1'), (Get-TestRow -Id 'V-1' -State DIFF -Current '0'))
            @(Compare-RoundTripState -Before $before -After $after).Count | Should -Be 0
        }
        It 'reports a single changed row (5.1-safe count) with before and after values' {
            $before = @((Get-TestRow -Id 'V-1' -State DIFF -Current '0'), (Get-TestRow -Id 'V-2' -State OK -Current '1'))
            $after = @((Get-TestRow -Id 'V-1' -State OK -Current '1'), (Get-TestRow -Id 'V-2' -State OK -Current '1'))
            $d = @(Compare-RoundTripState -Before $before -After $after)
            $d.Count | Should -Be 1
            $d[0].Kind | Should -Be 'Changed'
            $d[0].Id | Should -Be 'V-1'
            $d[0].BeforeCurrent | Should -Be '0'
            $d[0].AfterCurrent | Should -Be '1'
        }
        It 'treats a value that only differs in letter case as changed' {
            $d = @(Compare-RoundTripState -Before @(Get-TestRow -Id 'V-1' -State DIFF -Current 'abc') -After @(Get-TestRow -Id 'V-1' -State DIFF -Current 'ABC'))
            $d.Count | Should -Be 1
        }
        It 'reports missing and added rows' {
            $before = @((Get-TestRow -Id 'V-1' -State OK -Current '1'), (Get-TestRow -Id 'V-2' -State OK -Current '1'))
            $after = @((Get-TestRow -Id 'V-1' -State OK -Current '1'), (Get-TestRow -Id 'V-3' -State OK -Current '1'))
            $d = @(Compare-RoundTripState -Before $before -After $after)
            ($d | Where-Object Kind -eq 'Missing').Id | Should -Be 'V-2'
            ($d | Where-Object Kind -eq 'Added').Id | Should -Be 'V-3'
        }
        It 'keeps repeated keys apart (multi-instance rows) and honours -IgnoreId' {
            $before = @(
                (Get-TestRow -Id 'MOD-1' -Engine Modular -State DIFF -Current 'a' -Setting 'X'),
                (Get-TestRow -Id 'MOD-1' -Engine Modular -State DIFF -Current 'b' -Setting 'X'),
                (Get-TestRow -Id 'NOISY' -State OK -Current '1')
            )
            $after = @(
                (Get-TestRow -Id 'MOD-1' -Engine Modular -State DIFF -Current 'a' -Setting 'X'),
                (Get-TestRow -Id 'MOD-1' -Engine Modular -State OK -Current 'c' -Setting 'X'),
                (Get-TestRow -Id 'NOISY' -State OK -Current '2')
            )
            $d = @(Compare-RoundTripState -Before $before -After $after -IgnoreId 'NOISY')
            $d.Count | Should -Be 1
            $d[0].BeforeCurrent | Should -Be 'b'
        }
    }

    Context 'Apply statistics (Get-RoundTripApplyStat)' {
        It 'counts DIFF rows, fixed rows, still-DIFF rows, applied and FAILED rows' {
            $before = @(
                (Get-TestRow -Id 'V-1' -State DIFF -Current '0'),
                (Get-TestRow -Id 'V-2' -State DIFF -Current '0'),
                (Get-TestRow -Id 'V-3' -State OK -Current '1')
            )
            $applyRows = @(
                (Get-TestRow -Id 'V-1' -State APPLIED -Current '1'),
                (Get-TestRow -Id 'V-2' -State FAILED -Current '0'),
                (Get-TestRow -Id 'V-3' -State OK -Current '1')
            )
            $afterApply = @(
                (Get-TestRow -Id 'V-1' -State OK -Current '1'),
                (Get-TestRow -Id 'V-2' -State DIFF -Current '0'),
                (Get-TestRow -Id 'V-3' -State OK -Current '1')
            )
            $s = Get-RoundTripApplyStat -Before $before -ApplyRows $applyRows -AfterApply $afterApply
            $s.RowsBefore | Should -Be 3
            $s.DiffBefore | Should -Be 2
            $s.Applied | Should -Be 1
            $s.Fixed | Should -Be 1
            $s.StillDiff | Should -Be 1
            $s.Failed | Should -Be 1
            $s.FailedIds | Should -Be @('V-2')
        }
    }

    Context 'Backup discovery (Find-NewHardeningBackup)' {
        BeforeAll {
            $script:items = @(
                [pscustomobject]@{ Name = 'backup-20261201-100000.json'; FullName = 'C:\c\backup-20261201-100000.json' },
                [pscustomobject]@{ Name = 'backup-20261215-120000.json'; FullName = 'C:\c\backup-20261215-120000.json' },
                [pscustomobject]@{ Name = 'backup-20261215-120000.json.tmp'; FullName = 'C:\c\backup-20261215-120000.json.tmp' },
                [pscustomobject]@{ Name = 'policy-backup-20261215-120001'; FullName = 'C:\c\policy-backup-20261215-120001' },
                [pscustomobject]@{ Name = 'modular-backup-20261215-120002'; FullName = 'C:\c\modular-backup-20261215-120002' }
            )
        }
        It 'returns only the backup created during this Apply, per engine' {
            $old = @('backup-20261201-100000.json')
            Find-NewHardeningBackup -Engine Registry -BeforeNames $old -AfterItems $script:items | Should -Be 'C:\c\backup-20261215-120000.json'
            Find-NewHardeningBackup -Engine Policy -BeforeNames $old -AfterItems $script:items | Should -Be 'C:\c\policy-backup-20261215-120001'
            Find-NewHardeningBackup -Engine Modular -BeforeNames $old -AfterItems $script:items | Should -Be 'C:\c\modular-backup-20261215-120002'
        }
        It 'returns $null when Apply created no new backup' {
            $all = @($script:items | ForEach-Object { $_.Name })
            Find-NewHardeningBackup -Engine Registry -BeforeNames $all -AfterItems $script:items | Should -BeNullOrEmpty
        }
    }

    Context 'Verdict (Get-RoundTripVerdict)' {
        BeforeAll {
            $script:goodStat = [pscustomobject]@{ RowsBefore = 10; DiffBefore = 4; Applied = 4; Fixed = 4; StillDiff = 0; Failed = 0; FailedIds = @() }
        }
        It 'is PASS for an exact round trip' {
            (Get-RoundTripVerdict -BackupFound $true -Stat $script:goodStat).Verdict | Should -Be 'PASS'
        }
        It 'is FAIL when rows differ after Rollback' {
            $d = @([pscustomobject]@{ Kind = 'Changed'; Id = 'V-1' })
            $v = Get-RoundTripVerdict -BackupFound $true -Stat $script:goodStat -Differences $d -Language bg
            $v.Verdict | Should -Be 'FAIL'
            $v.Failures[0] | Should -Match 'Rollback'
        }
        It 'is FAIL when Apply or Rollback threw, or Apply changed settings without a backup' {
            (Get-RoundTripVerdict -ApplyError 'boom' -BackupFound $true -Stat $script:goodStat).Verdict | Should -Be 'FAIL'
            (Get-RoundTripVerdict -RollbackError 'Rollback INCOMPLETE' -BackupFound $true -Stat $script:goodStat).Verdict | Should -Be 'FAIL'
            (Get-RoundTripVerdict -BackupFound $false -Stat $script:goodStat).Failures | Should -Match 'no new backup'
        }
        It 'is WARN when Apply left FAILED rows or there was nothing to change' {
            $failedStat = [pscustomobject]@{ RowsBefore = 10; DiffBefore = 4; Applied = 3; Fixed = 3; StillDiff = 1; Failed = 1; FailedIds = @('V-9') }
            $v = Get-RoundTripVerdict -BackupFound $true -Stat $failedStat
            $v.Verdict | Should -Be 'WARN'
            $v.Warnings[0] | Should -Match 'V-9'
            $nothing = [pscustomobject]@{ RowsBefore = 10; DiffBefore = 0; Applied = 0; Fixed = 0; StillDiff = 0; Failed = 0; FailedIds = @() }
            (Get-RoundTripVerdict -BackupFound $false -Stat $nothing).Verdict | Should -Be 'WARN'
        }
        It 'is FAIL when a config file was not restored exactly, even if every row matches' {
            $fd = @([pscustomobject]@{ Kind = 'Changed'; Path = 'C:\Windows\System32\inetsrv\config\applicationHost.config' })
            $v = Get-RoundTripVerdict -BackupFound $true -Stat $script:goodStat -FileDifferences $fd
            $v.Verdict | Should -Be 'FAIL'
            $v.Failures[0] | Should -Match 'applicationHost\.config'
            (Get-RoundTripVerdict -BackupFound $true -Stat $script:goodStat -FileDifferences $fd -Language bg).Failures[0] | Should -Match 'Rollback'
        }
    }

    Context 'Config file comparison (Compare-RoundTripFileState)' {
        It 'reports changed, created and deleted files and ignores identical ones' {
            $before = @(
                [pscustomobject]@{ Path = 'C:\cfg\applicationHost.config'; Exists = $true; Hash = 'AAA' },
                [pscustomobject]@{ Path = 'C:\site\web.config'; Exists = $false; Hash = $null },
                [pscustomobject]@{ Path = 'C:\cfg\redirection.config'; Exists = $true; Hash = 'CCC' },
                [pscustomobject]@{ Path = 'C:\cfg\administration.config'; Exists = $true; Hash = 'DDD' }
            )
            $after = @(
                [pscustomobject]@{ Path = 'c:\CFG\applicationHost.config'; Exists = $true; Hash = 'BBB' },
                [pscustomobject]@{ Path = 'C:\site\web.config'; Exists = $true; Hash = 'EEE' },
                [pscustomobject]@{ Path = 'C:\cfg\redirection.config'; Exists = $false; Hash = $null },
                [pscustomobject]@{ Path = 'C:\cfg\administration.config'; Exists = $true; Hash = 'DDD' }
            )
            $d = @(Compare-RoundTripFileState -Before $before -After $after)
            $d.Count | Should -Be 3
            ($d | Where-Object Path -eq 'C:\cfg\applicationHost.config').Kind | Should -Be 'Changed'
            ($d | Where-Object Path -eq 'C:\site\web.config').Kind | Should -Be 'Created'
            ($d | Where-Object Path -eq 'C:\cfg\redirection.config').Kind | Should -Be 'Deleted'
        }
        It 'returns nothing when no files are watched (IIS not installed)' {
            @(Compare-RoundTripFileState -Before @() -After @()).Count | Should -Be 0
        }
    }

    Context 'Markdown summary (ConvertTo-RoundTripMarkdown)' {
        It 'renders the run header, the results table and the differing rows' {
            $run = [pscustomobject]@{ ComputerName = 'VM-W11'; TargetOS = 'Windows11'; Profile = 'Basic'; Commit = 'abc1234' }
            $res = [pscustomobject]@{
                Engine = 'Registry'; Verdict = 'FAIL'
                ApplyStat = [pscustomobject]@{ RowsBefore = 2; DiffBefore = 1; Applied = 1; Fixed = 1; StillDiff = 0; Failed = 0 }
                Differences = @([pscustomobject]@{ Kind = 'Changed'; Set = 'OS'; Id = 'V-1'; Setting = 'HKLM\A|B'; BeforeState = 'DIFF'; BeforeCurrent = '0'; AfterState = 'OK'; AfterCurrent = '1' })
                Failures = @('1 row(s) after Rollback differ from the original state.'); Warnings = @()
            }
            $md = ConvertTo-RoundTripMarkdown -Run $run -Results @($res)
            $md | Should -Match '# Hardening VM round trip - VM-W11'
            $md | Should -Match '\| Registry \| \*\*FAIL\*\* \| 2 \| 1 \| 1 \| 1 \| 0 \| 0 \| 1 \|'
            $md | Should -Match '\| Changed \| OS \| V-1 \| HKLM\\A/B \| DIFF 0 \| OK 1 \|'
        }
        It 'lists config files that were not restored' {
            $run = [pscustomobject]@{ ComputerName = 'VM-S25' }
            $res = [pscustomobject]@{
                Engine = 'Modular'; Verdict = 'FAIL'; ApplyStat = $null; Differences = @()
                FileDifferences = @([pscustomobject]@{ Kind = 'Created'; Path = 'C:\inetpub\wwwroot\web.config' })
                Failures = @('1 config file(s) not restored exactly after Rollback'); Warnings = @()
            }
            $md = ConvertTo-RoundTripMarkdown -Run $run -Results @($res)
            $md | Should -Match '\| C:\\inetpub\\wwwroot\\web\.config \| Created \|'
        }
    }
}
