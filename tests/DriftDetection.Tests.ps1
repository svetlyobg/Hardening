#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Invoke-HardeningDriftCheck.ps1')

    function script:New-TestRow {
        param(
            [string]$Id = 'V-100',
            [string]$StigId = 'WN11-CC-000100',
            [string]$Severity = 'CAT2',
            [string]$Engine = 'Registry',
            [string]$Set = 'OS',
            [string]$Setting = 'HKLM\Software\Test\Val',
            [string]$State = 'OK',
            [string]$Current = '1',
            [string]$Wanted = '1'
        )
        return [pscustomobject]@{
            Engine   = $Engine
            Set      = $Set
            Id       = $Id
            StigId   = $StigId
            Severity = $Severity
            State    = $State
            Setting  = $Setting
            Current  = $Current
            Wanted   = $Wanted
        }
    }
}

Describe 'Scheduled Drift Detection (Invoke-HardeningDriftCheck.ps1)' {

    Context 'Compare-HardeningDriftState' {
        It 'treats a missing previous state as first run with no NewDrift, unless -ReportAllDiff is set' {
            $curr = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-1' -State 'OK')
                (New-TestRow -Id 'V-2' -State 'DIFF' -Severity 'CAT1' -Current '0' -Wanted '1')
                (New-TestRow -Id 'V-3' -State 'EXCEPTION')
            )

            $cmp = Compare-HardeningDriftState -Previous $null -Current $curr
            $cmp.IsFirstRun | Should -BeTrue
            @($cmp.NewDrift).Count | Should -Be 0
            @($cmp.Resolved).Count | Should -Be 0
            @($cmp.StillDrifted).Count | Should -Be 0
            @($cmp.AllDiff).Count | Should -Be 1
            @($cmp.DriftEvents).Count | Should -Be 0
            $cmp.TotalCount | Should -Be 3
            $cmp.OkCount | Should -Be 1
            $cmp.DiffCount | Should -Be 1
            $cmp.ExceptedCount | Should -Be 1

            $cmpAll = Compare-HardeningDriftState -Previous $null -Current $curr -ReportAllDiff
            $cmpAll.IsFirstRun | Should -BeTrue
            @($cmpAll.NewDrift).Count | Should -Be 0
            @($cmpAll.DriftEvents).Count | Should -Be 1
            $cmpAll.DriftEvents[0].Id | Should -Be 'V-2'
        }

        It 'detects NewDrift from OK, EXCEPTION, NOT_APPLICABLE, and newly added rules' {
            $prev = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-OK'   -State 'OK'             -Setting 'S1')
                (New-TestRow -Id 'V-EXC'  -State 'EXCEPTION'      -Setting 'S2')
                (New-TestRow -Id 'V-NA'   -State 'NOT_APPLICABLE' -Setting 'S3')
                (New-TestRow -Id 'V-GONE' -State 'DIFF'           -Setting 'S4')
            )
            $curr = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-OK'  -State 'DIFF'   -Severity 'CAT1' -Setting 'S1' -Current '0' -Wanted '1')
                (New-TestRow -Id 'V-EXC' -State 'DIFF'   -Severity 'CAT2' -Setting 'S2' -Current '0' -Wanted '1')
                (New-TestRow -Id 'V-NA'  -State 'FAILED' -Severity 'CAT3' -Setting 'S3' -Current '0' -Wanted '1')
                (New-TestRow -Id 'V-NEW' -State 'DIFF'   -Severity 'CAT2' -Setting 'S5' -Current '0' -Wanted '1')
            )

            $cmp = Compare-HardeningDriftState -Previous $prev -Current $curr
            $cmp.IsFirstRun | Should -BeFalse
            @($cmp.NewDrift).Count | Should -Be 4
            (@($cmp.NewDrift | ForEach-Object { $_.Id }) | Sort-Object) | Should -Be @('V-EXC', 'V-NA', 'V-NEW', 'V-OK')
            ($cmp.NewDrift | Where-Object { $_.Id -eq 'V-NEW' }).PreviousState | Should -Be 'NONE'
            ($cmp.NewDrift | Where-Object { $_.Id -eq 'V-EXC' }).PreviousState | Should -Be 'EXCEPTION'
            @($cmp.Resolved).Count | Should -Be 0
            @($cmp.StillDrifted).Count | Should -Be 0
        }

        It 'tracks Resolved (DIFF->OK), StillDrifted (DIFF->DIFF), and ignores removed rules' {
            $prev = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-RES'   -State 'DIFF'   -Setting 'S1')
                (New-TestRow -Id 'V-STILL' -State 'DIFF'   -Setting 'S2')
                (New-TestRow -Id 'V-FAIL'  -State 'FAILED' -Setting 'S3')
                (New-TestRow -Id 'V-REM'   -State 'DIFF'   -Setting 'S4')
            )
            $curr = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-RES'   -State 'OK'   -Setting 'S1')
                (New-TestRow -Id 'V-STILL' -State 'DIFF' -Setting 'S2')
                (New-TestRow -Id 'V-FAIL'  -State 'OK'   -Setting 'S3')
            )

            $cmp = Compare-HardeningDriftState -Previous $prev -Current $curr
            @($cmp.NewDrift).Count | Should -Be 0
            @($cmp.Resolved).Count | Should -Be 2
            (@($cmp.Resolved | ForEach-Object { $_.Id }) | Sort-Object) | Should -Be @('V-FAIL', 'V-RES')
            @($cmp.StillDrifted).Count | Should -Be 1
            $cmp.StillDrifted[0].Id | Should -Be 'V-STILL'
            @($cmp.DriftEvents).Count | Should -Be 0

            $cmpAll = Compare-HardeningDriftState -Previous $prev -Current $curr -ReportAllDiff
            @($cmpAll.DriftEvents).Count | Should -Be 1
            $cmpAll.DriftEvents[0].Id | Should -Be 'V-STILL'
        }

        It 'tracks the same Id with two different settings independently' {
            $prev = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-DUP' -Setting 'HKLM\Key\ValueA' -State 'OK')
                (New-TestRow -Id 'V-DUP' -Setting 'HKLM\Key\ValueB' -State 'OK')
            )
            $curr = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-DUP' -Setting 'HKLM\Key\ValueA' -State 'OK')
                (New-TestRow -Id 'V-DUP' -Setting 'HKLM\Key\ValueB' -State 'DIFF' -Current '0' -Wanted '1')
            )

            $cmp = Compare-HardeningDriftState -Previous $prev -Current $curr
            $cmp.TotalCount | Should -Be 2
            @($cmp.NewDrift).Count | Should -Be 1
            $cmp.NewDrift[0].Setting | Should -Be 'HKLM\Key\ValueB'
        }
    }

    Context 'State file persistence and corruption handling' {
        It 'round-trips state atomically without leaving .tmp files behind' {
            $dir = Join-Path $TestDrive 'state-rt'
            $path = Join-Path $dir 'drift-state.json'
            $doc = ConvertTo-HardeningDriftStateDocument -Machine 'SRV01' -TargetOS 'Server2025' -ProfileName 'Recommended' -Engines @('Registry', 'Modular') -Rows @(
                (New-TestRow -Id 'V-10' -Setting 'HKLM\A\B' -State 'OK' -Current '1' -Wanted '1')
                (New-TestRow -Id 'V-20' -Setting 'HKLM\A\C' -State 'DIFF' -Current '0' -Wanted '1')
            )

            Save-HardeningDriftState -StateDocument $doc -StatePath $path
            Test-Path -LiteralPath $path | Should -BeTrue
            @(Get-ChildItem -LiteralPath $dir -Filter '*.tmp*').Count | Should -Be 0

            $loaded = Read-HardeningDriftState -StatePath $path
            $loaded.IsFirstRun | Should -BeFalse
            $loaded.Corrupted | Should -BeFalse
            $loaded.State.SchemaVersion | Should -Be 1

            $cmp = Compare-HardeningDriftState -Previous $loaded.State -Current $doc
            @($cmp.NewDrift).Count | Should -Be 0
            @($cmp.StillDrifted).Count | Should -Be 1
        }

        It 'treats corrupt JSON or unsupported SchemaVersion as first run and keeps a .bad- copy' {
            $dir = Join-Path $TestDrive 'state-bad'
            New-Item -ItemType Directory -Force -Path $dir | Out-Null
            $path = Join-Path $dir 'drift-state.json'
            [IO.File]::WriteAllText($path, '{not valid json', [Text.UTF8Encoding]::new($false))

            $loaded = Read-HardeningDriftState -StatePath $path -Language en
            $loaded.IsFirstRun | Should -BeTrue
            $loaded.Corrupted | Should -BeTrue
            $loaded.Warning | Should -Match 'corrupt|incompatible'
            $loaded.BackupBadPath | Should -Match 'drift-state\.json\.bad-'
            Test-Path -LiteralPath $loaded.BackupBadPath | Should -BeTrue
            Test-Path -LiteralPath $path | Should -BeFalse

            # Unsupported SchemaVersion
            [IO.File]::WriteAllText($path, '{"SchemaVersion":99,"Rules":{}}', [Text.UTF8Encoding]::new($false))
            $loaded2 = Read-HardeningDriftState -StatePath $path -Language bg
            $loaded2.IsFirstRun | Should -BeTrue
            $loaded2.Corrupted | Should -BeTrue
            $loaded2.Warning | Should -Match 'повреден|несъвместим'
            Test-Path -LiteralPath $loaded2.BackupBadPath | Should -BeTrue
        }

        It 'does not save state when an engine failed' {
            Mock Test-HardeningEventSource { return $true }
            Mock Write-HardeningDriftEvent { }

            $dir = Join-Path $TestDrive 'state-err'
            $path = Join-Path $dir 'drift-state.json'
            $res = Invoke-HardeningDriftCheckCore `
                -Rows @((New-TestRow -Id 'V-1' -State 'OK')) `
                -EngineErrors @([pscustomobject]@{ Engine = 'Policy'; Message = 'secedit failed' }) `
                -ExecutedEngines @('Registry') `
                -SelectedEngines @('Registry', 'Policy') `
                -StatePath $path `
                -TargetOS 'Windows11' `
                -NoEventLog `
                -WarningAction SilentlyContinue

            $res.StateSaved | Should -BeFalse
            $res.ExitCode | Should -Be 2
            Test-Path -LiteralPath $path | Should -BeFalse
        }
    }

    Context 'Event Log message formatting, severity mapping, and truncation' {
        It 'formats exact English Key: value lines, maps CAT1 to Error and others to Warning, and stays English under -Language bg' {
            $prev = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-253284' -StigId 'WN11-CC-000001' -Severity 'CAT1' -Setting 'HKLM\S\A' -State 'OK' -Current '1' -Wanted '1')
                (New-TestRow -Id 'V-253285' -StigId 'WN11-CC-000002' -Severity 'CAT2' -Setting 'HKLM\S\B' -State 'OK' -Current '1' -Wanted '1')
                (New-TestRow -Id 'V-253286' -StigId 'WN11-CC-000003' -Severity 'CAT2' -Setting 'HKLM\S\C' -State 'DIFF' -Current '0' -Wanted '1')
            )
            $curr = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-253284' -StigId 'WN11-CC-000001' -Severity 'CAT1' -Setting 'HKLM\S\A' -State 'DIFF' -Current '0' -Wanted '1')
                (New-TestRow -Id 'V-253285' -StigId 'WN11-CC-000002' -Severity 'CAT2' -Setting 'HKLM\S\B' -State 'DIFF' -Current '0' -Wanted '1')
                (New-TestRow -Id 'V-253286' -StigId 'WN11-CC-000003' -Severity 'CAT2' -Setting 'HKLM\S\C' -State 'OK'   -Current '1' -Wanted '1')
            )
            $cmp = Compare-HardeningDriftState -Previous $prev -Current $curr
            $batch = @(Get-HardeningDriftEventBatch -Comparison $cmp -Machine 'WKSTN01' -TargetOS 'Windows11' -ProfileName 'Recommended' -Engines @('Registry') -StatePath 'C:\ProgramData\Hardening\Drift\drift-state.json' -MaxRuleEvents 50)

            $ev4100 = $batch | Where-Object { $_.EventId -eq 4100 }
            $ev4100Lines = @($ev4100.Message -split "`r?`n")
            $ev4100.EntryType | Should -Be 'Information'
            $ev4100Lines | Should -Contain 'Machine: WKSTN01'
            $ev4100Lines | Should -Contain 'TargetOS: Windows11'
            $ev4100Lines | Should -Contain 'Profile: Recommended'
            $ev4100Lines | Should -Contain 'NewDrift: 2'
            $ev4100Lines | Should -Contain 'Resolved: 1'

            $evCat1 = $batch | Where-Object { $_.EventId -eq 4101 -and $_.Message -match 'V-253284' }
            $evCat1Lines = @($evCat1.Message -split "`r?`n")
            $evCat1.EntryType | Should -Be 'Error'
            $evCat1Lines[0] | Should -Be 'Hardening drift detected: V-253284 (CAT1) is now DIFF.'
            $evCat1Lines | Should -Contain 'Id: V-253284'
            $evCat1Lines | Should -Contain 'StigId: WN11-CC-000001'
            $evCat1Lines | Should -Contain 'Severity: CAT1'
            $evCat1Lines | Should -Contain 'Engine: Registry'
            $evCat1Lines | Should -Contain 'Set: OS'
            $evCat1Lines | Should -Contain 'Setting: HKLM\S\A'
            $evCat1Lines | Should -Contain 'PreviousState: OK'
            $evCat1Lines | Should -Contain 'CurrentState: DIFF'
            $evCat1Lines | Should -Contain 'CurrentValue: 0'
            $evCat1Lines | Should -Contain 'WantedValue: 1'

            $evCat2 = $batch | Where-Object { $_.EventId -eq 4101 -and $_.Message -match 'V-253285' }
            $evCat2.EntryType | Should -Be 'Warning'

            $evRes = $batch | Where-Object { $_.EventId -eq 4102 }
            $evResLines = @($evRes.Message -split "`r?`n")
            $evRes.EntryType | Should -Be 'Information'
            $evResLines | Should -Contain 'Id: V-253286'
            $evResLines | Should -Contain 'CurrentState: OK'

            # Verify Event Log messages remain English even when -Language bg is used
            Mock Test-HardeningEventSource { return $true }
            $script:capturedMsgs = [System.Collections.Generic.List[string]]::new()
            Mock Write-HardeningDriftEvent { param($Message) $script:capturedMsgs.Add($Message) }

            $dir = Join-Path $TestDrive 'state-bg'
            $path = Join-Path $dir 'drift-state.json'
            Save-HardeningDriftState -StateDocument $prev -StatePath $path
            $null = Invoke-HardeningDriftCheckCore `
                -Rows @((New-TestRow -Id 'V-253284' -StigId 'WN11-CC-000001' -Severity 'CAT1' -Setting 'HKLM\S\A' -State 'DIFF' -Current '0' -Wanted '1')) `
                -ExecutedEngines @('Registry') `
                -SelectedEngines @('Registry') `
                -StatePath $path `
                -TargetOS 'Windows11' `
                -Language bg

            $script:capturedMsgs.Count | Should -BeGreaterThan 0
            foreach ($m in $script:capturedMsgs) {
                $m | Should -Not -Match '[\u0400-\u04FF]'
            }
        }

        It 'caps per-rule events at -MaxRuleEvents and emits Event ID 4104 with omitted count' {
            $prevRows = 1..5 | ForEach-Object { New-TestRow -Id "V-$_" -Setting "S$_" -State 'OK' }
            $currRows = 1..5 | ForEach-Object { New-TestRow -Id "V-$_" -Setting "S$_" -State 'DIFF' -Current '0' -Wanted '1' }
            $cmp = Compare-HardeningDriftState `
                -Previous (ConvertTo-HardeningDriftStateDocument -Rows $prevRows) `
                -Current (ConvertTo-HardeningDriftStateDocument -Rows $currRows)

            $batch = @(Get-HardeningDriftEventBatch -Comparison $cmp -MaxRuleEvents 2)
            @($batch | Where-Object { $_.EventId -eq 4100 }).Count | Should -Be 1
            @($batch | Where-Object { $_.EventId -eq 4101 }).Count | Should -Be 2
            $ev4104 = @($batch | Where-Object { $_.EventId -eq 4104 })
            $ev4104Lines = @($ev4104[0].Message -split "`r?`n")
            $ev4104.Count | Should -Be 1
            $ev4104[0].EntryType | Should -Be 'Warning'
            $ev4104Lines | Should -Contain 'TotalRuleEvents: 5'
            $ev4104Lines | Should -Contain 'EmittedRuleEvents: 2'
            $ev4104Lines | Should -Contain 'OmittedRuleEvents: 3'
        }
    }

    Context 'Mocked Event Log and Scheduled Task integration' {
        It 'calls Write-HardeningDriftEvent with expected source, IDs, and types, and skips under -NoEventLog or -WhatIf' {
            Mock Test-HardeningEventSource { return $true }
            Mock Invoke-HardeningEventSourceCreate { }
            Mock Write-HardeningDriftEvent { }

            $dir = Join-Path $TestDrive 'ev-mock'
            $path = Join-Path $dir 'drift-state.json'
            $prev = ConvertTo-HardeningDriftStateDocument -Rows @((New-TestRow -Id 'V-1' -Severity 'CAT1' -State 'OK'))
            Save-HardeningDriftState -StateDocument $prev -StatePath $path

            $rows = @((New-TestRow -Id 'V-1' -Severity 'CAT1' -State 'DIFF' -Current '0' -Wanted '1'))

            # -NoEventLog: neither source check/creation nor Write-HardeningDriftEvent called
            $null = Invoke-HardeningDriftCheckCore -Rows $rows -ExecutedEngines @('Registry') -SelectedEngines @('Registry') -StatePath $path -EventSource 'MySrc' -NoEventLog
            Should -Invoke Write-HardeningDriftEvent -Times 0 -Exactly
            Should -Invoke Invoke-HardeningEventSourceCreate -Times 0 -Exactly

            # -WhatIf: no events written and state not overwritten
            Save-HardeningDriftState -StateDocument $prev -StatePath $path
            $resWi = Invoke-HardeningDriftCheckCore -Rows $rows -ExecutedEngines @('Registry') -SelectedEngines @('Registry') -StatePath $path -EventSource 'MySrc' -WhatIf
            $resWi.EventsWritten | Should -Be 0
            $resWi.StateSaved | Should -BeFalse
            Should -Invoke Write-HardeningDriftEvent -Times 0 -Exactly

            # Normal run: emits 4100 Information + 4101 Error
            $res = Invoke-HardeningDriftCheckCore -Rows $rows -ExecutedEngines @('Registry') -SelectedEngines @('Registry') -StatePath $path -EventSource 'MySrc'
            $res.EventsWritten | Should -Be 2
            $res.ExitCode | Should -Be 1
            Should -Invoke Write-HardeningDriftEvent -Times 1 -Exactly -ParameterFilter { $EventSource -eq 'MySrc' -and $EventId -eq 4100 -and $EntryType -eq 'Information' }
            Should -Invoke Write-HardeningDriftEvent -Times 1 -Exactly -ParameterFilter { $EventSource -eq 'MySrc' -and $EventId -eq 4101 -and $EntryType -eq 'Error' }
        }

        It 'creates the Event Log source when missing and elevated, skips under -WhatIf, and fails clearly when not elevated' {
            Mock Test-HardeningEventSource { return $false }
            Mock Invoke-HardeningEventSourceCreate { }

            Mock Test-HardeningDriftElevated { return $false }
            { Register-HardeningEventSource -EventSource 'HardeningTest' -LogName 'Application' -Language en } | Should -Throw '*Administrator*'
            { Register-HardeningEventSource -EventSource 'HardeningTest' -LogName 'Application' -Language bg } | Should -Throw '*администратор*'
            Should -Invoke Invoke-HardeningEventSourceCreate -Times 0 -Exactly

            Mock Test-HardeningDriftElevated { return $true }
            $null = Register-HardeningEventSource -EventSource 'HardeningTest' -LogName 'Application' -WhatIf
            Should -Invoke Invoke-HardeningEventSourceCreate -Times 0 -Exactly

            $null = Register-HardeningEventSource -EventSource 'HardeningTest' -LogName 'Application'
            Should -Invoke Invoke-HardeningEventSourceCreate -Times 1 -Exactly -ParameterFilter { $EventSource -eq 'HardeningTest' -and $LogName -eq 'Application' }
        }

        It 'registers and unregisters the scheduled task with mocked ScheduledTasks cmdlets and respects -WhatIf' {
            Mock Test-HardeningDriftElevated { return $true }
            Mock Test-HardeningEventSource { return $false }
            Mock Invoke-HardeningEventSourceCreate { }
            $mockAction = [Microsoft.Management.Infrastructure.CimInstance]::new('MSFT_TaskAction', 'root/Microsoft/Windows/TaskScheduler')
            $mockAction.PSTypeNames.Insert(0, 'Microsoft.Management.Infrastructure.CimInstance#MSFT_TaskAction')
            $mockTrigger = [Microsoft.Management.Infrastructure.CimInstance]::new('MSFT_TaskTrigger', 'root/Microsoft/Windows/TaskScheduler')
            $mockTrigger.PSTypeNames.Insert(0, 'Microsoft.Management.Infrastructure.CimInstance#MSFT_TaskTrigger')
            $mockPrincipal = [Microsoft.Management.Infrastructure.CimInstance]::new('MSFT_TaskPrincipal', 'root/Microsoft/Windows/TaskScheduler')
            $mockPrincipal.PSTypeNames.Insert(0, 'Microsoft.Management.Infrastructure.CimInstance#MSFT_TaskPrincipal')
            $mockSettings = [Microsoft.Management.Infrastructure.CimInstance]::new('MSFT_TaskSettings', 'root/Microsoft/Windows/TaskScheduler')
            $mockSettings.PSTypeNames.Insert(0, 'Microsoft.Management.Infrastructure.CimInstance#MSFT_TaskSettings')
            Mock New-ScheduledTaskAction { return $mockAction }
            Mock New-ScheduledTaskTrigger { return $mockTrigger }
            Mock New-ScheduledTaskPrincipal { return $mockPrincipal }
            Mock New-ScheduledTaskSettingsSet { return $mockSettings }
            Mock Register-ScheduledTask { return [pscustomobject]@{ TaskName = 'DriftCheck' } }
            Mock Get-ScheduledTask { return [pscustomobject]@{ TaskName = 'DriftCheck' } }
            Mock Unregister-ScheduledTask { }

            $def = New-HardeningDriftTaskDefinition -ScriptPath 'C:\My Folder\Invoke-HardeningDriftCheck.ps1' -HardeningProfile 'Recommended' -Time '03:30'

            # -WhatIf must not create source or register task
            $null = Register-HardeningDriftTask -TaskDefinition $def -EventSource 'Hardening' -LogName 'Application' -WhatIf
            Should -Invoke Invoke-HardeningEventSourceCreate -Times 0 -Exactly
            Should -Invoke Register-ScheduledTask -Times 0 -Exactly

            # Real call (mocked)
            $null = Register-HardeningDriftTask -TaskDefinition $def -EventSource 'Hardening' -LogName 'Application'
            Should -Invoke Invoke-HardeningEventSourceCreate -Times 1 -Exactly
            Should -Invoke New-ScheduledTaskPrincipal -Times 1 -Exactly -ParameterFilter { $UserId -eq 'SYSTEM' -and $RunLevel -eq 'Highest' }
            Should -Invoke Register-ScheduledTask -Times 1 -Exactly -ParameterFilter { $TaskPath -eq '\Hardening\' -and $TaskName -eq 'DriftCheck' }

            # -Unregister -WhatIf must not call Unregister-ScheduledTask
            $null = Unregister-HardeningDriftTask -EventSource 'Hardening' -WhatIf
            Should -Invoke Unregister-ScheduledTask -Times 0 -Exactly

            # -Unregister (mocked)
            $null = Unregister-HardeningDriftTask -EventSource 'Hardening'
            Should -Invoke Unregister-ScheduledTask -Times 1 -Exactly -ParameterFilter { $TaskPath -eq '\Hardening\' -and $TaskName -eq 'DriftCheck' }
        }
    }

    Context 'New-HardeningDriftTaskDefinition' {
        It 'quotes script and file paths containing spaces and passes through profile, baseline, exception file, and engines' {
            $def = New-HardeningDriftTaskDefinition `
                -ScriptPath 'C:\Program Files\Hardening Repo\Microsoft\Common\Invoke-HardeningDriftCheck.ps1' `
                -HardeningProfile 'Recommended' `
                -Baseline @('Firewall', 'Defender') `
                -ExceptionFile 'C:\Sec Ops\exceptions.csv' `
                -Engine @('Registry', 'Modular') `
                -StateDir 'C:\ProgramData\Hardening\My Drift' `
                -EventSource 'Hardening' `
                -Language 'bg' `
                -Time '04:15'

            $def.Execute | Should -Be 'powershell.exe'
            $def.TaskPath | Should -Be '\Hardening\'
            $def.TaskName | Should -Be 'DriftCheck'
            $def.Argument | Should -Match '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\\Program Files\\Hardening Repo\\Microsoft\\Common\\Invoke-HardeningDriftCheck\.ps1"'
            $def.Argument | Should -Match '-Profile Recommended'
            $def.Argument | Should -Match '-Baseline Firewall,Defender'
            $def.Argument | Should -Match '-ExceptionFile "C:\\Sec Ops\\exceptions\.csv"'
            $def.Argument | Should -Match '-Engine Registry,Modular'
            $def.Argument | Should -Match '-StateDir "C:\\ProgramData\\Hardening\\My Drift"'
            $def.Argument | Should -Match '-EventSource Hardening'
            $def.Argument | Should -Match '-Language bg'
            $def.Trigger.Type | Should -Be 'Daily'
            $def.Trigger.At | Should -Be '04:15'
            $def.Principal.UserId | Should -Be 'SYSTEM'
            $def.Principal.RunLevel | Should -Be 'Highest'
            $def.Settings.StartWhenAvailable | Should -BeTrue
            $def.Settings.MultipleInstances | Should -Be 'IgnoreNew'
        }

        It 'builds an EveryHours trigger when -EveryHours is specified' {
            $def = New-HardeningDriftTaskDefinition -ScriptPath 'C:\Hardening\Invoke-HardeningDriftCheck.ps1' -EveryHours 6
            $def.Trigger.Type | Should -Be 'EveryHours'
            $def.Trigger.EveryHours | Should -Be 6
            $def.Trigger.At | Should -BeNullOrEmpty
        }
    }

    Context 'Exit-code mapping and parameter validation' {
        It 'maps clean, drift, and error states to exit codes 0, 1, and 2' {
            Get-HardeningDriftExitCode -HasError $false -NewDriftCount 0 | Should -Be 0
            Get-HardeningDriftExitCode -HasError $false -NewDriftCount 3 | Should -Be 1
            Get-HardeningDriftExitCode -HasError $true  -NewDriftCount 0 | Should -Be 2
            Get-HardeningDriftExitCode -HasError $true  -NewDriftCount 5 | Should -Be 2
        }

        It 'rejects invalid parameter combinations in English and Bulgarian' {
            Get-DriftCheckParameterError -Register $true -Unregister $true -Language en | Should -Match 'cannot be used together'
            Get-DriftCheckParameterError -Register $true -Unregister $true -Language bg | Should -Match 'не могат да се използват заедно'
            Get-DriftCheckParameterError -HasTime $true -HasEveryHours $true -EveryHours 4 -Language en | Should -Match 'not both'
            Get-DriftCheckParameterError -HasEveryHours $true -EveryHours 0 -Language en | Should -Match 'at least 1'
            Get-DriftCheckParameterError -Time '25:99' -Language en | Should -Match 'Valid range'
            Get-DriftCheckParameterError -Time 'not-a-time' -Language bg | Should -Match 'Невалиден формат'
            Get-DriftCheckParameterError -Time '03:00' -MaxRuleEvents 50 -Language en | Should -BeNullOrEmpty
        }
    }

    Context 'Comma lists from the scheduled task (powershell.exe -File)' {
        It 'splits, trims, de-duplicates and canonicalises -Engine values' {
            Resolve-HardeningDriftEngineList -Engine @('Registry,Policy,Modular') | Should -Be @('Registry', 'Policy', 'Modular')
            Resolve-HardeningDriftEngineList -Engine @(' registry , MODULAR ', 'Registry') | Should -Be @('Registry', 'Modular')
            Resolve-HardeningDriftEngineList -Engine @('Policy') | Should -Be @('Policy')
            Resolve-HardeningDriftEngineList -Engine @() | Should -Be @('Registry', 'Policy', 'Modular')
        }

        It 'rejects an unknown engine (EN and BG)' {
            { Resolve-HardeningDriftEngineList -Engine @('Registry,Bogus') -Language en } | Should -Throw "*Invalid -Engine value 'Bogus'*"
            { Resolve-HardeningDriftEngineList -Engine @('Bogus') -Language bg } | Should -Throw '*Невалиден двигател*'
        }

        It 'splits -Baseline lists the same way' {
            ConvertTo-HardeningDriftList -Value @('Firewall,Defender', ' Edge ', 'firewall') | Should -Be @('Firewall', 'Defender', 'Edge')
            @(ConvertTo-HardeningDriftList -Value @()).Count | Should -Be 0
        }

        It 'binds the task definition arguments when started like the scheduled task' {
            $scriptPath = Join-Path $script:repoRoot 'Microsoft\Common\Invoke-HardeningDriftCheck.ps1'
            $def = New-HardeningDriftTaskDefinition -ScriptPath $scriptPath -Engine @('Registry', 'Policy', 'Modular') -Baseline @('Firewall', 'Defender') -StateDir (Join-Path $TestDrive 'state dir')

            # -Register -Unregister together stops at parameter validation: no audit, no task, no Event Log.
            # Reaching that message proves powershell.exe bound -Engine/-Baseline without a ValidateSet error.
            $psi = [System.Diagnostics.ProcessStartInfo]::new($def.Execute, ($def.Argument + ' -Register -Unregister'))
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $proc = [System.Diagnostics.Process]::Start($psi)
            $stdout = $proc.StandardOutput.ReadToEnd()
            $stderr = $proc.StandardError.ReadToEnd()
            $proc.WaitForExit()
            $all = "$stdout`n$stderr"
            $all | Should -Not -Match 'does not belong to the set'
            $all | Should -Match '-Register and -Unregister cannot be used together'
        }
    }

    Context 'Scope changes are a new starting point, not drift' {
        It 'does not report rules of an engine the previous run skipped (Policy without elevation)' {
            $prev = ConvertTo-HardeningDriftStateDocument -TargetOS 'Windows11' -ProfileName 'Recommended' -Rows @(
                (New-TestRow -Id 'V-R1' -Engine 'Registry' -State 'OK' -Setting 'S1')
            )
            $curr = ConvertTo-HardeningDriftStateDocument -TargetOS 'Windows11' -ProfileName 'Recommended' -Rows @(
                (New-TestRow -Id 'V-R1' -Engine 'Registry' -State 'OK' -Setting 'S1')
                (New-TestRow -Id 'V-P1' -Engine 'Policy' -Set 'OS' -State 'DIFF' -Severity 'CAT1' -Setting 'LockoutDuration')
                (New-TestRow -Id 'V-P2' -Engine 'Policy' -Set 'OS' -State 'DIFF' -Setting 'MinimumPasswordLength')
            )
            $cmp = Compare-HardeningDriftState -Previous $prev -Current $curr
            $cmp.ScopeChanged | Should -BeFalse
            @($cmp.NewDrift).Count | Should -Be 0
            $cmp.NewScopeCount | Should -Be 2
            Get-HardeningDriftExitCode -HasError $false -NewDriftCount @($cmp.NewDrift).Count | Should -Be 0
        }

        It 'does not report a baseline set that was not there before, but still reports a new rule in a covered set' {
            $prev = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-1' -Set 'OS' -State 'OK' -Setting 'S1')
            )
            $curr = ConvertTo-HardeningDriftStateDocument -Rows @(
                (New-TestRow -Id 'V-1' -Set 'OS' -State 'OK' -Setting 'S1')
                (New-TestRow -Id 'V-NEW' -Set 'OS' -State 'DIFF' -Setting 'S2')
                (New-TestRow -Id 'EDGE-1' -Set 'Edge' -State 'DIFF' -Setting 'S3')
            )
            $cmp = Compare-HardeningDriftState -Previous $prev -Current $curr
            @($cmp.NewDrift | ForEach-Object { $_.Id }) | Should -Be @('V-NEW')
            $cmp.NewScopeCount | Should -Be 1
        }

        It 'starts over when the profile or TargetOS changed, and says so in the summary event' {
            $prev = ConvertTo-HardeningDriftStateDocument -TargetOS 'Windows11' -ProfileName 'Basic' -Rows @(
                (New-TestRow -Id 'V-1' -State 'OK' -Setting 'S1')
                (New-TestRow -Id 'V-2' -State 'DIFF' -Setting 'S2')
            )
            $curr = ConvertTo-HardeningDriftStateDocument -TargetOS 'Windows11' -ProfileName 'Maximum' -Rows @(
                (New-TestRow -Id 'V-1' -State 'DIFF' -Setting 'S1')
                (New-TestRow -Id 'V-2' -State 'OK' -Setting 'S2')
                (New-TestRow -Id 'V-3' -State 'DIFF' -Setting 'S3')
            )
            $cmp = Compare-HardeningDriftState -Previous $prev -Current $curr
            $cmp.ScopeChanged | Should -BeTrue
            $cmp.ScopeChangeReason | Should -Be 'Profile Basic -> Maximum'
            @($cmp.NewDrift).Count | Should -Be 0
            @($cmp.Resolved).Count | Should -Be 0
            $cmp.DiffCount | Should -Be 2

            $msg = Format-HardeningDriftSummaryMessage -Comparison $cmp -TargetOS 'Windows11' -ProfileName 'Maximum'
            $msg | Should -Match 'ScopeChanged: True'
            $msg | Should -Match 'ScopeChangeReason: Profile Basic -> Maximum'

            $osPrev = ConvertTo-HardeningDriftStateDocument -TargetOS 'Windows10' -Rows @((New-TestRow -Id 'V-1' -State 'OK' -Setting 'S1'))
            $osCurr = ConvertTo-HardeningDriftStateDocument -TargetOS 'Windows11' -Rows @((New-TestRow -Id 'V-1' -State 'DIFF' -Setting 'S1'))
            $osCmp = Compare-HardeningDriftState -Previous $osPrev -Current $osCurr
            $osCmp.ScopeChanged | Should -BeTrue
            @($osCmp.NewDrift).Count | Should -Be 0
        }

        It 'treats a previous state read back from JSON the same way' {
            $statePath = Join-Path $TestDrive 'scope-state.json'
            $prev = ConvertTo-HardeningDriftStateDocument -TargetOS 'Windows11' -ProfileName 'Recommended' -Rows @(
                (New-TestRow -Id 'V-R1' -Engine 'Registry' -State 'OK' -Setting 'S1')
            )
            Save-HardeningDriftState -StateDocument $prev -StatePath $statePath
            $loaded = Read-HardeningDriftState -StatePath $statePath
            $curr = ConvertTo-HardeningDriftStateDocument -TargetOS 'Windows11' -ProfileName 'Recommended' -Rows @(
                (New-TestRow -Id 'V-R1' -Engine 'Registry' -State 'DIFF' -Setting 'S1')
                (New-TestRow -Id 'V-P1' -Engine 'Policy' -State 'DIFF' -Setting 'S9')
            )
            $cmp = Compare-HardeningDriftState -Previous $loaded.State -Current $curr
            $cmp.ScopeChanged | Should -BeFalse
            @($cmp.NewDrift | ForEach-Object { $_.Id }) | Should -Be @('V-R1')
            $cmp.NewScopeCount | Should -Be 1
        }
    }
}
