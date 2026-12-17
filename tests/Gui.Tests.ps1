#Requires -Version 5.1
BeforeAll {
    $script:RepoRoot    = Split-Path -Parent $PSScriptRoot
    $script:GuiDir      = Join-Path $script:RepoRoot 'Microsoft\GUI'
    $script:CommonDir   = Join-Path $script:RepoRoot 'Microsoft\Common'
    $script:GuiScript   = Join-Path $script:GuiDir 'Start-HardeningGui.ps1'
    $script:JobScript   = Join-Path $script:GuiDir 'Invoke-GuiJob.ps1'
    $script:XamlPath    = Join-Path $script:GuiDir 'MainWindow.xaml'
    $script:StringsPath = Join-Path $script:GuiDir 'Strings.psd1'

    # Dot-sourcing must return at the guard before any WPF / Window code
    . $script:GuiScript
    $script:Strings = Import-PowerShellDataFile -LiteralPath $script:StringsPath
}

Describe 'GUI resources and XAML contract' {
    It 'Strings.psd1 has a UTF-8 BOM and identical non-empty keys in en and bg' {
        $bytes = [IO.File]::ReadAllBytes($script:StringsPath)
        $bytes.Length | Should -BeGreaterThan 3
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeTrue

        $enKeys = @($script:Strings.en.Keys | Sort-Object)
        $bgKeys = @($script:Strings.bg.Keys | Sort-Object)

        $missingInBg = @($enKeys | Where-Object { $_ -notin $bgKeys })
        $missingInEn = @($bgKeys | Where-Object { $_ -notin $enKeys })
        $missingInBg.Count | Should -Be 0
        $missingInEn.Count | Should -Be 0

        foreach ($k in $enKeys) {
            [string]::IsNullOrWhiteSpace("$($script:Strings.en[$k])") | Should -BeFalse
            [string]::IsNullOrWhiteSpace("$($script:Strings.bg[$k])") | Should -BeFalse
        }
    }

    It 'Start-HardeningGui.ps1 has a UTF-8 BOM' {
        $bytes = [IO.File]::ReadAllBytes($script:GuiScript)
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeTrue
    }

    It 'MainWindow.xaml is well-formed XML and defines every x:Name looked up via FindName' {
        $xamlRaw = [IO.File]::ReadAllText($script:XamlPath, [Text.Encoding]::UTF8)
        $xml = [xml]$xamlRaw
        $xml.DocumentElement.LocalName | Should -Be 'Window'

        $nsMgr = [System.Xml.XmlNamespaceManager]::new($xml.NameTable)
        $nsMgr.AddNamespace('x', 'http://schemas.microsoft.com/winfx/2006/xaml')
        $definedNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($node in @($xml.SelectNodes('//*[@x:Name]', $nsMgr))) {
            $attr = $node.Attributes['x:Name']
            if ($null -ne $attr -and -not [string]::IsNullOrWhiteSpace($attr.Value)) {
                [void]$definedNames.Add($attr.Value)
            }
        }

        $scriptText = [IO.File]::ReadAllText($script:GuiScript, [Text.Encoding]::UTF8)
        $foundMatches = [regex]::Matches($scriptText, "FindName\(\s*'([^']+)'\s*\)")
        $foundMatches.Count | Should -BeGreaterThan 20

        $missing = [System.Collections.Generic.List[string]]::new()
        foreach ($m in $foundMatches) {
            $name = $m.Groups[1].Value
            if (-not $definedNames.Contains($name)) {
                $missing.Add($name)
            }
        }
        @($missing).Count | Should -Be 0
    }

    It 'every -OnCompleted callback uses only its own variables, script-scope state or its job Context' {
        # Callbacks run later from the DispatcherTimer tick: the caller's locals are gone by then
        # (PowerShell scriptblocks are not closures), so they must come in through -Context.
        $tokens = $null; $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:GuiScript, [ref]$tokens, [ref]$parseErrors)
        @($parseErrors).Count | Should -Be 0

        $calls = @($ast.FindAll({
            param($n)
            $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-GuiChildJob'
        }, $true))
        $calls.Count | Should -BeGreaterThan 5

        $allowed = @('null', 'true', 'false', '_', 'args', 'ctl', 'window', 'PSScriptRoot', 'PSCommandPath', 'PID')
        $offenders = [System.Collections.Generic.List[string]]::new()
        $callbackCount = 0
        foreach ($call in $calls) {
            $els = @($call.CommandElements)
            for ($i = 0; $i -lt $els.Count - 1; $i++) {
                if ($els[$i] -isnot [System.Management.Automation.Language.CommandParameterAst] -or $els[$i].ParameterName -ne 'OnCompleted') { continue }
                $sb = $els[$i + 1]
                if ($sb -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { continue }
                $callbackCount++
                $body = $sb.ScriptBlock
                $own = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($p in @($body.ParamBlock.Parameters)) { [void]$own.Add($p.Name.VariablePath.UserPath) }
                foreach ($asg in @($body.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))) {
                    if ($asg.Left -is [System.Management.Automation.Language.VariableExpressionAst]) { [void]$own.Add($asg.Left.VariablePath.UserPath) }
                }
                foreach ($v in @($body.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true))) {
                    $vp = $v.VariablePath
                    if (-not $vp.IsUnqualified) { continue }   # $script:, $global:, $env:
                    if ($own.Contains($vp.UserPath) -or $vp.UserPath -in $allowed) { continue }
                    $offenders.Add("line $($v.Extent.StartLineNumber): `$$($vp.UserPath)")
                }
            }
        }
        $callbackCount | Should -BeGreaterThan 5
        @($offenders) -join '; ' | Should -BeNullOrEmpty
    }
}

Describe 'Get-HardeningGuiString' {
    It 'returns localized value, falls back to en, then falls back to key' {
        $s = @{
            en = @{ Hello = 'Hello {0}'; OnlyEn = 'English only' }
            bg = @{ Hello = 'Здравей {0}'; OnlyEn = '' }
        }
        Get-HardeningGuiString -Strings $s -Language bg -Key 'Hello' -FormatArgs @('Свят') | Should -Be 'Здравей Свят'
        Get-HardeningGuiString -Strings $s -Language bg -Key 'OnlyEn' | Should -Be 'English only'
        Get-HardeningGuiString -Strings $s -Language bg -Key 'MissingKey' | Should -Be 'MissingKey'
    }
}

Describe 'Resolve-HardeningGuiTargetList' {
    It 'trims, deduplicates case-insensitively, skips blanks and comments, and flags invalid names' {
        $inputText = @"
# Full-line comment

  SRV01.contoso.local
srv01.contoso.local   # inline comment
SRV02
10.0.0.15
bad host name
--bad--
good_host-01
"@
        $res = Resolve-HardeningGuiTargetList -Text $inputText
        @($res.Hosts).Count | Should -Be 4
        $res.Hosts[0] | Should -Be 'SRV01.contoso.local'
        $res.Hosts[1] | Should -Be 'SRV02'
        $res.Hosts[2] | Should -Be '10.0.0.15'
        $res.Hosts[3] | Should -Be 'good_host-01'

        @($res.Invalid).Count | Should -Be 2
        $res.Invalid | Should -Contain 'bad host name'
        $res.Invalid | Should -Contain '--bad--'
    }

    It 'wraps single-host result safely as an array on PS 5.1' {
        $res = Resolve-HardeningGuiTargetList -Text 'SRV01'
        @($res.Hosts).Count | Should -Be 1
        @($res.Invalid).Count | Should -Be 0
    }
}

Describe 'Get-HardeningGuiJobParameter and Format-HardeningGuiCommandLine' {
    It 'builds Review, ApplyPreview, Apply, Rollback, RemoteAudit, Compare, Merge, and Export specs' {
        $rev = Get-HardeningGuiJobParameter -Action 'Review' -State @{
            Profile      = 'Recommended'
            Baseline     = @('Auto')
            Severity     = @('CAT1', 'CAT2')
            SavePlan     = 'C:\Temp\my plan\plan.json'
            ReportDir    = 'C:\Temp\my report'
            Language     = 'bg'
        } -CommonDir $script:CommonDir
        $rev.Script | Should -BeLike '*Invoke-Hardening.ps1'
        $rev.Parameters['Review'] | Should -BeTrue
        $rev.Parameters['NoPrompt'] | Should -BeTrue
        $rev.Parameters['Profile'] | Should -Be 'Recommended'
        $rev.Parameters['Language'] | Should -Be 'bg'

        $cmd = Format-HardeningGuiCommandLine -Script $rev.Script -Parameters $rev.Parameters
        $cmd | Should -Match '^PS> \.\\Invoke-Hardening\.ps1 '
        $cmd | Should -Match '-Review'
        $cmd | Should -Match "-SavePlan 'C:\\Temp\\my plan\\plan\.json'"
        $cmd | Should -Match '-Severity CAT1,CAT2'

        $prev = Get-HardeningGuiJobParameter -Action 'ApplyPreview' -State @{ ApplyPlan = 'C:\plan.json'; Language = 'en' } -CommonDir $script:CommonDir
        $prev.Parameters['WhatIf'] | Should -BeTrue
        $prev.Parameters['ApplyPlan'] | Should -Be 'C:\plan.json'

        $app = Get-HardeningGuiJobParameter -Action 'Apply' -State @{ ApplyPlan = 'C:\plan.json'; Language = 'en' } -CommonDir $script:CommonDir
        $app.Parameters.Contains('WhatIf') | Should -BeFalse

        $rbReg = Get-HardeningGuiJobParameter -Action 'Rollback' -State @{ BackupEngine = 'Registry'; BackupPath = 'C:\b.json'; Language = 'en' } -CommonDir $script:CommonDir
        $rbReg.Parameters['Mode'] | Should -Be 'Rollback'
        $rbReg.Parameters['BackupFile'] | Should -Be 'C:\b.json'

        $rbPol = Get-HardeningGuiJobParameter -Action 'Rollback' -State @{ BackupEngine = 'Policy'; BackupPath = 'C:\pdir'; Language = 'en' } -CommonDir $script:CommonDir
        $rbPol.Parameters['Policy'] | Should -BeTrue
        $rbPol.Parameters['BackupDir'] | Should -Be 'C:\pdir'

        $rbMod = Get-HardeningGuiJobParameter -Action 'Rollback' -State @{ BackupEngine = 'Modular'; BackupPath = 'C:\mdir'; Language = 'en' } -CommonDir $script:CommonDir
        $rbMod.Parameters['Modular'] | Should -BeTrue
        $rbMod.Parameters['BackupDir'] | Should -Be 'C:\mdir'

        $rem = Get-HardeningGuiJobParameter -Action 'RemoteAudit' -State @{ ComputerName = @('SRV1', 'SRV2'); ThrottleLimit = 4; ReportDir = 'C:\rem'; Language = 'bg' } -CommonDir $script:CommonDir
        $rem.Parameters['Mode'] | Should -Be 'Audit'
        @($rem.Parameters['ComputerName']).Count | Should -Be 2
        $rem.Parameters['ThrottleLimit'] | Should -Be 4

        $cmp = Get-HardeningGuiJobParameter -Action 'Compare' -State @{ InputReport = 'C:\cur.json'; CompareWith = 'C:\old.cklb'; OutDir = 'C:\out'; Language = 'en' } -CommonDir $script:CommonDir
        $cmp.Script | Should -BeLike '*Export-HardeningReport.ps1'
        $cmp.Parameters['CompareWith'] | Should -Be 'C:\old.cklb'

        $mrg = Get-HardeningGuiJobParameter -Action 'Merge' -State @{ InputReport = 'C:\cur.json'; MergeExternal = @('C:\a.ckl', 'C:\b.xml'); OutDir = 'C:\out'; Language = 'en' } -CommonDir $script:CommonDir
        @($mrg.Parameters['MergeExternal']).Count | Should -Be 2

        $exp = Get-HardeningGuiJobParameter -Action 'Export' -State @{ InputReport = 'C:\cur.json'; OutDir = 'C:\dest'; Format = @('Html', 'Cklb'); Language = 'bg' } -CommonDir $script:CommonDir
        @($exp.Parameters['Format']).Count | Should -Be 2
    }

    It 'throws localized mutual-exclusion errors from Get-WrapperModeError in EN and BG' {
        { Get-HardeningGuiJobParameter -Action 'Review' -State @{ ApplyPlan = 'C:\x.json'; Language = 'en' } -CommonDir $script:CommonDir } |
            Should -Throw '*mutually exclusive*'
        { Get-HardeningGuiJobParameter -Action 'Review' -State @{ ApplyPlan = 'C:\x.json'; Language = 'bg' } -CommonDir $script:CommonDir } |
            Should -Throw '*взаимно изключващи*'
        { Get-HardeningGuiJobParameter -Action 'Rollback' -State @{ BackupEngine = 'Registry'; BackupPath = 'C:\b.json'; Latest = $true; Language = 'bg' } -CommonDir $script:CommonDir } |
            Should -Throw '*-Latest*'
        { Get-HardeningGuiJobParameter -Action 'RemoteAudit' -State @{ ComputerName = @('SRV1'); Mode = 'Apply'; Language = 'en' } -CommonDir $script:CommonDir } |
            Should -Throw '*Audit only*'
        { Get-HardeningGuiJobParameter -Action 'RemoteAudit' -State @{ ComputerName = @('SRV1'); Review = $true; Language = 'bg' } -CommonDir $script:CommonDir } |
            Should -Throw '*-Review*'
    }
}

Describe 'Select-HardeningGuiPlan and Join-HardeningGuiReportPlan' {
    It 'joins report rows with plan items including V-xxxxx-1 / -2 split rows' {
        $reportRows = @(
            [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Set = 'OS'; Id = 'V-253260-1'; StigId = 'WN11-CC-000001'; Severity = 'CAT2'; State = 'DIFF'; Setting = 'ValA'; Current = '0'; Wanted = '1'; Description = 'First value' }
            [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Set = 'OS'; Id = 'V-253260-2'; StigId = 'WN11-CC-000001'; Severity = 'CAT2'; State = 'DIFF'; Setting = 'ValB'; Current = '0'; Wanted = '1'; Description = 'Second value' }
            [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Set = 'OS'; Id = 'V-253261';   StigId = 'WN11-CC-000002'; Severity = 'CAT1'; State = 'OK';   Setting = 'ValC'; Current = '1'; Wanted = '1'; Description = 'Compliant' }
        )
        $planItems = @(
            [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Set = 'OS'; Id = 'V-253260-1'; Severity = 'CAT2'; Setting = 'ValA'; Risk = 'Low';  ExpectedCurrent = '0'; ExpectedCurrentKind = 'DWord'; Wanted = '1' }
            [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Set = 'OS'; Id = 'V-253260-2'; Severity = 'CAT2'; Setting = 'ValB'; Risk = 'High'; ExpectedCurrent = '0'; ExpectedCurrentKind = 'DWord'; Wanted = '1' }
        )

        $joined = Join-HardeningGuiReportPlan -ReportRows $reportRows -PlanItems $planItems -Strings $script:Strings -Language 'bg'
        @($joined).Count | Should -Be 3
        $joined[0].IsSelectable | Should -BeTrue
        $joined[0].Selected | Should -BeTrue
        $joined[0].Risk | Should -Be 'Low'
        $joined[0].RiskLabel | Should -Be 'Нисък'
        $joined[0].StateLabel | Should -Be 'РАЗЛИКА'

        $joined[1].IsSelectable | Should -BeTrue
        $joined[1].Risk | Should -Be 'High'
        $joined[1].PlanKey | Should -Not -Be $joined[0].PlanKey

        $joined[2].IsSelectable | Should -BeFalse
        $joined[2].Selected | Should -BeFalse
        $joined[2].Risk | Should -Be '-'
        $joined[2].StateLabel | Should -Be 'ОК'
    }

    It 'filters plan items, writes atomically to TestDrive, and passes Test-HardeningPlanDocument' {
        $plan = [pscustomobject]@{
            SchemaVersion = 1
            CreatedAt     = '2026-01-01T00:00:00Z'
            TargetOS      = 'Windows11'
            Profile       = 'Recommended'
            Baselines     = @('Firewall')
            AsrMode       = 'Audit'
            Role          = 'Member'
            Host          = [pscustomobject]@{
                ComputerName = 'TESTHOST01'
                Caption      = 'Microsoft Windows 11 Pro'
                FullBuild    = '26100.1'
                JoinType     = 'Workgroup'
            }
            Items         = @(
                [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Set = 'OS'; Id = 'V-100-1'; Severity = 'CAT2'; Setting = 'S1'; Risk = 'Low'; ExpectedCurrent = '0'; ExpectedCurrentKind = 'DWord'; Wanted = '1' }
                [pscustomobject]@{ Engine = 'Registry'; Type = 'Registry'; Set = 'OS'; Id = 'V-100-2'; Severity = 'CAT2'; Setting = 'S2'; Risk = 'High'; ExpectedCurrent = '0'; ExpectedCurrentKind = 'DWord'; Wanted = '1' }
            )
        }

        $keepKey = Get-HardeningGuiPlanItemKey -Item $plan.Items[0]
        $outPath = Join-Path $TestDrive 'plan-selected.json'
        $filtered = Select-HardeningGuiPlan -Plan $plan -SelectedKey @($keepKey) -OutPath $outPath

        Test-Path -LiteralPath $outPath | Should -BeTrue
        Test-Path -LiteralPath "$outPath.tmp" | Should -BeFalse

        $reloaded = [IO.File]::ReadAllText($outPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $reloaded.TargetOS | Should -Be 'Windows11'
        $reloaded.Profile | Should -Be 'Recommended'
        $reloaded.Host.ComputerName | Should -Be 'TESTHOST01'
        @($reloaded.Items).Count | Should -Be 1
        $reloaded.Items[0].Id | Should -Be 'V-100-1'
        @($filtered.Items).Count | Should -Be 1

        Test-HardeningPlanDocument -Plan $reloaded -TargetOS 'Windows11' -TargetHostName 'TESTHOST01' -Language 'en' | Should -BeTrue
    }
}

Describe 'Get-HardeningGuiStateStyle' {
    It 'covers every state produced by Export-HardeningReport.ps1 with valid String keys' {
        $allStates = @('OK', 'APPLIED', 'DIFF', 'FAILED', 'NOT_APPLICABLE', 'EXCEPTION', 'NOT_REVIEWED', 'MANUAL_REVIEW', 'SKIPPED', 'NEEDS_ADMIN', 'PENDING_REBOOT')
        foreach ($st in $allStates) {
            $style = Get-HardeningGuiStateStyle -State $st
            $style.State | Should -Be $st
            $style.Color | Should -Match '^#[0-9A-Fa-f]{6}$'
            $style.Background | Should -Match '^#[0-9A-Fa-f]{6}$'
            $script:Strings.en.ContainsKey($style.LabelKey) | Should -BeTrue
            $script:Strings.bg.ContainsKey($style.LabelKey) | Should -BeTrue
        }
    }
}

Describe 'ConvertTo-HardeningGuiBackupRow and ConvertTo-HardeningGuiRemoteRow' {
    It 'maps backups per engine to exact Rollback parameters' {
        $backups = @(
            [pscustomobject]@{ Engine = 'Registry'; Name = 'backup-20260101-120000.json'; Path = 'C:\Common\backup-20260101-120000.json'; Timestamp = [datetime]'2026-01-01 12:00:00'; Root = 'C:\Common'; EntryCount = 5; SizeBytes = 2048; IsValid = $true; Problems = @() }
            [pscustomobject]@{ Engine = 'Policy';   Name = 'policy-backup-20260101-120000'; Path = 'C:\Common\policy-backup-20260101-120000'; Timestamp = [datetime]'2026-01-01 12:00:00'; Root = 'C:\Common'; EntryCount = 3; SizeBytes = 4096; IsValid = $true; Problems = @() }
            [pscustomobject]@{ Engine = 'Modular';  Name = 'modular-backup-20260101-120000'; Path = 'C:\Common\modular-backup-20260101-120000'; Timestamp = [datetime]'2026-01-01 12:00:00'; Root = 'C:\Common'; EntryCount = 2; SizeBytes = 1024; IsValid = $false; Problems = @('Missing manifest.json') }
        )

        $rows = ConvertTo-HardeningGuiBackupRow -Backups $backups -Strings $script:Strings -Language 'bg'
        @($rows).Count | Should -Be 3
        $rows[0].RollbackParameters['BackupFile'] | Should -Be 'C:\Common\backup-20260101-120000.json'
        $rows[1].RollbackParameters['Policy'] | Should -BeTrue
        $rows[1].RollbackParameters['BackupDir'] | Should -Be 'C:\Common\policy-backup-20260101-120000'
        $rows[2].RollbackParameters['Modular'] | Should -BeTrue
        $rows[2].RollbackParameters['BackupDir'] | Should -Be 'C:\Common\modular-backup-20260101-120000'
        $rows[2].IntegrityText | Should -BeLike 'НЕВАЛИДЕН:*Missing manifest.json*'
    }

    It 'builds remote host rows from rollup summary and marks missing hosts as FAIL' {
        $rollup = [pscustomobject]@{
            Summary = [pscustomobject]@{
                ByMachine = @(
                    [pscustomobject]@{ Machine = 'SRV01'; CompliancePercent = 92.5; Compliant = 37; NonCompliant = 3; Cat1Open = 1 }
                )
            }
        }
        $rows = ConvertTo-HardeningGuiRemoteRow -RollupDocument $rollup -ExpectedHosts @('SRV01', 'SRV02') -Strings $script:Strings -Language 'en'
        @($rows).Count | Should -Be 2
        $rows[0].Host | Should -Be 'SRV01'
        $rows[0].Status | Should -Be 'OK'
        $rows[0].ComplianceText | Should -Be '92.5%'
        $rows[1].Host | Should -Be 'SRV02'
        $rows[1].Status | Should -Be 'FAIL'
    }

    It 'extracts Rollback command lines from engine log output' {
        $log = "Done.`n  .\Run-Hardening.ps1 -Mode Rollback -BackupFile 'C:\b.json'`nOther line"
        $cmds = @(Get-HardeningGuiRollbackCommandLine -LogText $log)
        $cmds.Count | Should -Be 1
        $cmds[0] | Should -Match '-Mode Rollback'
    }
}

Describe 'Invoke-GuiJob.ps1 child process execution' {
    It 'splats switches and arrays and round-trips Bulgarian UTF-8 text via stdout' {
        $echoScript = Join-Path $TestDrive 'Echo-JobTest.ps1'
        $echoCode = @'
param(
    [switch]$Flag,
    [string[]]$Items,
    [string]$Message
)
Write-Output ("FLAG={0}" -f [bool]$Flag)
Write-Output ("ITEMS={0}" -f (@($Items) -join '|'))
Write-Output ("MSG={0}" -f $Message)
'@
        [IO.File]::WriteAllText($echoScript, $echoCode, [Text.UTF8Encoding]::new($true))

        $bgMsg = 'Български тест: Разлика / Приложено'
        $jobFile = Join-Path $TestDrive 'test-job.json'
        $jobObj = [ordered]@{
            Script     = $echoScript
            Parameters = [ordered]@{
                Flag    = $true
                Items   = @('CAT1', 'CAT2')
                Message = $bgMsg
            }
        }
        [IO.File]::WriteAllText($jobFile, ($jobObj | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))

        $exePath = (Get-Process -Id $PID).Path
        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $exePath
        $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$script:JobScript`" -JobFile `"$jobFile`""
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
        $psi.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)

        $proc = [System.Diagnostics.Process]::new()
        $proc.StartInfo = $psi
        [void]$proc.Start()
        $stdout = $proc.StandardOutput.ReadToEnd()
        $stderr = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()

        $proc.ExitCode | Should -Be 0 -Because "stderr was: $stderr"
        $stdout | Should -Match 'FLAG=True'
        $stdout | Should -Match 'ITEMS=CAT1\|CAT2'
        $stdout | Should -Match ([regex]::Escape("MSG=$bgMsg"))
    }
}
