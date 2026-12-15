#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    $script:repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:repoRoot 'Microsoft\Common\Export-HardeningIntune.ps1')
    . (Join-Path $script:repoRoot 'Microsoft\Common\Invoke-Hardening.ps1')
}

Describe 'Unified Invoke-Hardening (Auto-OS + Remote WinRM) and Intune Export' {

    Context 'Auto-OS detection (Resolve-TargetOsFromEnvironment)' {
        It 'selects Windows 10/11 and Windows Server 2016/2019/2022/2025 by build number' {
            (Resolve-TargetOsFromEnvironment -Environment ([pscustomobject]@{ IsServer = $false; Build = 26300 })).TargetOS | Should -Be 'Windows11'
            (Resolve-TargetOsFromEnvironment -Environment ([pscustomobject]@{ IsServer = $false; Build = 19045 })).TargetOS | Should -Be 'Windows10'
            (Resolve-TargetOsFromEnvironment -Environment ([pscustomobject]@{ IsServer = $true;  Build = 26100 })).TargetOS | Should -Be 'Server2025'
            (Resolve-TargetOsFromEnvironment -Environment ([pscustomobject]@{ IsServer = $true;  Build = 20348 })).TargetOS | Should -Be 'Server2022'
            (Resolve-TargetOsFromEnvironment -Environment ([pscustomobject]@{ IsServer = $true;  Build = 17763 })).TargetOS | Should -Be 'Server2019'
            (Resolve-TargetOsFromEnvironment -Environment ([pscustomobject]@{ IsServer = $true;  Build = 14393 })).TargetOS | Should -Be 'Server2016'

            $oldClient = Resolve-TargetOsFromEnvironment -Environment ([pscustomobject]@{ IsServer = $false; Build = 9600 }) -Language en
            $oldClient.Supported | Should -BeFalse
            $oldClient.Reason | Should -Match '10240'

            $oldSrv = Resolve-TargetOsFromEnvironment -Environment ([pscustomobject]@{ IsServer = $true; Build = 9600 }) -Language bg
            $oldSrv.Supported | Should -BeFalse
            $oldSrv.Reason | Should -Match '14393'
        }
    }

    Context 'Remote target list and execution summary' {
        It 'deduplicates remote targets across ComputerName and Session inputs' {
            $mockSess = [pscustomobject]@{ ComputerName = 'SRV-01' }
            $hostNames = @(' srv-01 ', 'SRV-02', '', 'SRV-02')
            $targets = @(Resolve-RemoteTargetList -ComputerName $hostNames -Session @($mockSess))
            $targets.Count | Should -Be 2
            $targets[0].Kind | Should -Be 'Session'
            $targets[0].Name | Should -Be 'SRV-01'
            $targets[1].Kind | Should -Be 'ComputerName'
            $targets[1].Name | Should -Be 'SRV-02'
        }

        It 'aggregates succeeded and failed host results and builds a multi-machine rollup' {
            $doc1 = ConvertTo-HardeningReportDocument -HostName 'SRV-01' -Rows @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'DIFF'; Setting = 'A'; DisplayCurrent = '0'; Wanted = '1'; Description = 'Rule 1' }
            )
            $doc2 = ConvertTo-HardeningReportDocument -HostName 'SRV-02' -Rows @(
                [pscustomobject]@{ Set = 'OS'; Id = 'V-1'; Severity = 'CAT1'; State = 'OK';   Setting = 'A'; DisplayCurrent = '1'; Wanted = '1'; Description = 'Rule 1' }
            )
            $res = ConvertTo-RemoteExecutionSummary -HostResults @(
                [pscustomobject]@{ ComputerName = 'SRV-01'; Succeeded = $true;  Error = ''; ReportDocument = $doc1 }
                [pscustomobject]@{ ComputerName = 'SRV-02'; Succeeded = $true;  Error = ''; ReportDocument = $doc2 }
                [pscustomobject]@{ ComputerName = 'SRV-03'; Succeeded = $false; Error = 'WinRM unreachable'; ReportDocument = $null }
            )

            $res.TotalHosts | Should -Be 3
            $res.SucceededCount | Should -Be 2
            $res.FailedCount | Should -Be 1
            $res.RollupDocument | Should -Not -BeNullOrEmpty
            $res.RollupDocument.Summary.Overall.CompliancePercent | Should -Be 50.0
            $res.RollupDocument.TopFailingRules[0].Id | Should -Be 'V-1'
        }
    }

    Context 'Remote backups, staging and Rollback requests' {
        It 'recognizes the backup artifacts of all three engines and nothing else' {
            foreach ($n in 'backup-20261215-230743.json', 'policy-backup-20261215-230743', 'modular-backup-20261215-230743') {
                Test-HardeningBackupArtifactName -Name $n | Should -BeTrue
            }
            foreach ($n in 'backup-2026.json', 'hardening-report.json', 'modular-backup-20261215-230743.zip', 'report-fleet-20261215-230743', 'Run-Hardening.ps1') {
                Test-HardeningBackupArtifactName -Name $n | Should -BeFalse
            }
        }

        It 'keeps generated local folders out of the files staged to remote targets' {
            Test-RemoteStageExcludedPath -RelativePath 'Common/policy-backup-20261215-120000/audit.csv' | Should -BeTrue
            Test-RemoteStageExcludedPath -RelativePath 'Common\modular-backup-20261215-120000\iis-config\x.csv' | Should -BeTrue
            Test-RemoteStageExcludedPath -RelativePath 'Common/vm-roundtrip-20261215-120000/Modular/a.csv' | Should -BeTrue
            Test-RemoteStageExcludedPath -RelativePath 'Common/report-fleet-20261215-120000/x.psd1' | Should -BeTrue
            Test-RemoteStageExcludedPath -RelativePath 'Common/fleet-before/x.csv' | Should -BeTrue
            Test-RemoteStageExcludedPath -RelativePath 'Common/Providers/MySQL.ps1' | Should -BeFalse
            Test-RemoteStageExcludedPath -RelativePath 'Baselines/MySQL/modular-settings.csv' | Should -BeFalse
            Test-RemoteStageExcludedPath -RelativePath 'Common/profiles.psd1' | Should -BeFalse
        }

        It 'accepts Audit/Apply on many targets and Rollback only for one target with a backup path' {
            Get-RemoteModeError -Mode Audit -TargetCount 2 | Should -BeNullOrEmpty
            Get-RemoteModeError -Mode Apply -TargetCount 2 | Should -BeNullOrEmpty
            Get-RemoteModeError -Mode Rollback -TargetCount 1 -BackupFile 'C:\ProgramData\Hardening\Backups\backup-20261215-230743.json' | Should -BeNullOrEmpty
            Get-RemoteModeError -Mode Rollback -TargetCount 1 -BackupDir 'C:\ProgramData\Hardening\Backups\modular-backup-20261215-230743' | Should -BeNullOrEmpty
            Get-RemoteModeError -Mode Rollback -TargetCount 2 -BackupFile 'x.json' | Should -Match 'exactly one target'
            Get-RemoteModeError -Mode Rollback -TargetCount 1 | Should -Match '-BackupFile or -BackupDir'
            Get-RemoteModeError -Mode Rollback -TargetCount 1 -Language bg | Should -Match 'BackupDir'
            Get-RemoteModeError -Mode Audit -TargetCount 1 -Unsupported $true | Should -Match 'Run -Review'
        }

        It 'keeps -Mode and -Language when it dot-sources Export-HardeningReport.ps1 (same-named params)' {
            # Before the fix every -Mode became Audit and -Language en, so no error was raised here
            # and Apply never ran. The check throws before any connection is attempted.
            $inv = Join-Path $script:repoRoot 'Microsoft\Common\Invoke-Hardening.ps1'
            { & $inv -ComputerName 'host-a.invalid', 'host-b.invalid' -Mode Rollback } | Should -Throw '*exactly one target*'
            $bgErr = $null
            try { & $inv -ComputerName 'host-a.invalid', 'host-b.invalid' -Mode Rollback -Language bg } catch { $bgErr = $_.Exception.Message }
            $bgErr | Should -Not -BeNullOrEmpty
            $bgErr | Should -Not -Match 'exactly one target'
        }
    }

    Context 'Intune OMA-URI mapping, Graph profile JSON, and Remediation scripts' {
        It 'maps Edge, Chrome, Defender ASR, Firewall, Office HKCU, and Windows Policies to OMA-URI and flags non-CSP keys as unmapped' {
            $edge = ConvertTo-IntuneOmaUriEntry -Row ([pscustomobject]@{ Id = 'E1'; Severity = 'CAT2'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'InPrivateModeAvailability'; Type = 'DWord'; Value = '1'; Description = 'Edge' })
            $edge.Mapped | Should -BeTrue
            $edge.OmaUri | Should -Be './Device/Vendor/MSFT/Policy/Config/Edge~Policy~microsoft_edge/InPrivateModeAvailability'
            $edge.OmaDataType | Should -Be '#microsoft.graph.omaSettingInteger'
            $edge.Value | Should -Be 1

            $asr = ConvertTo-IntuneOmaUriEntry -Row ([pscustomobject]@{ Id = 'D1'; Severity = 'CAT2'; Path = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'; Name = 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'; Type = 'String'; Value = '2'; Description = 'ASR' })
            $asr.Mapped | Should -BeTrue
            $asr.OmaUri | Should -Be './Device/Vendor/MSFT/Policy/Config/Defender/AttackSurfaceReductionRules'
            $asr.Value | Should -Be 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550=2'

            $fw = ConvertTo-IntuneOmaUriEntry -Row ([pscustomobject]@{ Id = 'F1'; Severity = 'CAT1'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile'; Name = 'EnableFirewall'; Type = 'DWord'; Value = '1'; Description = 'FW' })
            $fw.Mapped | Should -BeTrue
            $fw.OmaUri | Should -Be './Device/Vendor/MSFT/Firewall/MdmStore/DomainProfile/EnableFirewall'

            $office = ConvertTo-IntuneOmaUriEntry -Row ([pscustomobject]@{ Id = 'O1'; Severity = 'CAT2'; Path = 'HKCU\Software\Policies\Microsoft\Office\16.0\word\security'; Name = 'blockcontentexecutionfrominternet'; Type = 'DWord'; Value = '1'; Description = 'Office' })
            $office.Mapped | Should -BeTrue
            $office.OmaUri | Should -Be './User/Vendor/MSFT/Policy/Config/Office16~word~security/blockcontentexecutionfrominternet'

            $unmapped = ConvertTo-IntuneOmaUriEntry -Row ([pscustomobject]@{ Id = 'S1'; Severity = 'CAT1'; Path = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'LmCompatibilityLevel'; Type = 'DWord'; Value = '5'; Description = 'Lsa' })
            $unmapped.Mapped | Should -BeFalse
            $unmapped.Reason | Should -Match 'Remediation'

            $prof = ConvertTo-IntuneOmaUriProfile -Entries @($edge, $asr, $fw, $office, $unmapped) -TargetOS 'Windows11' -Stamp '2026-12-13'
            $prof.'@odata.type' | Should -Be '#microsoft.graph.windows10CustomConfiguration'
            $prof.omaSettings.Count | Should -Be 4
        }

        It 'generates syntactically valid Detect and Remediate PowerShell scripts and exports all Intune files' {
            $tmp = Join-Path ([IO.Path]::GetTempPath()) ("intune-test-{0}" -f [guid]::NewGuid())
            New-Item -ItemType Directory -Path $tmp -Force | Out-Null
            try {
                $csvPath = Join-Path $tmp 'sample.csv'
                @(
                    [pscustomobject]@{ Id = 'T-1'; Severity = 'CAT2'; Path = 'HKLM\SOFTWARE\Policies\Microsoft\Edge'; Name = 'AutoplayAllowed'; Type = 'DWord'; Value = '0'; Description = 'Edge' }
                    [pscustomobject]@{ Id = 'T-2'; Severity = 'CAT1'; Path = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'; Name = 'NoLMHash'; Type = 'DWord'; Value = '1'; Description = 'Lsa' }
                ) | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8

                $outDir = Join-Path $tmp 'out'
                $scriptPath = Join-Path $script:repoRoot 'Microsoft\Common\Export-HardeningIntune.ps1'
                $res = & $scriptPath -SettingsFile @($csvPath) -OutDir $outDir -TargetOS 'Windows11' -Language en -PassThru 6>$null

                $res.TotalRules | Should -Be 2
                $res.MappedCount | Should -Be 1
                $res.UnmappedCount | Should -Be 1
                Test-Path (Join-Path $outDir 'intune-custom-profile.json') | Should -BeTrue
                Test-Path (Join-Path $outDir 'oma-uri-settings.csv') | Should -BeTrue
                Test-Path (Join-Path $outDir 'unmapped-rules.csv') | Should -BeTrue
                Test-Path (Join-Path $outDir 'Detect-Hardening.ps1') | Should -BeTrue
                Test-Path (Join-Path $outDir 'Remediate-Hardening.ps1') | Should -BeTrue

                foreach ($psFile in @('Detect-Hardening.ps1', 'Remediate-Hardening.ps1')) {
                    $tokens = $null; $errs = $null
                    $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $outDir $psFile), [ref]$tokens, [ref]$errs)
                    $errs.Count | Should -Be 0
                }
            } finally {
                Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
