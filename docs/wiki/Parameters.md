# Parameters

> **БГ:** Всички параметри на `Run-Hardening.ps1` с примери. Скриптът е еднакъв във всяка OS папка; само сървърните версии имат `-Role`. Пускайте го като Администратор за `-Policy`, `Apply` и `Rollback`.

Run `Run-Hardening.ps1` from the folder of your OS (`Microsoft\Windows 11`, `Microsoft\Windows Server 2025`, ...). The six wrappers are the same except for the target OS and the Server `-Role` parameter. To have the OS detected for you, or to run against other machines over WinRM, use `Microsoft\Common\Invoke-Hardening.ps1` instead (see [Remote, Intune and GPO](Remote-Intune-and-GPO)).

## Examples

```powershell
cd "Microsoft\Windows 11"
.\Run-Hardening.ps1                                                    # registry rules, audit only
.\Run-Hardening.ps1 -Language bg                                       # audit with Bulgarian output
.\Run-Hardening.ps1 -Profile Recommended -ReportDir ..\..\report       # audit + HTML / JSON / .cklb report
.\Run-Hardening.ps1 -Policy                                            # audit policy + account policy, audit only
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit -WhatIf      # preview changes
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit              # apply (saves a backup first)
.\Run-Hardening.ps1 -Review -Profile Recommended                       # all engines, Risk table, Y/N prompt
.\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-YYYYMMDD-HHMMSS.json
.\Run-Hardening.ps1 -Mode Rollback -Latest                             # restore newest valid backup (or with -Policy / -Modular)
.\Run-Hardening.ps1 -ListBackups                                       # list available backups (no elevation needed)
.\Run-Hardening.ps1 -RemoveBackupsOlderThan 30 -WhatIf                 # preview retention cleanup
```

If script execution is blocked by the ExecutionPolicy (this affects only the current PowerShell window):

```powershell
Set-ExecutionPolicy Bypass -Scope Process
.\Run-Hardening.ps1
```

Or as a one-off run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Run-Hardening.ps1
```

## `Run-Hardening.ps1` parameters

| Parameter | Values | Default | Description |
|---|---|---|---|
| `-Mode` | `Audit`, `Apply`, `Rollback` | `Audit` | Read-only audit, apply changes, or restore from a backup. |
| `-Profile` | name from `profiles.psd1` | — | Preset or custom profile (`Basic`, `Recommended`, `Maximum`, ...). See [Profiles and Risk Levels](Profiles-and-Risk-Levels). |
| `-ProfileFile` | path to `.psd1` | `..\Common\profiles.psd1` | Your own profiles and risk rules file. |
| `-ExceptionFile` | path to `.csv` | `.\exceptions.csv` (if present) | UTF-8 CSV (`Id,Reason,Expires` with `yyyy-MM-dd`) of approved rule waivers. Active waivers report non-compliant rules as `EXCEPTION` and skip them during `Apply` / `-Review` / `-ApplyPlan`. Missing explicit file is an error; missing default file is ignored. Template: `..\Common\Templates\exceptions.example.csv`. `-ExportGpo` and `-ExportIntune` leave actively waived rules out (a GPO or Intune profile would enforce them) and list them in `waived-rules.csv`; export again after a waiver expires. |
| `-Baseline` | baseline names, `Auto`, `None` | from the profile (none without a profile) | Overlay STIGs from `Microsoft/Baselines/` (`Firewall`, `Defender`, `Edge`, `Chrome`, `Firefox`, `M365Apps`, `IIS`, `Exchange`, `SqlServer`, ...). An explicit `-Baseline` wins over `-Profile`. See [Supported Systems and Baselines](Supported-Systems-and-Baselines). |
| `-Severity` | `CAT1`, `CAT2`, `CAT3` | all | Filter rules by STIG severity (wins over `-Profile`). |
| `-BackupFile` | path to `.json` | — | Registry backup used with `-Mode Rollback`. |
| `-Policy` | switch | off | Runs the policy engine (`auditpol` + `secedit`) instead of the registry engine. Needs elevation even to audit. |
| `-PolicyType` | `Audit`, `Account`, `Right` | `Audit`, `Account` | Policy types with `-Policy` (wins over `-Profile`). `Right` only when selected explicitly or with `-Profile Maximum`. |
| `-Role` | `Member`, `DC` | `Member` | Windows Server only: member / standalone server or domain controller. |
| `-Modular` | switch | off | Runs the modular providers on `modular-settings.csv` (Rollback with `-BackupDir`). |
| `-RuleType` | provider names | the default providers | Filter modular rule types (`Service`, `Feature`, `Firewall`, `Defender`, `SecurityState`, `LocalAccount`, `Script`, `IIS`, `Exchange`, `SqlServer`, `MySQL`). |
| `-Review` | switch | off | Audit of all engines, one table with a Risk column, then a `Y/N` prompt (default `N`) before `Apply`. |
| `-NoPrompt` | switch | off | With `-Review` only: print the table (and write `-SavePlan`) and exit without asking. |
| `-SavePlan` | path to `.json` | — | With `-Review` only: save the reviewed changes to a plan file. |
| `-ApplyPlan` | path to `.json` | — | Apply only the rows in the plan. Refuses a plan from another host / OS / schema and skips rows whose live value or rule changed. |
| `-BackupDir` | folder path | — | Policy or modular backup folder used with `-Mode Rollback`. |
| `-ListBackups` | switch | off | Read-only. Lists available backups across `Microsoft/Common` and `%ProgramData%\Hardening\Backups` (or `-BackupRoot`) with timestamp, engine, entry count, size, validity/problems, and location. Combine with `-Policy` or `-Modular` to filter. Does not require elevation. |
| `-Latest` | switch | off | With `-Mode Rollback` only (cannot be combined with `-BackupFile` or `-BackupDir`). Selects the newest **valid** backup for the active engine (Registry, `-Policy`, or `-Modular`) and restores it. |
| `-BackupRoot` | folder path(s) | `..\Common` + `%ProgramData%\Hardening\Backups` | Override the directories scanned by `-ListBackups`, `-Mode Rollback -Latest`, and `-RemoveBackupsOlderThan`. |
| `-RemoveBackupsOlderThan` | integer (≥ 1) | — | Deletes backups older than N days (supports `-WhatIf` and `-Confirm`). Always keeps the newest backup per engine even when all backups are older than N days. |
| `-SkipRestorePoint` | switch | off | Do not create a Windows System Restore point before `Apply` (client Windows only; Server has none). |
| `-ExportGpo` | `Combined`, `PerRule` | — | Export GPO artifacts (`lgpo-registry.txt`, `GptTmpl.inf`, `audit.csv`) as one package or one folder per rule. |
| `-ExportIntune` | switch | off | Export an Intune OMA-URI JSON profile plus `Detect-Hardening.ps1` / `Remediate-Hardening.ps1`. |
| `-ExportDir` | folder path | automatic | Output folder for `-ExportGpo` / `-ExportIntune`. |
| `-ReportDir` | folder path | — | Write a compliance report for this run. See [Reporting and STIG Viewer](Reporting-and-STIG-Viewer). |
| `-ReportFormat` | `Html`, `Json`, `Cklb` | all three | Report formats for `-ReportDir`. |
| `-Language` | `en`, `bg` | `en` | Console output language. |
| `-WhatIf` | switch | off | Show the planned changes without applying them. |

**Cannot be combined:** `-Review`, `-ApplyPlan`, `-Mode Rollback`, `-ExportGpo`, `-ExportIntune`, `-ListBackups`, and `-RemoveBackupsOlderThan` are mutually exclusive. `-Latest` requires `-Mode Rollback` and cannot be combined with `-BackupFile` or `-BackupDir`. `-SavePlan` and `-NoPrompt` need `-Review`. `-Review`, `-ApplyPlan`, `-ListBackups`, and `-RemoveBackupsOlderThan` cannot be combined with `-Mode Apply`. Use `-Policy` or `-Modular` one at a time, or `-Review` for a combined run.

More per-OS detail (including `-Role DC`) is in the `README.md` of each OS folder.

## `Compare-StigRelease.ps1` parameters

Standalone read-only STIG version diff tool (`Microsoft\Common\Compare-StigRelease.ps1`). See [STIG Release Diff](Stig-Release-Diff) for the full release-update workflow.

| Parameter | Values | Default | Description |
|---|---|---|---|
| `-Old` | path to `.zip`, `.xml`, or `.csv` | — | Old STIG release archive/XCCDF, or old generated settings CSV (treated like `-OldSettings`). |
| `-New` | path to `.zip`, `.xml`, or `.csv` | — | New STIG release archive/XCCDF, or new generated settings CSV (treated like `-NewSettings`). |
| `-Benchmark` | substring | — | Selects one `*-xccdf.xml` entry when a zip contains multiple benchmarks (for example `Server` or `Site` for IIS). |
| `-OldSettings` | path to `.csv` | — | Old generated `stig-settings.csv` or `policy-settings.csv`. |
| `-NewSettings` | path to `.csv` | — | New generated `stig-settings.csv` or `policy-settings.csv` to compare against `-OldSettings`. |
| `-MarkdownPath` | file path | — | Write an English Markdown summary (UTF-8 without BOM, atomic write, supports `-WhatIf`). Target folder must already exist. |
| `-IncludeRevisionOnly` | switch | off | Also list rules whose only change is the `RuleId` revision (counted in the summary by default). |
| `-Language` | `en`, `bg` | `en` | Console output language (Markdown output is always English). |
| `-PassThru` | switch | off | Return the structured diff object (`Old`, `New`, `Rules`, `Settings`). |
| `-WhatIf` | switch | off | Preview writing `-MarkdownPath` without creating or modifying files. |
