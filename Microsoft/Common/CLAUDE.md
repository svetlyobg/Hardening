# Microsoft/Common/

Shared engines used by every OS wrapper. Providers: `Providers/CLAUDE.md`. Overlay baselines: `../Baselines/CLAUDE.md`.

## OS wrappers (`Microsoft/<OS>/Run-Hardening.ps1`)

Thin wrappers (Windows 10, 11, Server 2016/2019/2022/2025) that differ only in `TargetOS` and the Server `-Role` parameter; keep them in sync. They validate mutually exclusive modes (`-Review`, `-ApplyPlan`, `-Mode Rollback`, `-ExportGpo`, `-ExportIntune`), reject `-Mode Apply` with `-Review`/`-ApplyPlan`, require `-Review` for `-SavePlan`/`-NoPrompt`, call `Test-HardeningCompatibility`, and resolve `-Profile` from `profiles.psd1` (or `-ProfileFile`). Dispatch:
- default: registry engine on `stig-settings.csv` + `custom-settings.csv` (+ applicable baselines)
- `-Policy`: policy engine on `policy-settings.csv`
- `-Modular`: `Invoke-ModularHardening.ps1` on `modular-settings.csv` (+ baseline `modular-settings.csv`)
- `-Review` / `-ApplyPlan`: `Invoke-ReviewAndPlan.ps1`
- `-ExportGpo Combined|PerRule`: `Export-HardeningGpo.ps1`; `-ExportIntune`: `Export-HardeningIntune.ps1`
- `-ReportDir` (+ `-ReportFormat Html,Json,Cklb`): engines run with `-PassThru` and rows go to `Export-HardeningReport.ps1`

## Engines

- **`Invoke-RegistryHardening.ps1`** — CSV `Id,Severity,Path,Name,Type,Value,Description[,StigId]`, full `HKLM\...`/`HKCU\...` paths through `Registry::`. A value is OK only if it exists with the CSV's registry **type** and the wanted value; missing is DIFF. Same Path+Name twice: the first row wins (STIG before custom), conflicting values warn (`Merge-RegistryRuleSet`). `HKCU\...` rules: Audit reads all loaded interactive user hives (`HKEY_USERS\<SID>`, falling back to `HKCU` when non-elevated; helpers `Test-IsHkcuRegistryPath`, `Get-HkcuSubPath`, `Test-InteractiveUserSid`, `Resolve-HkcuTargetHive`, `Test-HkcuAggregateCompliance`); Apply/Rollback also mount and cleanly unload `C:\Users\Default\NTUSER.DAT` (and offline profile hives on Rollback) in `try/finally` (`ConvertTo-RegistryBackupEntry`, `Resolve-RollbackTargetPath`). Apply: restore point first (`root\default:SystemRestore` `CreateRestorePoint`, warning on failure; skipped with `-SkipRestorePoint`), then each old value (raw, unexpanded, original type, or `null` if absent) goes to `backup-<timestamp>.json` atomically via `.tmp` **before** the change. Rollback restores the type or deletes values that were absent, then reads every restored value back (raw, before the hives are unloaded; `Test-RegistryRollbackValueMatch`: DWord/QWord unsigned, strings case-sensitive, arrays element-wise) and throws "Rollback INCOMPLETE" listing each mismatch. Empty keys that Apply created are left in place. After Apply on browser/Office baselines it prints a bilingual "restart the app" note.
- **`Invoke-PolicyHardening.ps1`** — rows `Type,Id,Severity,Role,Key,Op,Value,Description,StigId`:
  - `Audit`: advanced audit policy via `auditpol` (English subcategory names); Apply only enables what is missing, never turns auditing off.
  - `Account`: secedit `[System Access]`, `Op` = `eq`, `ge`, `le`, `le_nz`, `ge_or0`.
  - `Right`: secedit `[Privilege Rights]`, exact SID-set match; off by default (lockout risk), needs `-PolicyType Right` or `-Profile Maximum`.
  - Apply: restore point, then `audit.csv` + `secpol.inf` to `policy-backup-<timestamp>/` (no change without a complete backup), one `secedit /configure` with a fresh temp `.sdb`, read back: `APPLIED` only if compliant, else `FAILED`. Rollback re-exports, diffs, throws "Rollback INCOMPLETE" on mismatch.
- **`Invoke-ModularHardening.ps1`** — provider engine, see `Providers/CLAUDE.md`. Backups in `modular-backup-<timestamp>/manifest.json`.
- **`Invoke-ReviewAndPlan.ps1`** — `-Review`: read-only Audit across Registry, Policy (when elevated) and Modular → unified Risk table → optional atomic `plan.json` (`-SavePlan`) → `Y/N` prompt defaulting to No, executing the exact in-memory plan through the `ApplyPlan` path. `-ApplyPlan`: validates `SchemaVersion`, `TargetOS`, `Host.ComputerName`, rejects audit-only items, always uses CSV `Wanted` values, skips removed/changed rules and drifted live values, prints one combined backup + exact Rollback command summary. Upfront elevation check (`Test-ApplyPlanElevationRequirement`): non-elevated `-WhatIf` only for Registry-only plans.

## Shared helpers

- **`profiles.psd1` + `Get-HardeningProfile.ps1`** — profiles (`Basic`, `Recommended`, `Maximum`, custom); `RiskRules` (per-row `Risk` overrides; exact keys `-ieq`, `*Match` keys `-imatch`, AND within a rule, first match wins; Severity is never risk); canonical serializers (`ConvertTo-CanonicalRegistryValue`, `ConvertTo-CanonicalPolicyCurrent`, `ConvertTo-CanonicalModularCurrent`); plan validation (`Test-HardeningPlanDocument`, `Test-PlanItemCurrentMatch`); `-IncludeId` filtering (`Select-FilteredHardeningRow`); `Invoke-HardeningRestorePoint` (VM checkpoint note on Server, at most one restore point per run on client); rule waivers (`Resolve-HardeningExceptionFile`, `Import-HardeningException`, `Resolve-RuleException`, `Get-ExpiredRuleException`, `Resolve-RuleExceptionState`, `Split-WaivedHardeningRow` for exports and `-ApplyPlan`, template in `Templates/exceptions.example.csv`).
- **`Get-SystemEnvironment.ps1`** — `Get-HardeningEnvironment`: `Caption`, `EditionID`, `DisplayVersion`, full `Build.UBR`, `DomainRole` (Workgroup / Domain Member / DC), Entra/Hybrid join (`dsregcmd /status` → `ConvertFrom-DsregcmdOutput`), virtualization (`Get-VirtualizationPlatform`, `IsVirtual`), `ServerCore` vs `DesktopExperience`, installed roles (`IIS`, `DNS`, `ADDS`, `HyperV`, `DHCP`, `Exchange`) and software. `Test-RuleApplicability` (`AppliesTo` → `NOT_APPLICABLE` / `НЕПРИЛОЖИМО`), `Test-BaselineApplicability`, Hybrid-join and Domain-member Apply warnings.
- **`Invoke-Hardening.ps1`** — unified entry: auto-detects the OS (`Resolve-TargetOsFromEnvironment`) and forwards to the wrapper, or runs in parallel over WinRM (`-ComputerName` / `-Session`, `Invoke-Command`), keeping backups on each target and writing per-host + rollup reports locally. The remote block stages `Common`/`Baselines`/OS data (minus local backup/report folders, `Test-RemoteStageExcludedPath`) into `%TEMP%\HardeningRemote_<guid>`, runs with `ExecutionPolicy Bypass -Scope Process`, and before deleting the stage moves the engines' backups (`$script:HardeningBackupNamePattern`) to `%ProgramData%\Hardening\Backups` (ACL Administrators + SYSTEM) and returns `BackupPaths`; if that fails it keeps the stage and says so. Remote `-Mode Rollback` takes one target plus `-BackupFile`/`-BackupDir` (`Get-RemoteModeError`). Has its own `param()` block: do not dot-source it into a script with overlapping parameter names. It dot-sources `Export-HardeningReport.ps1`, whose `$Mode`/`$Language`/`$PassThru` params reset its own, so it saves and restores its parameters around that (until this fix every `-Mode Apply` ran as Audit).

## Exports and reports (output folders git-ignored)

- **`Export-HardeningReport.ps1`** — bilingual HTML & JSON reports (by CAT, Set, Machine), STIG Viewer v3 `.cklb` (`OK`/`APPLIED` → `not_a_finding`, `DIFF`/`FAILED`/`EXCEPTION` → `open` with waiver reason/expiry in comments, `NOT_APPLICABLE` → `not_applicable`, needs-review/skipped → `not_reviewed`), `Excepted` summary count separate from compliant/open, `-MergeReports` rollup with top failing rules (excluding `EXCEPTION`). → `report-*/`
- **`Export-HardeningGpo.ps1`** — `lgpo-registry.txt`, `GptTmpl.inf`, `audit.csv`, `README-IMPORT.txt`, `Combined` or `PerRule`; `-ExceptionFile` leaves actively waived rules out and lists them in `waived-rules.csv`. → `gpo-export-*/`
- **`Export-HardeningIntune.ps1`** — Graph OMA-URI custom profile (`intune-custom-profile.json`, `oma-uri-settings.csv`, `unmapped-rules.csv`) + `Detect-Hardening.ps1` / `Remediate-Hardening.ps1`; `-ExceptionFile` leaves actively waived rules out (`waived-rules.csv`, `WaivedCount`). → `intune-export-*/`

## STIG updates and converters

- **`Get-StigUpdates.ps1`** `[-Language bg] [-All] [-Keyword ...] [-Download [-WhatIf]]` — queries the public cyber.mil catalog (no system changes), compares the `files/` zips (`U_*_VxRy_*.zip`) with the latest release, lists NEW/UPDATED since the last run, writes reports + `stigs_baseline.json` to `stig-updates/`. `-Download` only from `dl.dod.cyber.mil`/`dl.cyber.mil`, never extracts or runs anything; the baseline is written last (not under `-WhatIf` or on error).
- **Converters** treat the XCCDF purely as data; anything not expressible exactly (ranges, conditional/NA, multi-value "also acceptable", unsupported hives, non-registry, Deny rights, unmapped accounts) goes to `*-needs-review.csv` with a reason. Rules with several registry values get `$vid-1`, `$vid-2` Ids. Regenerate from an extracted `...Manual-xccdf.xml`, then check `git diff`:
  ```powershell
  ..\Common\Convert-StigToCsv.ps1       -XccdfFile <xml> -OutDir . -Prefix stig   # stig-settings.csv, stig-needs-review.csv
  ..\Common\Convert-StigPolicyToCsv.ps1 -XccdfFile <xml> -OutDir .                # policy-settings.csv, policy-needs-review.csv
  ```

## Output and localization

All engines take `-Language en|bg`: console messages, table headers, status labels (`OK`/`ОК`, `DIFF`/`РАЗЛИКА`, `APPLIED`/`ПРИЛОЖЕНО`, `FAILED`/`НЕУСПЕШНО`) and policy values are translated; internal state values stay English. Traffic-light colors: Green OK/APPLIED, Yellow DIFF, Red FAILED.
