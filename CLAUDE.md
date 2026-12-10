# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

PowerShell tooling that audits and hardens Windows machines against the DISA STIG. There is no build step or package step; `.github/workflows/test.yml` runs PSScriptAnalyzer and Pester 5 tests on `windows-latest` on push and pull requests, and `.github/workflows/release.yml` creates a GitHub Release when a `v*` tag is pushed.

Only `Microsoft/Common/`, `Microsoft/Windows 11/` and `Microsoft/Windows Server 2025/` hold the current, data-driven automation. `Microsoft/Windows 10/`, `Windows Defender Antivirus/`, `MS Office/` (one `V-xxxxx.ps1`/`.bat` script per finding) and `files/` (STIG zips, STIG Viewer, LGPO, CIS-CAT, SCC) are older material, kept unchanged.

## Running

Run from the OS folder. The default mode is Audit (read-only). Apply and Rollback change the system, so run them on this machine only when the user explicitly asks.

```powershell
cd "Microsoft\Windows 11"          # or "Microsoft\Windows Server 2025"
.\Run-Hardening.ps1                                     # registry rules, Audit
.\Run-Hardening.ps1 -Profile Recommended -Language bg   # preset profile (Basic|Recommended|Maximum) + Bulgarian output
.\Run-Hardening.ps1 -Policy                             # audit/account policy, Audit (needs elevation even to read)
.\Run-Hardening.ps1 -Mode Apply -Severity CAT1,CAT2 -WhatIf
.\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-<date>.json
.\Run-Hardening.ps1 -Policy -Mode Rollback -BackupDir ..\Common\policy-backup-<date>
.\Run-Hardening.ps1 -Policy -Role DC                    # Server 2025 only
.\Run-Hardening.ps1 -Profile Recommended -ExportGpo Combined -Language bg   # GPO export (Combined | PerRule)
```
If script execution is blocked, run `Set-ExecutionPolicy Bypass -Scope Process` in the current window or use `powershell -NoProfile -ExecutionPolicy Bypass -File .\Run-Hardening.ps1 ...`.

Check whether DISA published a newer STIG with `..\Common\Get-StigUpdates.ps1 [-Language bg] [-All] [-Keyword ...] [-Download [-WhatIf]]`. It queries the public cyber.mil catalog API (no system changes), compares the versioned zips in `files/` (`U_*_VxRy_*.zip`) with the latest catalog release, lists NEW/UPDATED entries since the previous run, and writes reports plus `stigs_baseline.json` to the git-ignored `Common/stig-updates/`. `-Download` saves only from `dl.dod.cyber.mil`/`dl.cyber.mil`, never extracts or runs anything, and the baseline is written last (not at all under `-WhatIf` or on error).

Regenerate the rule CSVs from a new STIG (extract `...Manual-xccdf.xml` from the zip in `files/`), then check the result with `git diff`:
```powershell
..\Common\Convert-StigToCsv.ps1       -XccdfFile <xml> -OutDir . -Prefix stig   # -> stig-settings.csv, stig-needs-review.csv
..\Common\Convert-StigPolicyToCsv.ps1 -XccdfFile <xml> -OutDir .                # -> policy-settings.csv, policy-needs-review.csv
```

### Tests
Pester 5 tests live under `tests/` and never modify the system (no registry, `auditpol`, or `secedit` calls):
- `tests/Invoke-PolicyHardening.Tests.ps1` — unit tests for the pure helpers in `Invoke-PolicyHardening.ps1` (`Test-Compliant`, `ConvertTo-SidSet`, `Test-AuditCompliant`, `Get-SecPolicyDifference`), loaded by dot-sourcing the script (`. .\Microsoft\Common\Invoke-PolicyHardening.ps1 -PolicyFile x`, which returns right after the `$MyInvocation.InvocationName -eq '.'` guard). Keep new comparison logic above that guard so it stays testable.
- `tests/Get-SystemEnvironment.Tests.ps1` — unit tests for `ConvertFrom-DsregcmdOutput`, `Get-VirtualizationPlatform`, `Test-RuleApplicability`, and `Get-JoinCompatibilityWarning`.
- `tests/ModularProviders.Tests.ps1` — unit tests for provider discovery, safety metadata (`SecurityState`/`Script` audit-only, `LocalAccount`/`Script` opt-in), `Resolve-ActiveRuleType`, every provider's pure `Test-*Compliant` helper, backup entry builders, GPO override & pending-reboot detection, remote-access / self-lockout / last-local-admin guards, elevation detection, and `Test-RollbackEntryRestored`.
- `tests/ProfilesAndPlan.Tests.ps1` — unit tests for `Import-HardeningProfileConfig`, `Resolve-HardeningProfile` (verifying `Basic`/`Recommended`/`Maximum` presets and validation), `Get-RuleRiskLevel` (data-driven `RiskRules` + per-row `Risk` override), canonical serialization (`ConvertTo-CanonicalRegistryValue`, `ConvertTo-CanonicalModularCurrent`, `ConvertTo-CanonicalPolicyCurrent`), `Test-PlanItemCurrentMatch`, `Test-HardeningPlanDocument`, and `-IncludeId` / `ConvertTo-SecPolicyInfContent` filtering.
- `tests/Get-StigUpdates.Tests.ps1` — unit tests for the pure helpers in `Get-StigUpdates.ps1` (catalog cleaning, old/new baseline formats, keyword filter, `Compare-StigCatalog`, `VxRy` version/package-key parsing, `Compare-RepoStigVersion`, download host allowlist). No network calls; the script returns right after its dot-source guard.
- `tests/SettingsCsv.Tests.ps1` — validates every `*-settings.csv` in `Microsoft/Windows 11` and `Microsoft/Windows Server 2025` (required columns, unique `Id` per file and across all CSVs in each OS folder, allowed `Severity`/`Risk`, registry `Type`, clean `HKLM\` paths/names without parentheses, double spaces, or padded segments, policy `Type` and `Op`, modular provider `Type` and OS-appropriate starter rules).

Run locally from the repo root (requires Pester 5+):
```powershell
Invoke-Pester -Path .\tests -Output Detailed
```
GitHub Actions (`.github/workflows/test.yml`) runs PSScriptAnalyzer and Pester 5 on `windows-latest` on every push and pull request.

## Architecture

- **`Run-Hardening.ps1` (per OS)** is a thin wrapper. It validates mutually exclusive modes (`-Review`, `-ApplyPlan`, `-Mode Rollback`, `-ExportGpo`), rejects combining `-Mode Apply` with `-Review`/`-ApplyPlan`, and enforces dependent flags (`-SavePlan`/`-NoPrompt` require `-Review`), calls `Common/Get-SystemEnvironment.ps1` (`Test-HardeningCompatibility`), and resolves `-Profile` at runtime from `Common/profiles.psd1` (or `-ProfileFile`). Without `-Policy`/`-Modular`/`-Review`/`-ApplyPlan` it runs only the registry engine on `stig-settings.csv` + `custom-settings.csv`. With `-Policy` it runs only the policy engine on `policy-settings.csv`. With `-Modular` it runs only `Invoke-ModularHardening.ps1` on `modular-settings.csv`. With `-Review` or `-ApplyPlan` it delegates to `Common/Invoke-ReviewAndPlan.ps1`. With `-ExportGpo Combined|PerRule` it delegates to `Common/Export-HardeningGpo.ps1`. The two wrappers differ only in the Server `-Role` parameter and `TargetOS`; keep them in sync.
- **`Common/profiles.psd1` + `Common/Get-HardeningProfile.ps1`** hold data-driven profile definitions (`Basic`, `Recommended`, `Maximum`, plus custom profiles), data-driven `RiskRules` (per-row `Risk` overrides `RiskRules`; exact keys use `-ieq`, `*Match` keys use `-imatch`, AND within a rule, first match wins; Severity is never treated as risk), canonical value serializers (`ConvertTo-CanonicalRegistryValue`, `ConvertTo-CanonicalPolicyCurrent`, `ConvertTo-CanonicalModularCurrent`), plan validation (`Test-HardeningPlanDocument`, `Test-PlanItemCurrentMatch`), `-IncludeId` filtering (`Select-FilteredHardeningRow`), and the shared `Invoke-HardeningRestorePoint` helper (prints a VM checkpoint note on Windows Server and creates at most one restore point per run on client Windows).
- **`Common/Invoke-ReviewAndPlan.ps1`** orchestrates `-Review` (read-only Audit across Registry, Policy when elevated, and Modular rules → unified Risk table → optional atomic `plan.json` via `-SavePlan` → `Y/N` prompt defaulting to No, executing the exact in-memory plan through the same `ApplyPlan` path) and `-ApplyPlan` (validates `SchemaVersion`, `TargetOS`, `Host.ComputerName`, and rejects audit-only items; always uses CSV `Wanted` values, skipping removed/changed rules or drifted live values; prints one combined backup & exact `Rollback` command summary).
- **`Common/Get-SystemEnvironment.ps1`** detects `Caption`, `EditionID`, `DisplayVersion`, full `Build.UBR`, `DomainRole` (Workgroup / Domain Member / DC), Entra/Hybrid join (`dsregcmd /status` via `ConvertFrom-DsregcmdOutput`), virtualization (`Get-VirtualizationPlatform`), `ServerCore` vs `DesktopExperience`, and installed roles (`IIS`, `DNS`, `ADDS`, `HyperV`). Includes `Test-RuleApplicability` (returns `NOT_APPLICABLE` / `НЕПРИЛОЖИМО` for rules whose `AppliesTo` tags do not match) and emits both Hybrid-join GPO/Intune conflict and Domain-member `Apply` warnings when both apply.
- **`Common/Invoke-ModularHardening.ps1` + `Common/Providers/*.ps1`** is a standalone, extensible engine that discovers providers automatically (`Service`, `Feature`, `Firewall`, `Defender`, `SecurityState`, `LocalAccount`, `Script`). Each provider implements `Get-<Type>ProviderInfo`, `Get-<Type>State`, pure `Test-<Type>Compliant`, and (when `SupportsApply = $true`) `ConvertTo-<Type>BackupEntry`, `Set-<Type>State`, and `Restore-<Type>State`. `SecurityState` and `Script` are strictly audit-only (no `Set`). `LocalAccount` and `Script` are `OptInOnly` (off by default like `Right`, requiring `-RuleType` or `-Profile Maximum`); `Script` checks must be read-only and loaded only from trusted CSVs; `LocalAccount` never disables/renames the current user or the last enabled member of the local Administrators group (`S-1-5-32-544`). `Firewall` reads effective state from `ActiveStore` (while writing to the local store and reporting GPO overrides clearly) and skips inbound-blocking changes when the current session, other host RDP sessions, or established WinRM connections are active (fail-safe when in doubt). `Feature` reports `EnablePending`/`DisablePending`/`RestartNeeded` as `PENDING_REBOOT` / `ИЗИСКВА_РЕСТАРТ`. Non-elevated `Audit` reports rows requiring elevation as `NEEDS_ADMIN` / `НУЖНИ_ПРАВА` instead of crashing; per-row `try/catch` marks exceptions `FAILED` with a `Reason` column while preserving written backups and printing the full table/summary. `Service` normalizes `AutomaticDelayedStart` to `Automatic` for PowerShell 5.1 `Set-Service` compatibility. Apply writes each previous state atomically to `Common/modular-backup-<timestamp>/manifest.json` before changing it, then re-verifies; `Rollback` re-reads each restored entry and throws `Rollback INCOMPLETE` / `Rollback е НЕПЪЛЕН` on any mismatch.
- **`Common/Export-HardeningGpo.ps1`** exports selected registry and policy rules as GPO-ready files (`lgpo-registry.txt`, `GptTmpl.inf`, `audit.csv`, `README-IMPORT.txt`) with dated comments — either as one `Combined` package or one folder `PerRule`. Default output folders (`Common/gpo-export-*/`) are git-ignored.
- **`Common/Invoke-RegistryHardening.ps1`** reads CSVs (`Id,Severity,Path,Name,Type,Value,Description[,StigId]`). Paths are full `HKLM\...` paths used through `Registry::`. When the same Path+Name appears twice, the first row wins (the STIG file is listed before the custom one). A value counts as OK only if it exists, has the CSV's registry **type** and has the wanted value; a missing value is DIFF. Before the first change in `Apply`, it attempts to create a Windows System Restore point (`root\default:SystemRestore` `CreateRestorePoint`, warning on failure unless `-SkipRestorePoint` is set), then writes each old value (raw, unexpanded, with its original type, or `null` if it was absent) to `Common/backup-<timestamp>.json` **before** each change, atomically through a `.tmp` file. Rollback restores that type, or deletes values that were absent.
- **`Common/Invoke-PolicyHardening.ps1`** handles three row types (`Type,Id,Severity,Role,Key,Op,Value,Description,StigId`):
  - `Audit`: advanced audit policy via `auditpol` (English subcategory names). Apply only enables what is missing and never turns auditing off.
  - `Account`: secedit `[System Access]` keys, compared with `Op` (`eq`, `ge`, `le`, `le_nz`, `ge_or0`).
  - `Right`: secedit `[Privilege Rights]`, an exact SID-set match. It is off by default because it can lock users out, so it must be requested with `-PolicyType Right` (or `-Profile Maximum`).
  - Apply attempts to create a System Restore point (unless `-SkipRestorePoint` is set), then saves `audit.csv` + `secpol.inf` to `Common/policy-backup-<timestamp>/` and makes no change without a complete backup. It runs one `secedit /configure` with a fresh temp `.sdb` each time, then reads the settings back: rows become `APPLIED` only if they now comply, otherwise `FAILED`. Rollback also re-exports and diffs against the backup, and throws "Rollback INCOMPLETE" on any mismatch.
- **Output & Localization:** Both engines support `-Language en|bg` (default `en`), translating console messages, table headers, status labels (`OK`/`ОК`, `DIFF`/`РАЗЛИКА`, `APPLIED`/`ПРИЛОЖЕНО`, `FAILED`/`НЕУСПЕШНО`), and policy values while keeping internal state values unchanged. Status cells and summary counts use traffic-light colors (`Green` for OK/APPLIED, `Yellow` for DIFF, `Red` for FAILED).
- **Converters** treat the XCCDF purely as data. Anything that cannot be expressed exactly (ranges, conditional/NA, HKCU, non-registry, Deny-rights, unmapped accounts) goes to the `*-needs-review.csv` files with a reason instead of being guessed.
- Backups are written next to the engines (`$PSScriptRoot` = `Microsoft/Common`) and are git-ignored.

## Conventions

- Generated CSVs (`stig-*`, `policy-*`) must not be hand-edited. Change the converter and regenerate. `custom-settings.csv` holds hand-written extras and may be edited.
- Every change goes through `$PSCmdlet.ShouldProcess`, so `-WhatIf` works end to end, and `$ErrorActionPreference = 'Stop'` is set. Keep the order "back up first, then change, then verify" in any new Apply path.
- Everything must work on Windows **Home** (no gpedit/LGPO), so use only the registry, `auditpol` and `secedit`.
- Keep `.ps1`/`.psd1` files containing Cyrillic (`profiles.psd1`, `Get-HardeningProfile.ps1`, `Invoke-ReviewAndPlan.ps1`, `Get-StigUpdates.ps1`, `Invoke-RegistryHardening.ps1`, `Invoke-PolicyHardening.ps1`, `Invoke-ModularHardening.ps1`, `Get-SystemEnvironment.ps1`, `Export-HardeningGpo.ps1`, `Providers/Firewall.ps1`, `Providers/Defender.ps1`, `Providers/LocalAccount.ps1`, and both `Run-Hardening.ps1` wrappers) saved as **UTF-8 with BOM** so Windows PowerShell 5.1 parses them cleanly.
- The root and per-OS `README.md` files document parameters and caveats. Update them together with behaviour changes.
