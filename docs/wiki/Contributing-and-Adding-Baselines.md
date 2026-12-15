# Contributing and Adding Baselines

> **БГ:** Как да обновите правилата до нова версия на STIG, да добавите нов набор (baseline) или модулен доставчик (provider) и как да пуснете тестовете.

## Ground rules

- **Never hand-edit generated CSVs** (`stig-*.csv`, `policy-*.csv`): change the converter and regenerate. `custom-settings.csv` and `modular-settings.csv` are hand-written and may be edited.
- **Back up first, then change, then verify.** Every change goes through `ShouldProcess`, so `-WhatIf` must work end to end. Rollback re-verifies and throws on mismatch.
- **Windows Home:** use only the registry, `auditpol` and `secedit` (no `gpedit`, no `LGPO`).
- **Windows PowerShell 5.1:** wrap `if`-assigned collections and function results in `@(...)`: a single object has no `.Count` in 5.1.
- **Bilingual output:** user-facing text supports `-Language en|bg`; internal state values stay English.
- Files (`.ps1`, `.psd1`) that contain Cyrillic are saved as **UTF-8 with BOM**.
- Pure, testable helpers go above the `if ($MyInvocation.InvocationName -eq '.') { return }` guard.
- The six `Run-Hardening.ps1` wrappers differ only in `TargetOS` and the Server `-Role` parameter: change all six together.
- Update the root and per-OS `README.md` in **both** languages when behaviour changes.

## Updating to a newer STIG

1. Check for new releases (reads the public cyber.mil catalog, changes nothing):
   ```powershell
   cd Microsoft\Common
   .\Get-StigUpdates.ps1                       # repo zips in files/ vs. the latest release
   .\Get-StigUpdates.ps1 -Keyword 'server 2025'
   .\Get-StigUpdates.ps1 -Download -WhatIf     # what would be downloaded
   ```
2. Put the new `U_*_VxRy_*.zip` in `files/` and extract the `...Manual-xccdf.xml`.
3. Regenerate from the OS (or baseline) folder:
   ```powershell
   ..\Common\Convert-StigToCsv.ps1       -XccdfFile <xml> -OutDir . -Prefix stig   # stig-settings.csv, stig-needs-review.csv
   ..\Common\Convert-StigPolicyToCsv.ps1 -XccdfFile <xml> -OutDir .                # policy-settings.csv, policy-needs-review.csv
   ```
4. Review `git diff`: added, removed and changed rules. Rules that cannot be expressed exactly (ranges, conditional checks, non-registry settings, Deny rights, unmapped accounts) go to `*-needs-review.csv` with a reason.
5. Update the STIG version in the READMEs and run the tests.

## Adding an overlay baseline

1. Create `Microsoft/Baselines/<Name>/baseline.psd1` (UTF-8 with BOM because of the Bulgarian name):
   ```powershell
   @{
       Name        = 'MyApp'
       DisplayName = @{ en = 'My App V1R1'; bg = 'My App V1R1 (приложение)' }
       StigFile    = 'U_MyApp_V1R1_STIG.zip'      # must exist in files/
       Detect      = 'MyAppInstalled'
   }
   ```
2. Generate `stig-settings.csv` / `stig-needs-review.csv` with `Convert-StigToCsv.ps1`. Optionally add a hand-written `custom-settings.csv` (registry) and `modular-settings.csv` (provider rules, often with `AppliesTo = Role:<X>`).
3. Add the `Detect` check to `Test-BaselineApplicability` in `Microsoft/Common/Get-SystemEnvironment.ps1`. Use read-only checks only (`App Paths`, `Uninstall` keys, ClickToRun, services). `Always` needs no code.
4. Add the baseline to the profiles you want in `Microsoft/Common/profiles.psd1`, plus any `RiskRules` (High-risk rules must come before the catch-all rules).
5. Ids must be unique across every baseline and OS folder: `tests/SettingsCsv.Tests.ps1` checks this and validates every CSV and `baseline.psd1`.
6. Add the baseline to the README tables (BG + EN) and to [Supported Systems and Baselines](Supported-Systems-and-Baselines).

## Adding a modular provider

Providers live in `Microsoft/Common/Providers/<Type>.ps1` and are discovered automatically. Implement:

| Function | Required | Purpose |
|---|---|---|
| `Get-<Type>ProviderInfo` | yes | name, `SupportsApply`, `OptInOnly` |
| `Get-<Type>State` | yes | read the current state (read-only) |
| `Test-<Type>Compliant` | yes | pure comparison, no system access |
| `ConvertTo-<Type>BackupEntry` | if `SupportsApply` | what to save before a change |
| `Set-<Type>State` | if `SupportsApply` | apply, with `ShouldProcess` |
| `Restore-<Type>State` | if `SupportsApply` | Rollback |

The engine writes the backup to `modular-backup-<timestamp>/manifest.json` before `Set`, re-verifies after Apply, and checks Rollback with `Test-RollbackEntryRestored`. Make a provider `OptInOnly` if a wrong value can lock someone out. Audit-only providers do not implement `Set` / `Restore`.

## Tests

```powershell
Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser -Force -SkipPublisherCheck   # once
Invoke-Pester -Path .\tests -Output Detailed                                                   # from the repo root
```

- The Pester tests are **read-only**: they never touch the registry, `auditpol` or `secedit`. Mock or use pure helpers.
- Run them under **both** PowerShell 7 and Windows PowerShell 5.1.
- CI (`.github/workflows/test.yml`) runs PSScriptAnalyzer and Pester on `windows-latest` under both editions for every push and pull request. Keep the analyzer at 0 errors and add no new warnings.
- `Apply` / `Rollback` changes are verified on a **disposable VM** with `tests\vm\Invoke-VmRoundTrip.ps1` (Audit → Apply → Audit → Rollback → Audit, `PASS` / `WARN` / `FAIL`). Never run it on your own computer. Checklist: [`docs/VM-TESTING.md`](https://github.com/svetlyobg/Hardening/blob/main/docs/VM-TESTING.md).

## Pull requests

1. Fork, create a branch, make the change with tests.
2. Run Pester (7 and 5.1) and PSScriptAnalyzer locally.
3. Describe what changed and how you verified it. For Apply / Rollback changes, attach the `roundtrip-summary.md` from a VM run.

Releases: pushing a `v*` tag (for example `v2.1.0`) makes `.github/workflows/release.yml` create a GitHub Release with generated notes; tags with a `-` (for example `v2.1.0-rc1`) become pre-releases.
