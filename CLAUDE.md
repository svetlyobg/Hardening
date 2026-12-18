# CLAUDE.md

PowerShell tooling that audits and hardens Windows against the DISA STIG. No build step. CI (`.github/workflows/test.yml`) runs PSScriptAnalyzer and Pester 5 on `windows-latest` under PowerShell 7 and Windows PowerShell 5.1; `release.yml` creates a GitHub Release when a `v*` tag is pushed. Roadmap and open work: GitHub issues and milestones.

## Where things are (details load from the nested CLAUDE.md when you work there)

| Path | What | Details |
|---|---|---|
| `Microsoft/Windows 10`, `Windows 11`, `Windows Server 2016/2019/2022/2025` | per-OS `Run-Hardening.ps1` wrapper + generated rule CSVs | `Microsoft/Common/CLAUDE.md` |
| `Microsoft/Common/` | engines (Registry, Policy, Modular, Review/Plan), environment detection, profiles, reports, GPO/Intune export, STIG converters | `Microsoft/Common/CLAUDE.md` |
| `Microsoft/GUI/` | thin bilingual (EN/BG) WPF desktop UI (`Start-HardeningGui.ps1`, `MainWindow.xaml`, `Strings.psd1`, `Invoke-GuiJob.ps1`); runs engines in child processes via `Invoke-GuiJob.ps1`, no check/report logic of its own; session output in `Microsoft/Common/gui-*/` | - |
| `Microsoft/Common/Providers/` | modular providers (Service, Feature, Firewall, Defender, IIS, Exchange, SQL, MySQL, ...) | `Microsoft/Common/Providers/CLAUDE.md` |
| `Microsoft/Baselines/<Name>/` | OS-independent overlay STIGs (Firewall, Defender, browsers, Office, IIS, SQL, ...) | `Microsoft/Baselines/CLAUDE.md` |
| `Microsoft/EntraID/` | standalone read-only Entra ID STIG V1R2 audit (`Invoke-EntraAudit.ps1` + `entra-stig-rules.csv`: 10 rules `ENTR-ID-000030`–`ENTR-ID-003350`, `Invoke-MgGraphRequest` with read-only scopes, `-ReportDir` → `Common/Export-HardeningReport.ps1`) | - |
| `Microsoft/M365/` | offline CISA ScubaGear 2.0 JSON importer (`Import-ScubaResults.ps1`: converts `Results.*` to report rows, ignores `Raw`, `-ReportDir` → `Common/Export-HardeningReport.ps1`; tested on sample data only) | - |
| `tests/` | Pester 5 unit tests; `tests/vm/` live VM round trip | `tests/CLAUDE.md` |
| `docs/` | screenshots, `VM-TESTING.md`, `wiki/` (GitHub Wiki source: edit here, then publish to the wiki repo) | - |
| `files/` | official DISA STIG zips (`U_*_VxRy_*.zip`) | - |

Legacy, keep unchanged: per-finding `V-xxxxx.ps1`/`.bat` subfolders in `Microsoft/Windows 10/`, `Windows Defender Antivirus/`, `MS Office/`.

## Running and safety

```powershell
cd "Microsoft\Windows 11"                                # or any other OS folder
.\Run-Hardening.ps1                                      # registry rules, Audit (read-only, default)
.\Run-Hardening.ps1 -Profile Recommended -Language bg    # Basic|Recommended|Maximum, Bulgarian output
.\Run-Hardening.ps1 -Policy                              # audit/account policy (needs elevation even to read)
.\Run-Hardening.ps1 -Modular                             # modular provider rules
.\Run-Hardening.ps1 -Review -Profile Recommended         # unified diff + Risk table, Y/N prompt
Invoke-Pester -Path .\tests -Output Detailed             # from the repo root
```
- **Audit only on this machine.** Apply and Rollback change the system: run them here only when the user explicitly asks. Never run `tests/vm/Invoke-VmRoundTrip.ps1` here.
- Blocked scripts: `Set-ExecutionPolicy Bypass -Scope Process`, or `powershell -NoProfile -ExecutionPolicy Bypass -File .\Run-Hardening.ps1 ...`.

## Conventions

- Generated CSVs (`stig-*`, `policy-*`) are never hand-edited: change the converter and regenerate. `custom-settings.csv` / `modular-settings.csv` may be edited.
- Every change goes through `$PSCmdlet.ShouldProcess` (`-WhatIf` works end to end); `$ErrorActionPreference = 'Stop'`. Any Apply path: **back up first, then change, then verify**. Rollback re-verifies and throws on mismatch.
- Must work on Windows **Home**: only the registry, `auditpol` and `secedit` (no gpedit/LGPO).
- Must work on **Windows PowerShell 5.1**: wrap `if`-assigned collections and function results in `@(...)` (a single `[pscustomobject]` has no `.Count` in 5.1).
- Any `.ps1`/`.psd1` containing Cyrillic is saved as **UTF-8 with BOM**.
- User-facing output is bilingual: `-Language en|bg` (default `en`), internal state values stay English.
- Pure, testable helpers go above the `if ($MyInvocation.InvocationName -eq '.') { return }` guard.
- The six `Run-Hardening.ps1` wrappers differ only in `TargetOS` and the Server `-Role` parameter: keep them in sync.
- Update the root and per-OS `README.md` (BG + EN) together with behaviour changes.
- Backups, reports and exports go to git-ignored folders under `Microsoft/Common/`.
