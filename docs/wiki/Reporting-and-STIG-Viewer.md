# Reporting and STIG Viewer

> **БГ:** С `-ReportDir` всяко изпълнение записва HTML и JSON отчет и STIG Viewer чеклист (`.cklb`). С `-MergeReports` отчетите от много компютри се обединяват в един.

## Reports from any run

```powershell
.\Run-Hardening.ps1 -Profile Recommended -ReportDir ..\Common\report-pc1
.\Run-Hardening.ps1 -Profile Recommended -ReportDir .\report -ReportFormat Html,Json -Language bg
```

`-ReportFormat` takes `Html`, `Json`, `Cklb` (default: all three). Reports work with every mode (`Audit`, `Apply`, `-Policy`, `-Modular`) and with `Invoke-Hardening.ps1`.

| File | What it is |
|---|---|
| `hardening-report.html` | bilingual page: compliance % overall, by `CAT1` / `CAT2` / `CAT3`, by rule set and by machine, plus every row |
| `hardening-report.json` | the same rows as data, for scripts and for `-MergeReports` |
| `<HOST>-<OS>.cklb` | STIG Viewer v3 checklist |

Report folders under `Microsoft/Common/` (`report-*`) are git-ignored: they describe your machine, so do not publish them.

## Status values

| Status (EN / BG) | Meaning |
|---|---|
| `OK` / `ОК` | already compliant |
| `DIFF` / `РАЗЛИКА` | differs from the STIG (missing values count as DIFF) |
| `EXCEPTION` / `ИЗКЛЮЧЕНИЕ` | non-compliant rule covered by an active waiver in `exceptions.csv` / `-ExceptionFile` (not modified by `Apply`, shown separately from compliant/open counts) |
| `APPLIED` / `ПРИЛОЖЕНО` | changed by this run and verified |
| `FAILED` / `НЕУСПЕШНО` | the change or the check failed; see the `Reason` column |
| `NOT_APPLICABLE` / `НЕПРИЛОЖИМО` | the rule or baseline does not apply to this machine |
| `NEEDS_ADMIN` / `НУЖНИ_ПРАВА` | the check needs an elevated window |
| `PENDING_REBOOT` / `ИЗИСКВА_РЕСТАРТ` | a Windows feature change waits for a reboot, or a SQL Server setting waits for a service restart (the service is named in Reason) |
| `SKIPPED` | deliberately not changed (lockout guard, duplicate ASR rule, drifted plan row) |

## STIG Viewer (`.cklb`)

Open the `.cklb` file in **STIG Viewer 3** to review, comment and hand over findings. Statuses map like this:

| Hardening | STIG Viewer |
|---|---|
| `OK`, `APPLIED` | `not_a_finding` |
| `DIFF`, `FAILED` | `open` |
| `EXCEPTION` | `open` (accepted risk — waiver reason and expiry date are included in `comments` and `finding_details`) |
| `NOT_APPLICABLE` | `not_applicable` |
| rules in `*-needs-review.csv` | `not_reviewed` |

Rules that cannot be automated exactly (ranges, conditional checks, non-registry settings) stay `not_reviewed`, so the checklist still covers the full STIG and you check those by hand.

## Many machines: `-MergeReports`

Collect the `hardening-report.json` files from several computers and build one rollup:

```powershell
.\Microsoft\Common\Export-HardeningReport.ps1 -MergeReports '.\reports\*\hardening-report.json' -OutDir .\rollup -Language bg
```

`rollup-report.html` and `rollup-report.json` show compliance per machine and rank the rules that fail most often. `Invoke-Hardening.ps1 -ComputerName ... -ReportDir ...` builds the same rollup for you after a WinRM run (see [Remote, Intune and GPO](Remote-Intune-and-GPO)).

## Entra ID

`Invoke-EntraAudit.ps1 -ReportDir <folder>` writes the same three formats for the tenant audit (see [Supported Systems and Baselines](Supported-Systems-and-Baselines#microsoft-entra-id-cloud)).

## Importing, Comparing & Merging External Results

See [Import, Compare & Merge Results](Import-and-Compare-Results) for importing XCCDF / SCC ARF / `.ckl` / `.cklb` / prior JSON reports, diffing two runs (`-CompareWith`), and merging manual checklists (`-MergeExternal`).
