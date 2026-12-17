# Import, Compare & Merge Results

> **БГ:** `Import-HardeningResults.ps1` и разширеният `Export-HardeningReport.ps1` импортират външни резултати от **SCC / OpenSCAP** (XCCDF 1.1/1.2 TestResult, SCC ARF), **STIG Viewer** (`.ckl`, `.cklb`) и предишни **Hardening JSON** отчети за сравнение (Diff) или обединяване (Merge) с ръчни проверки. Инструментите са само за четене.

## Supported Input Formats

Format is detected by inspecting the document root (not just the file extension). XML parsing prohibits DTD declarations (`DtdProcessing = Prohibit`, `XmlResolver = $null`).

| Input | Format | Status mapping |
|---|---|---|
| SCC / OpenSCAP XCCDF TestResult | XML (XCCDF 1.1 & 1.2) and SCC ARF (`asset-report-collection`) | `pass`/`fixed` → `OK`, `fail` → `DIFF`, `notapplicable` → `NOT_APPLICABLE`, `notchecked`/`notselected`/`informational`/`unknown` → `NOT_REVIEWED`, `error` → `FAILED` |
| STIG Viewer Classic | `.ckl` XML (`CHECKLIST/STIGS/iSTIG/VULN`) | `NotAFinding` → `OK`, `Open` → `DIFF`, `Not_Applicable` → `NOT_APPLICABLE`, `Not_Reviewed` → `NOT_REVIEWED` |
| STIG Viewer v3 | `.cklb` JSON (`stigs[].rules[]`) | `not_a_finding` → `OK`, `open` → `DIFF`, `not_applicable` → `NOT_APPLICABLE`, `not_reviewed` → `NOT_REVIEWED` |
| Prior Hardening report | `hardening-report.json` / `rollup-report.json` (`SchemaVersion 1`) | Preserved as normalized report rows |

## Rule Matching

Rules are matched across sources in priority order:

1. `VulnId` (e.g. `V-253256`; multi-value Hardening suffixes `-1`, `-2` are stripped and aggregated into one rule state: any `DIFF`/`FAILED` → `DIFF`, all `OK`/`APPLIED` → `OK`, else worst-case)
2. `StigId` / `Rule_Ver` / `rule_version` (e.g. `WN11-SO-000030`)
3. `RuleIdBase` (`SV-xxxxx` without the `rNNN_rule` revision)

Duplicate keys within an external file emit a warning and keep the first entry.

## Examples

```powershell
# Compare any two supported files (no live scan required)
.\Microsoft\Common\Import-HardeningResults.ps1 -Path .\new.cklb -CompareWith .\old-scc-xccdf.xml -OutDir .\cmp -Language bg

# Merge a Hardening report with a manual STIG Viewer checklist (.ckl / .cklb)
.\Microsoft\Common\Export-HardeningReport.ps1 -InputReport .\report\hardening-report.json -MergeExternal .\manual.ckl -OutDir .\merged

# Export live rows and compare against a previous Hardening report
.\Microsoft\Common\Export-HardeningReport.ps1 -Rows $rows -CompareWith .\last\hardening-report.json -OutDir .\now

# Preview output paths without writing files
.\Microsoft\Common\Import-HardeningResults.ps1 -Path .\new.cklb -CompareWith .\old.xml -OutDir .\cmp -WhatIf
```

## Diff Mode (`-CompareWith`)

Compares the baseline against the current result set with zero double-counting and a `CAT1`/`CAT2`/`CAT3` breakdown:

- `NewlyFailing` (`Нови несъответствия`): `OK`/`APPLIED` → `DIFF`/`FAILED` (highlighted red in console)
- `Remediated` (`Отстранени`): `DIFF`/`FAILED` → `OK`/`APPLIED` (highlighted green in console)
- `StillFailing` (`Все още несъответстващи`): failing in both
- `UnchangedCompliant` (`Без промяна (ОК)`): compliant in both
- `StatusChanged` (`Променен статус`): other transitions (e.g. → `NOT_APPLICABLE`, → `EXCEPTION`)
- `Added` / `Removed` (`Добавени` / `Премахнати`): present only in current or baseline

Output includes colored console summary, a `Comparison` section in `hardening-report.json` (`SchemaVersion` remains `1`), and a filterable comparison table in `hardening-report.html`.

## Merge Mode (`-MergeExternal`)

- Rules checked automatically by the live scan always win; if an external file reports a different status, the rule is recorded in `Conflicts` (shown in both JSON and HTML).
- External-only rules (such as manual STIG checks) are added with `Engine = 'External'`, preserving their status, `finding_details`, and `comments`.
- In `.cklb` output, external comments and finding details are carried over with source attribution (`Source: <filename>`).

Default output folders (`Microsoft/Common/import-*/` and `Microsoft/Common/report-*/`) are git-ignored.
