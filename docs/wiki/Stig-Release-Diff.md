# STIG Release Diff

> **БГ:** `Microsoft\Common\Compare-StigRelease.ps1` е инструмент само за четене за сравняване на две версии на DISA STIG (`.zip` / `-xccdf.xml`) и/или генерирани CSV файлове (`stig-settings.csv`, `policy-settings.csv`). Не променя системата и не пипа CSV файловете в хранилището.

`Microsoft\Common\Compare-StigRelease.ps1` compares two DISA STIG releases and/or two generated settings CSVs so maintainers can see exactly what changed before updating rule sets or writing release notes.

It is completely read-only (except writing `-MarkdownPath` when requested, guarded by `ShouldProcess` / `-WhatIf`). Zip archives are read directly in memory without extracting anything to disk, and XML parsing prohibits DTDs.

## Examples

Compare two DISA STIG zip archives and write a Markdown report:

```powershell
.\Microsoft\Common\Compare-StigRelease.ps1 `
    -Old .\files\U_MS_Windows_10_V2R2_STIG.zip `
    -New .\files\U_MS_Windows_10_V3R6_STIG.zip `
    -MarkdownPath .\stig-diff.md
```

Pick one benchmark from a multi-XCCDF archive (such as IIS Server + Site):

```powershell
.\Microsoft\Common\Compare-StigRelease.ps1 `
    -Old .\files\U_MS_IIS_10-0_Old_STIG.zip `
    -New .\files\U_MS_IIS_10-0_New_STIG.zip `
    -Benchmark Site
```

Compare generated settings CSVs (registry or policy):

```powershell
.\Microsoft\Common\Compare-StigRelease.ps1 `
    -OldSettings '.\Microsoft\Windows 11\stig-settings.csv' `
    -NewSettings "$env:TEMP\win11-new\stig-settings.csv"
```

Compare both the STIG archives and the generated CSVs in one command (Bulgarian console output):

```powershell
.\Microsoft\Common\Compare-StigRelease.ps1 `
    -Old .\files\U_MS_Windows_10_V2R2_STIG.zip `
    -New .\files\U_MS_Windows_10_V3R6_STIG.zip `
    -OldSettings '.\Microsoft\Windows 10\stig-settings.csv' `
    -NewSettings "$env:TEMP\win10-new\stig-settings.csv" `
    -Language bg `
    -MarkdownPath .\win10-diff.md
```

## New STIG release workflow

1. Check for and download new STIG archives:
   ```powershell
   .\Microsoft\Common\Get-StigUpdates.ps1 -Download
   ```
2. Compare the old and new STIG zips:
   ```powershell
   .\Microsoft\Common\Compare-StigRelease.ps1 -Old .\files\<Old>.zip -New .\files\<New>.zip -MarkdownPath .\stig-diff.md
   ```
3. Regenerate the CSVs from the new XCCDF into a temporary folder (never overwrite the committed CSVs before reviewing):
   ```powershell
   .\Microsoft\Common\Convert-StigToCsv.ps1 -XccdfFile <new-xccdf.xml> -OutDir "$env:TEMP\stig-new" -Prefix stig
   .\Microsoft\Common\Convert-StigPolicyToCsv.ps1 -XccdfFile <new-xccdf.xml> -OutDir "$env:TEMP\stig-new"
   ```
4. Compare the committed CSVs against the regenerated copies:
   ```powershell
   .\Microsoft\Common\Compare-StigRelease.ps1 -OldSettings '.\Microsoft\Windows 11\stig-settings.csv' -NewSettings "$env:TEMP\stig-new\stig-settings.csv"
   ```
5. Copy the verified CSVs into the OS folder and review `git diff`.

## Rule categories

Rules are matched by `VulnId` (`V-xxxxxx`). Text fields (`Title`, `CheckText`, `FixText`) are whitespace-normalised before comparison so line re-wrapping alone is not reported as a change.

| Category | Meaning |
|---|---|
| `SeverityChanged` | `CAT1`/`CAT2`/`CAT3` changed (`Up` shown first in Red, `Down` in Yellow). |
| `Added` | Present only in the new release. |
| `Removed` | Present only in the old release. |
| `Renumbered` | A removed and an added rule with the same `StigId`: DISA gave the rule a new `VulnId`. Shown as old → new `VulnId`, with any severity change and changed text fields, and not counted as `Added`/`Removed`. |
| `Modified` | At least one of `StigId`, `Title`, `CheckText`, or `FixText` changed. |
| `RevisionOnly` | Only the `RuleId` revision changed. Counted in the summary; listed only with `-IncludeRevisionOnly`. |
| `Unchanged` | Identical across both releases (counted only). |

A rule whose severity and text both changed appears in both `SeverityChanged` and `Modified` lists, and is counted once in the summary totals (under `SeverityChanged`).

## Settings CSV categories

CSV format is detected automatically from the header (`Registry` vs `Policy`).

| Category | Meaning |
|---|---|
| `SeverityChanged` | Same rule `Id`, different `Severity`. |
| `ValueChanged` | Registry: `Path`, `Name`, `Type`, or `Value` changed (`Path`/`Name`/`Type` case-insensitive, `Value` exact). Policy: `Key`, `Op`, `Value`, or `Role` changed. |
| `Renumbered` | `Id` changed (e.g. `V-1234` → `V-1234-1`) while targeting the same registry `Path`+`Name` or policy `Type`+`Key`. |
| `Added` / `Removed` | Row present only on one side (after matching `Renumbered` pairs). |
