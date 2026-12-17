# Desktop GUI (WPF) / Графичен интерфейс

A thin, bilingual (**EN / BG**) WPF desktop interface over the existing PowerShell engines (`Microsoft/GUI/Start-HardeningGui.ps1`). It contains **no** hardening, compliance, or reporting logic of its own — every action runs the existing `Microsoft/Common/` scripts in a child process and prints the equivalent CLI command in the log pane.

- **No extra dependencies:** pure PowerShell + WPF, works on **Windows PowerShell 5.1** and **PowerShell 7+** on Windows (including **Windows Home**).
- **Live language toggle:** switch between English and Bulgarian at any time; the chosen language is passed to every engine run.
- **Session workspace:** each run writes temporary plans, job files, and reports under the git-ignored `Microsoft/Common/gui-<yyyyMMdd-HHmmss>/` folder.

## Launch / Стартиране

```powershell
# English (default)
powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\GUI\Start-HardeningGui.ps1

# Bulgarian / Български
powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\GUI\Start-HardeningGui.ps1 -Language bg
```

If started from a non-STA PowerShell session, the script automatically relaunches itself with `-STA`.

## Screenshots / Екранни снимки

### English
![Hardening GUI (English)](https://raw.githubusercontent.com/svetlyobg/Hardening/main/docs/screenshot-gui-en.png)

### Български
![Hardening GUI (Bulgarian)](https://raw.githubusercontent.com/svetlyobg/Hardening/main/docs/screenshot-gui-bg.png)

## Tabs & Workflow / Екрани и работен поток

1. **Target & Settings (Цел и настройки):**
   - Displays detected OS, build, join type, and elevation status.
   - Choose **Local computer**, **Host list** (textbox or `.txt` file, `#` comments allowed), or **Active Directory OU** (enabled only when the RSAT `ActiveDirectory` module is installed).
   - Select profile (`Basic` / `Recommended` / `Maximum` / custom `-ProfileFile`), baselines (`Auto` / `None` / custom multi-select), severity (`CAT1`–`CAT3`), optional `exceptions.csv`, and Server role (`Member` / `DC`, shown only on Server OS).
2. **Audit & Review (Одит и преглед — локално):**
   - **Run Audit** executes `Invoke-Hardening.ps1 -Review -SavePlan -NoPrompt -ReportDir ...`.
   - Filter by state, CAT, baseline Set, Risk, or free text.
   - Actionable `DIFF` items have checkboxes (*Select All*, *None*, *Low Risk Only*).
   - **Preview (-WhatIf)** writes `plan-selected.json` and runs `-ApplyPlan -WhatIf`.
   - **Apply Selected** opens a confirmation dialog (default **No**) showing counts by Risk and Engine, runs `-ApplyPlan`, displays the engine's printed Rollback commands, and refreshes the Audit grid.
   - **Open HTML Report**, **Open Folder**, and **Save Reports To...** (re-exports via `Export-HardeningReport.ps1 -InputReport`).
3. **Rollback (Връщане):**
   - Lists discovered backups (`Get-HardeningBackup`) with integrity status; optional extra backup root folder.
   - **Rollback Selected** prompts (default **No**) and invokes the matching Registry (`-BackupFile`), Policy (`-Policy -BackupDir`), or Modular (`-Modular -BackupDir`) rollback.
4. **Remote (Отдалечено):**
   - Runs **Audit only** against the resolved host list/OU via `Invoke-Hardening.ps1 -ComputerName ... -Mode Audit` with configurable `ThrottleLimit`, displays per-host compliance from `rollup-report.json`, and opens `rollup-report.html`.
   - Remote `Apply` and `Rollback` remain CLI-only (`.\Invoke-Hardening.ps1 -ComputerName <host> -Mode Apply|Rollback`).
5. **Import / Compare / Merge (Импорт / Сравнение / Обединяване):**
   - Drag-and-drop (or browse) XCCDF TestResult, SCC ARF, `.ckl`, `.cklb`, or Hardening JSON files. Format detection comes directly from `Import-HardeningResults.ps1`.
   - **Compare** displays `NewlyFailing`, `Remediated`, `StillFailing`, `StatusChanged`, `Added`, and `Removed` tabs with counts.
   - **Merge** merges external results into the current report (live scan wins) and lists differing entries in the **Merge Conflicts** tab.

## Elevation / Администраторски права

- The GUI never auto-elevates.
- When started as a standard user, a yellow banner with **Restart as Administrator** is shown. `Apply`, `Rollback`, and `Policy` audit are disabled.
- A Registry-only `-ApplyPlan -WhatIf` preview is still allowed without elevation (enforced by `Test-ApplyPlanElevationRequirement`).

## Status Colours / Цветове на статусите

Internal state values always remain English; displayed labels are translated to EN/BG.

| State | EN Label | BG Label | Colour |
|---|---|---|---|
| `OK` | OK | ОК | Green (`#2E7D32`) |
| `APPLIED` | APPLIED | ПРИЛОЖЕНО | Green (`#1B5E20`) |
| `DIFF` | DIFF | РАЗЛИКА | Yellow/Amber (`#9A5B00`) |
| `FAILED` | FAILED | НЕУСПЕШНО | Red (`#C62828`) |
| `NOT_APPLICABLE` | NOT_APPLICABLE | НЕПРИЛОЖИМО | Gray (`#616161`) |
| `EXCEPTION` | EXCEPTION | ИЗКЛЮЧЕНИЕ | Blue (`#0277BD`) |
| `NOT_REVIEWED` / `MANUAL_REVIEW` | NOT_REVIEWED / MANUAL_REVIEW | НЕПРЕГЛЕДАНО / РЪЧЕН_ПРЕГЛЕД | Purple (`#6A1B9A`) |
| `SKIPPED` | SKIPPED | ПРОПУСНАТО | Blue-Gray (`#455A64`) |
| `NEEDS_ADMIN` | NEEDS_ADMIN | НУЖНИ_ПРАВА | Deep Orange (`#D84315`) |
| `PENDING_REBOOT` | PENDING_REBOOT | ИЗИСКВА_РЕСТАРТ | Teal (`#00695C`) |
