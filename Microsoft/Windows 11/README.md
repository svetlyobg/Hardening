# Windows 11 hardening

Registry-based, so it also works on **Windows Home** (no gpedit / LGPO required).

```powershell
.\Run-Hardening.ps1                                  # Audit only, changes nothing
.\Run-Hardening.ps1 -Baseline Firewall,Defender      # OS STIG + Firewall & Defender baselines (or Auto / None)
.\Run-Hardening.ps1 -Profile Recommended             # Basic | Recommended (Firewall+Defender, ASR Audit) | Maximum (ASR Block)
.\Run-Hardening.ps1 -Profile Recommended -Review -NoPrompt   # Unified diff + Risk table across OS + baselines + modular
.\Run-Hardening.ps1 -Language bg                     # Bulgarian console output (default: en)
.\Run-Hardening.ps1 -Mode Apply -Severity CAT1,CAT2 -WhatIf   # preview
.\Run-Hardening.ps1 -Mode Apply -Severity CAT1,CAT2  # as Administrator; creates System Restore point + backup first
.\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-<date>.json
```

## Files
| File | What |
|---|---|
| `stig-settings.csv` | Generated from the DISA **Windows 11 STIG V2R11**. Id = V-ID, StigId = `WN11-...`. Only unambiguous HKLM registry rules (exact value). |
| `stig-needs-review.csv` | STIG rules that were **not** automated and why (audit policy, user rights, services, ranges like "or greater", conditional/NA, per-user HKCU). Do these by hand or with LGPO/secedit/auditpol. |
| `custom-settings.csv` | Extra hardening not in the STIG (LLMNR, SMB1 ...). Edit freely. |

## Policy rules (audit policy, password/lockout policy, user rights)
Needs an **elevated** PowerShell, even for Audit. Works on Home (uses `auditpol` and `secedit`).
```powershell
.\Run-Hardening.ps1 -Policy                                   # audit only (Audit + Account types)
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit -WhatIf
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit     # start here: it is the safest
.\Run-Hardening.ps1 -Policy -Mode Rollback -BackupDir ..\Common\policy-backup-<date>
```
`policy-settings.csv` (generated, 76 rules) has three types:
- **Audit** (43): advanced audit policy. Apply only switches on what is missing, never turns anything off.
- **Account** (11): password history/length/age/complexity, lockout, guest account, anonymous SID translation.
- **Right** (22): user rights, exact match. **Not included by default** - request with `-PolicyType Right`.
  e.g. `Access this computer from the network` = Administrators + Remote Desktop Users only, which stops normal users
  reaching your shared folders, and `Allow log on locally` = Administrators + Users.
- Lockout threshold 3 locks the account after 3 wrong passwords. Min length 14 applies to the next password change.
- `policy-needs-review.csv`: Deny-rights, rules with non-standard accounts, etc.
- Every Apply first saves `audit.csv` (auditpol) and `secpol.inf` (secedit export) in `..\Common\policy-backup-<date>`.
- Audit subcategory names are the English `auditpol` names.

## Updating to a newer STIG
```powershell
..\Common\Convert-StigToCsv.ps1       -XccdfFile <...Manual-xccdf.xml> -OutDir . -Prefix stig   # registry rules
..\Common\Convert-StigPolicyToCsv.ps1 -XccdfFile <...Manual-xccdf.xml> -OutDir .                # audit/account/rights
```
Then `git diff` shows exactly which rules changed.

## Caveats
- Keys under `...\Policies\...` are always written, but some are only honoured by Pro/Enterprise.
- Test in a VM first. `LmCompatibilityLevel=5` and SMB signing can break access to old NAS/SMB shares.
- A missing value is reported as `DIFF` even when Windows defaults to the safe setting; Apply then sets it explicitly.

## Overlay Baselines (`-Baseline`) / Наслагващи се набори
- Use `-Baseline Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS` (or `Auto` / `None`) to include OS-independent STIG sets from `..\Baselines\`. Explicit `-Baseline` overrides `-Profile` (`Basic` = `Firewall`, `Recommended` = `Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS` with ASR `Audit`, `Maximum` = all seven with ASR `Block`). Missing browsers/Office/IIS report a single `NOT_APPLICABLE` row; changes to browser/Office baselines take effect after restarting the application. Per-user (`HKCU\*`) rules (such as `M365Apps`) audit loaded user profiles and update both loaded profiles and `Default User` (`NTUSER.DAT`) during `Apply`/`Rollback`. Stricter current ASR states are never downgraded (`Block(1) > Warn(6) > Audit(2) > Off(0)`). When the `Defender` baseline is active, overlapping modular ASR rows (`MOD-ASR-*`) are skipped in `-Review`/`-ApplyPlan`. High-risk Firewall rules (`EnableFirewall=1`, `DefaultInboundAction=1`, `*LocalPolicyMerge=0`) are skipped during `Apply` when an active RDP/WinRM session is detected. `-ApplyPlan -WhatIf` without Administrator is allowed only for Registry-only plans.
- Използвайте `-Baseline Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS` (или `Auto` / `None`) за включване на общите STIG набори от `..\Baselines\`. Изричен `-Baseline` има предимство пред `-Profile` (`Basic` = `Firewall`, `Recommended` = `Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS` с ASR `Audit`, `Maximum` = всички седем с ASR `Block`). Липсващите браузъри/Office/IIS се отчитат с един ред `НЕПРИЛОЖИМО`; промените за браузърите/Office важат след рестарт на приложението. Per-user (`HKCU\*`) правилата (като `M365Apps`) проверяват заредените профили и обновяват заредените профили + `Default User` (`NTUSER.DAT`) при `Apply`/`Rollback`. По-строгото текущо ASR състояние никога не се понижава (`Block(1) > Warn(6) > Audit(2) > Off(0)`). При активен набор `Defender` припокриващите се модулни ASR редове (`MOD-ASR-*`) се пропускат в `-Review`/`-ApplyPlan`. High-risk правилата на Firewall (`EnableFirewall=1`, `DefaultInboundAction=1`, `*LocalPolicyMerge=0`) се пропускат при `Apply` при активна RDP/WinRM сесия. `-ApplyPlan -WhatIf` без администратор е позволен само за планове с единствено регистрови елементи.

## Reports & STIG Viewer (`.cklb`) / Отчети
- Add `-ReportDir .\reports` (and optional `-ReportFormat Html,Json,Cklb`) to any Audit or `-Review` run to export bilingual HTML/JSON compliance reports and a STIG Viewer v3 `.cklb` checklist. Merge reports from multiple machines with `..\Common\Export-HardeningReport.ps1 -MergeReports '.\reports\*\hardening-report.json' -OutDir .\rollup`. Compare two results (XCCDF/SCC ARF/`.ckl`/`.cklb`/JSON) with `..\Common\Import-HardeningResults.ps1 -Path .\new.cklb -CompareWith .\old-scc-xccdf.xml -OutDir .\cmp`, or merge a manual checklist with `..\Common\Export-HardeningReport.ps1 -InputReport .\report\hardening-report.json -MergeExternal .\manual.ckl -OutDir .\merged`.
- Добавете `-ReportDir .\reports` (и по избор `-ReportFormat Html,Json,Cklb`) към одит или `-Review`, за да генерирате двуезичен HTML/JSON отчет и STIG Viewer v3 `.cklb` файл. Обединяване за много машини: `..\Common\Export-HardeningReport.ps1 -MergeReports '.\reports\*\hardening-report.json' -OutDir .\rollup -Language bg`. Сравнение на два резултата (XCCDF/SCC ARF/`.ckl`/`.cklb`/JSON): `..\Common\Import-HardeningResults.ps1 -Path .\new.cklb -CompareWith .\old-scc-xccdf.xml -OutDir .\cmp -Language bg`; обединяване с ръчен чеклист: `..\Common\Export-HardeningReport.ps1 -InputReport .\report\hardening-report.json -MergeExternal .\manual.ckl -OutDir .\merged -Language bg`.

## Exceptions / Waivers (`exceptions.csv`, `-ExceptionFile`) / Изключения
- Place `exceptions.csv` in this folder (next to `custom-settings.csv`) or pass `-ExceptionFile <path>` to record approved rule waivers. Format (UTF-8 CSV, see `..\Common\Templates\exceptions.example.csv`): `Id,Reason,Expires` where `Id` matches a rule's `Id` or `StigId` (case-insensitive) and `Expires` is `yyyy-MM-dd` (active through the end of that day). While active, non-compliant rules are reported as `EXCEPTION` (`ИЗКЛЮЧЕНИЕ`) and left untouched by `Apply`, `-Review`, and `-ApplyPlan`; expired waivers warn and resume normal checking automatically. In STIG Viewer `.cklb`, waived rules are exported as `open` (accepted risk, not compliance) with the reason and expiry date in comments. `-ExportGpo` and `-ExportIntune` leave actively waived rules out (a GPO or Intune profile would enforce them) and list them in `waived-rules.csv`; export again after a waiver expires.
- Поставете `exceptions.csv` в тази папка (до `custom-settings.csv`) или подайте `-ExceptionFile <път>`, за да запишете одобрени изключения. Формат (UTF-8 CSV, вижте `..\Common\Templates\exceptions.example.csv`): `Id,Reason,Expires`, където `Id` съвпада с `Id` или `StigId` на правилото (без значение от регистъра), а `Expires` е `yyyy-MM-dd` (активно до края на деня). Докато изключението е активно, несъответстващите правила се отчитат като `ИЗКЛЮЧЕНИЕ` (`EXCEPTION`) и не се променят от `Apply`, `-Review` и `-ApplyPlan`; след изтичане се извежда предупреждение и проверката се възобновява автоматично. В STIG Viewer `.cklb` изключенията се записват като `open` (приет риск) с причината и датата в коментарите. `-ExportGpo` и `-ExportIntune` не включват правила с активно изключение (GPO или Intune профил би ги наложил) и ги изброяват в `waived-rules.csv`; експортирайте отново след изтичането на изключението.

## Backup Management / Управление на архиви
- List available backups (no elevation needed, scans `..\Common` and `%ProgramData%\Hardening\Backups`, override with `-BackupRoot`): `.\Run-Hardening.ps1 -ListBackups` (add `-Policy` or `-Modular` to filter by engine). Restore the newest valid backup without typing its path: `.\Run-Hardening.ps1 -Mode Rollback -Latest` (or with `-Policy` / `-Modular`). Every Rollback checks backup integrity first and aborts without changes if the backup is broken or has a leftover `.tmp` file. Clean up old backups: `.\Run-Hardening.ps1 -RemoveBackupsOlderThan 30 -WhatIf` (the newest backup for each engine is always kept, even if it is older than the retention window).
- Преглед на наличните архиви (без нужда от администраторски права; сканира `..\Common` и `%ProgramData%\Hardening\Backups`, или подайте `-BackupRoot`): `.\Run-Hardening.ps1 -ListBackups -Language bg` (добавете `-Policy` или `-Modular` за филтър). Връщане на най-новия валиден архив: `.\Run-Hardening.ps1 -Mode Rollback -Latest` (или с `-Policy` / `-Modular`). Всеки Rollback първо проверява целостта на архива и спира без промени при повреден архив или остатъчен `.tmp` файл. Почистване на стари архиви: `.\Run-Hardening.ps1 -RemoveBackupsOlderThan 30 -WhatIf -Language bg` (най-новият архив за всеки модул винаги се запазва, дори да е по-стар от посочения период).

## Scheduled Drift Detection / Планирана проверка за отклонения
- Run a read-only drift check and log new non-compliance to the Windows Event Log (`Application`, source `Hardening`, English `Key: value` lines for SIEMs): `..\Common\Invoke-HardeningDriftCheck.ps1 -NoEventLog -Engine Registry` (one-off console run), `..\Common\Invoke-HardeningDriftCheck.ps1 -Register -Profile Recommended -Time 03:00` (register daily `\Hardening\DriftCheck` task as `SYSTEM`, or `-EveryHours 6`), `..\Common\Invoke-HardeningDriftCheck.ps1 -Unregister` (remove task; source and state folder `%ProgramData%\Hardening\Drift` stay). Event IDs: `4100` (Information summary), `4101` (Warning / Error for `CAT1` NewDrift), `4102` (Information Resolved), `4103` (Error engine/run failure), `4104` (Warning truncated above `-MaxRuleEvents`). First run saves the baseline without `4101` events unless `-ReportAllDiff` is passed. **Warning:** the task points at this folder's current path — re-run `-Register` if you move the repo. Query events: `Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Hardening' }`. A changed profile or OS folder, and rules of an engine skipped last time (such as `Policy` without elevation), start a new baseline instead of raising drift events.
- Пуснете проверка за отклонения само за четене със запис в Windows Event Log (`Application`, източник `Hardening`, английски `Key: value` редове за SIEM): `..\Common\Invoke-HardeningDriftCheck.ps1 -NoEventLog -Engine Registry -Language bg` (еднократно в конзолата), `..\Common\Invoke-HardeningDriftCheck.ps1 -Register -Profile Recommended -Time 03:00 -Language bg` (регистрация на ежедневна задача `\Hardening\DriftCheck` като `SYSTEM`, или `-EveryHours 6`), `..\Common\Invoke-HardeningDriftCheck.ps1 -Unregister -Language bg` (премахване на задачата; източникът и `%ProgramData%\Hardening\Drift` остават). Event ID: `4100` (Information обобщение), `4101` (Warning / Error за `CAT1` ново отклонение), `4102` (Information оправено), `4103` (Error грешка в двигател), `4104` (Warning при надвишаване на `-MaxRuleEvents`). Първото изпълнение записва базовото състояние без `4101` събития (освен с `-ReportAllDiff`). **Внимание:** задачата сочи към текущия път на папката — при преместване пуснете `-Register` отново. Преглед: `Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Hardening' }`. Смяна на профил или папка на ОС, както и правила от двигател, пропуснат миналия път (напр. `Policy` без администраторски права), започват нова отправна точка вместо събития за отклонение.

## Desktop GUI (WPF) / Графичен интерфейс
- Launch the bilingual WPF UI from the repository root: `powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\GUI\Start-HardeningGui.ps1` (add `-Language bg` for Bulgarian). It drives the same scripts in a child process for local Audit/Review, checkbox rule selection, `-WhatIf` preview, confirmed Apply, Rollback, report export, drag-and-drop Compare/Merge, and **Audit-only** remote scans (remote Apply/Rollback remain CLI-only). Runs non-elevated for read-only Audit and Registry-only `-WhatIf` preview; use the in-window "Restart as Administrator" button for Apply, Rollback, or Policy audit.
- Стартирайте двуезичния WPF интерфейс от корена на репото: `powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\GUI\Start-HardeningGui.ps1 -Language bg`. Приложението изпълнява същите скриптове в отделен процес за локален Audit/Review, избор на правила с отметки, `-WhatIf` преглед, потвърден Apply, Rollback, експорт на отчети, drag-and-drop Compare/Merge и отдалечено сканиране **само за Audit** (отдалечените Apply/Rollback остават в CLI). Работи без администраторски права за одит и `-WhatIf` преглед само за регистъра; за Apply, Rollback или Policy одит използвайте бутона „Рестартирай като администратор“.
