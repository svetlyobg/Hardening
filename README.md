# Hardening

[![Test](https://github.com/svetlyobg/Hardening/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/svetlyobg/Hardening/actions/workflows/test.yml)
![License](https://img.shields.io/github/license/svetlyobg/Hardening)
![GitHub all releases](https://img.shields.io/github/downloads/svetlyobg/Hardening/total?logo=GitHub&style=flat-square)
![GitHub repo size](https://img.shields.io/github/repo-size/svetlyobg/Hardening)
![GitHub top language](https://img.shields.io/github/languages/top/svetlyobg/Hardening)
![GitHub language count](https://img.shields.io/github/languages/count/svetlyobg/Hardening)
![GitHub pull requests](https://img.shields.io/github/issues-pr/svetlyobg/Hardening)
![GitHub issues](https://img.shields.io/github/issues/svetlyobg/Hardening)
![Twitter Follow](https://img.shields.io/twitter/follow/svkosev?style=social)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2)](https://www.linkedin.com/in/svetlozar-kosev-m-sc-it-278058144/)

[Български](#български) · [English](#english) · 📖 [Wiki](https://github.com/svetlyobg/Hardening/wiki)

| Audit (EN / BG) | HTML Compliance Report (`-ReportDir`) |
|---|---|
| ![Hardening Audit Output](docs/screenshot.png) | ![HTML Compliance Report](docs/screenshot-report.png) |
| **Unified Review & Risk Preview (`-Review`)** | **Modular Audit (`-Modular`: Defender, Firewall, TPM, BitLocker)** |
| ![Hardening Review and Risk Preview](docs/screenshot-review.png) | ![Modular Hardening Audit](docs/screenshot-modular.png) |
| **Audit & Account Policies (`-Policy`)** | **STIG Catalog Version Check (`Get-StigUpdates.ps1`)** |
| ![Policy Hardening Audit](docs/screenshot-policy.png) | ![STIG Catalog Updates Check](docs/screenshot-stig-updates.png) |

<details>
<summary>More screenshots / Още екранни снимки (Review Risk Summary & Report Export)</summary>

| Review Risk Summary (`High` / `Medium` / `Low`) | Multi-Baseline Audit Summary & `.json` / `.html` / `.cklb` Export |
|---|---|
| ![Review Risk Summary](docs/screenshot-review-summary.png) | ![Audit Summary and Report Export](docs/screenshot-audit-summary.png) |

</details>

---

## Български

PowerShell инструменти за одит и втвърдяване (hardening) на Windows системи спрямо официалните **DISA STIG** стандарти (**Windows 10/11**, **Windows Server 2016–2025**, браузъри, Office, бази данни и Entra ID) и **CIS Benchmarks**.

Не изисква `gpedit` или `LGPO`, така че работи и на **Windows Home** (използва само регистъра, `auditpol` и `secedit`). По-старите папки (`MS Office`, `Windows Defender Antivirus`, `files`) са запазени без промяна.

### Бърз старт (за начинаещи)

Не е нужно да знаете как работят Group Policy или регистърът — инструментът сам разпознава версията на Windows и **по подразбиране само проверява, без да променя нищо**.

1. **Изтеглете и разархивирайте** проекта (например в `C:\Hardening`).
2. **Стъпка 1 — Само проверка (напълно безопасно, нищо не се променя):** отворете PowerShell в папката `Hardening` и пуснете:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\Common\Invoke-Hardening.ps1 -Profile Recommended -ReportDir .\report -Language bg
   ```
   В папка `.\report\` ще се създаде HTML отчет, който можете да отворите в браузъра, за да видите какво е наред и какво може да се подобри.
3. **Стъпка 2 — Преглед и прилагане (по желание):** отворете PowerShell **като Администратор** (десен бутон → *Run as administrator*) и пуснете:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\Common\Invoke-Hardening.ps1 -Profile Recommended -Review -Language bg
   ```
   Ще видите таблица с предложените промени и нивото им на риск (`Нисък` / `Среден` / `Висок`) и въпрос за потвърждение (`Y/N`, по подразбиране `N`). Преди промяна автоматично се правят резервно копие и Windows System Restore точка.
4. **Стъпка 3 — Връщане назад (ако нещо спре да работи):** след прилагане скриптът отпечатва точната `Rollback` команда и пътя до резервното копие — просто я копирайте и пуснете като Администратор (или използвайте Windows System Restore).

**Кой профил да избера?**
- `Basic` — само най-критичните проверки (най-безопасен избор).
- `Recommended` — добър баланс между сигурност и нормална ежедневна работа (**препоръчително за начало**).
- `Maximum` — най-строги настройки; тествайте първо на тестова или виртуална машина.

### Възможности

- **Одит по подразбиране:** само чете настройките и показва разликите спрямо STIG. `-WhatIf` показва какво би променил `Apply`.
- **Профили `Basic` / `Recommended` / `Maximum`** и собствени профили (`-ProfileFile`), с ниво на риск за всяка промяна.
- **16 допълнителни набора** (Firewall, Defender с ASR, Edge, Chrome, Firefox, Microsoft 365 Apps, IIS, Exchange, SQL Server, MySQL, DNS, DHCP, .NET, Adobe, Project), които се включват само ако съответният продукт е инсталиран.
- **Преглед и план преди промяна** (`-Review`, `-SavePlan`, `-ApplyPlan`): една таблица за всички енджини и потвърждение `Y/N`.
- **Резервно копие, System Restore точка, управление на архиви и `Rollback`:** `-ListBackups` показва наличните архиви (без нужда от администраторски права), `-Mode Rollback -Latest` възстановява най-новия валиден архив, а всеки `Rollback` първо проверява целостта на архива и след това препрочита всяка възстановена настройка (спира с грешка при несъответствие). `-RemoveBackupsOlderThan <дни>` (с `-WhatIf` / `-Confirm`) изтрива стари архиви, като винаги запазва най-новия архив за всеки модул. За IIS `Rollback` връща точните конфигурационни файлове (`applicationHost.config`, основния .NET и сайтовите `web.config`). Правилото за неразрешени разширения (IIS-SITE-008) е само за одит, защото без списък с разрешени разширения сайтът спира да отговаря (HTTP 404.7).
- **Защита срещу заключване:** рисковите правила за Firewall се пропускат при RDP/WinRM сесия, а локалните акаунти никога не изключват текущия потребител или последния администратор. MySQL настройки, с които инсталираният сървър не би стартирал, се пропускат (проверка с `mysqld --validate-config`).
- **Отчети** в HTML и JSON и STIG Viewer `.cklb` чеклисти, включително обобщен отчет за много машини.
- **Импорт, сравнение (Diff) и обединяване (Merge) на резултати (`Import-HardeningResults.ps1`, `Export-HardeningReport.ps1`):** само за четене — чете XCCDF 1.1/1.2 TestResult (SCC, OpenSCAP), SCC ARF, STIG Viewer `.ckl`/`.cklb` и предишни Hardening JSON отчети; сравнява два отчета (`-CompareWith`: нови несъответствия, отстранени, променен статус, добавени/премахнати) или обединява жив скан с ръчни проверки (`-MergeExternal`, с таблица за конфликти и пренасяне на коментари в `.cklb`):
  ```powershell
  .\Microsoft\Common\Import-HardeningResults.ps1 -Path .\new.cklb -CompareWith .\old-scc-xccdf.xml -OutDir .\cmp -Language bg
  .\Microsoft\Common\Export-HardeningReport.ps1 -InputReport .\report\hardening-report.json -MergeExternal .\manual.ckl -OutDir .\merged
  .\Microsoft\Common\Export-HardeningReport.ps1 -Rows $rows -CompareWith .\last\hardening-report.json -OutDir .\now
  ```
- **Импорт на резултати от ScubaGear 2.0 за Microsoft 365 (`Microsoft\M365\Import-ScubaResults.ps1`):** чете `ScubaResults_*.json` от CISA ScubaGear 2.0 (без връзка с тенант и без да чете или записва секцията `Raw`) и генерира стандартните HTML, JSON и `.cklb` отчети чрез `Export-HardeningReport.ps1`. Съобщенията на скрипта и заглавията на отчета са на EN/BG, докато текстовете на изискванията и детайлите от ScubaGear остават на английски. **Тествано само с примерни (синтетични) данни:**
  ```powershell
  .\Microsoft\M365\Import-ScubaResults.ps1 -Path .\ScubaResults_2026.json -ReportDir .\reports\m365 -Language bg
  ```
- **Планирано засичане на отклонения (Drift Detection):** `Microsoft\Common\Invoke-HardeningDriftCheck.ps1` пуска одит само за четене (`Registry`, `Policy`, `Modular`), сравнява с предишното състояние в `%ProgramData%\Hardening\Drift\drift-state.json` и записва структурирани английски събития в Windows Event Log (`Application`, източник `Hardening`, Event ID `4100` обобщение, `4101` ново отклонение — `Error` за `CAT1` / `Warning` за останалите, `4102` оправено, `4103` грешка, `4104` ограничение при над `-MaxRuleEvents`). Първото изпълнение записва базовото състояние без `4101` събития (освен с `-ReportAllDiff`); смяна на `TargetOS` или профил, както и правила от двигател или набор, непроверяван миналия път (напр. `Policy` без администраторски права), също са нова отправна точка, а не отклонение. Регистрация на планирана задача `\Hardening\DriftCheck` (`SYSTEM`): `.\Microsoft\Common\Invoke-HardeningDriftCheck.ps1 -Register -Profile Recommended -Time 03:00` (или `-EveryHours 6`, тест с `-NoEventLog -Engine Registry`, премахване с `-Unregister`). **Внимание:** задачата сочи към текущия път на скрипта — при преместване на папката пуснете `-Register` отново. Преглед на събитията: `Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Hardening' }`.
- **Изключения / waivers (`exceptions.csv`, `-ExceptionFile`):** запишете одобрени изключения с колони `Id,Reason,Expires` (`yyyy-MM-dd`, пример в `Microsoft/Common/Templates/exceptions.example.csv`). Активно изключение показва правилото като `ИЗКЛЮЧЕНИЕ` (`EXCEPTION`) и `Apply` / `-Review` не го променят; след изтичане проверката се възобновява автоматично. В `.cklb` правилото остава `Open` с причината и датата в коментарите. `-ExportGpo` и `-ExportIntune` не включват правила с активно изключение (GPO или Intune профил би ги наложил) и ги изброяват в `waived-rules.csv`; експортирайте отново след изтичането на изключението.
- **Отдалечено изпълнение през WinRM** (архивите остават на всяка машина в `C:\ProgramData\Hardening\Backups`, `Rollback` машина по машина), експорт за **Intune** (OMA-URI + Proactive Remediations) и **GPO**.
- **Сравняване на STIG версии (`Compare-StigRelease.ps1`):** само за четене — показва добавени, премахнати, преномерирани (нов VulnId със същия STIG ID), с променена критичност или текст правила между две STIG версии (`.zip`/`.xml`), както и променени очаквани стойности в генерираните CSV файлове, с опция за Markdown отчет (`-MarkdownPath`):
  ```powershell
  .\Microsoft\Common\Compare-StigRelease.ps1 -Old .\files\U_MS_Windows_10_V2R2_STIG.zip -New .\files\U_MS_Windows_10_V3R6_STIG.zip -MarkdownPath .\stig-diff.md
  .\Microsoft\Common\Compare-StigRelease.ps1 -OldSettings '.\Microsoft\Windows 11\stig-settings.csv' -NewSettings <temp>\stig-settings.csv
  ```
- **Графичен интерфейс (WPF GUI, EN/BG):** тънко десктоп приложение върху същите PowerShell скриптове (без допълнителни зависимости; работи на Windows PowerShell 5.1 и PowerShell 7+, включително Windows Home). Поддържа локален одит, интерактивен избор на правила с отметки и риск, преглед (`-WhatIf`), `Apply` с потвърждение, `Rollback`, отдалечен одит по списък с хостове или AD OU (**само Audit** в GUI — за отдалечен Apply/Rollback ползвайте CLI), експорт на HTML/JSON/`.cklb` и drag-and-drop импорт/сравнение/обединяване на резултати. Стартира без администраторски права за одит (с банер и бутон за рестарт като администратор за `Apply`/`Rollback`/Policy одит):
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\GUI\Start-HardeningGui.ps1 -Language bg
  ```
- **Двуезичен изход** (`-Language en|bg`) и правила, генерирани директно от официалния DISA STIG XML.

### Изисквания

- Windows 10/11 (Home / Pro / Enterprise) или Windows Server 2016–2025.
- Windows PowerShell 5.1 или PowerShell 7+.
- **Администраторски права** за `-Mode Apply`, `-Mode Rollback` и за всички режими с `-Policy` (включително одит, тъй като `auditpol` и `secedit` го изискват).

### Предупреждения

- Втвърдяването на сигурността може да прекъсне достъпа до стари NAS устройства, стари SMB споделяния или по-стар софтуер (напр. SMB signing, NTLMv2-only, заключване след 3 грешни пароли, минимална дължина на паролата 14 символа).
- **Винаги пускайте първо `Audit`**, тествайте `Apply` във виртуална машина или тестова система и прегледайте `README.md` в съответната OS папка.
- Резервните копия (`Microsoft/Common/backup-*.json`, `policy-backup-*/`, `modular-backup-*/`) съдържат настройки на конкретната машина и са добавени в `.gitignore` — не ги споделяйте публично.

### Документация (Wiki)

| Страница | Какво ще намерите |
|---|---|
| [Бърз старт](https://github.com/svetlyobg/Hardening/wiki/Quick-Start#бърз-старт-бг) | Одит → Преглед → Връщане в три стъпки |
| [Desktop GUI (WPF)](https://github.com/svetlyobg/Hardening/wiki/GUI) | двуезичен WPF интерфейс за одит, преглед, Apply, Rollback, Remote и Compare/Merge |
| [Parameters](https://github.com/svetlyobg/Hardening/wiki/Parameters) | всички параметри на `Run-Hardening.ps1` и примери |
| [Folder Structure](https://github.com/svetlyobg/Hardening/wiki/Folder-Structure) | какво има във всяка папка, къде отиват архивите и отчетите |
| [Supported Systems and Baselines](https://github.com/svetlyobg/Hardening/wiki/Supported-Systems-and-Baselines) | версии на ОС, допълнителните набори, Entra ID |
| [Profiles and Risk Levels](https://github.com/svetlyobg/Hardening/wiki/Profiles-and-Risk-Levels) | профили, нива на риск, планове, защита срещу заключване |
| [Reporting and STIG Viewer](https://github.com/svetlyobg/Hardening/wiki/Reporting-and-STIG-Viewer) | HTML / JSON отчети и `.cklb` чеклисти |
| [Import, Compare & Merge Results](https://github.com/svetlyobg/Hardening/wiki/Import-and-Compare-Results) | импорт на XCCDF / SCC ARF / `.ckl` / `.cklb` / JSON, Diff и Merge |
| [Scheduled Drift Detection](https://github.com/svetlyobg/Hardening/wiki/Drift-Detection) | планирана проверка за отклонения към Windows Event Log (`4100–4104`) |
| [Remote, Intune and GPO](https://github.com/svetlyobg/Hardening/wiki/Remote-Intune-and-GPO) | WinRM, Intune и GPO експорт |
| [STIG Release Diff](https://github.com/svetlyobg/Hardening/wiki/Stig-Release-Diff) | сравняване на STIG версии и генерирани CSV файлове |
| [Troubleshooting and Rollback](https://github.com/svetlyobg/Hardening/wiki/Troubleshooting-and-Rollback) | връщане на промени и чести грешки |
| [Contributing and Adding Baselines](https://github.com/svetlyobg/Hardening/wiki/Contributing-and-Adding-Baselines) | нова версия на STIG, нов набор, тестове |

### Полезни връзки (STIG & SCAP)

**2026**
- [Security Content Application Protocols SCC 5.14.1 Windows](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/scc-5.14.1_Windows_bundle.zip)
- [Microsoft Windows 11 STIG - Ver 2, Rel 11](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_11_V2R11_STIG.zip)
- [Microsoft Windows Server 2025 STIG - Ver 1, Rel 4](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_Server_2025_V1R4_STIG.zip)
- [Microsoft Windows 11 STIG SCAP Benchmark - Ver 2, Rel 8](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_11_V2R8_STIG_SCAP_1-3_Benchmark.zip)

**По-стари и справочни връзки**
- [SCAP 1.3 Content](https://www.cyber.mil/stigs/SCAP) | [STIG Viewer Library](https://stigviewer.com/stigs) | [Public Cyber Exchange STIGs](https://public.cyber.mil/stigs/)
- [YouTube урок](https://youtu.be/6ehIeAxzXSY) · [CIS-CAT Lite](https://learn.cisecurity.org/cis-cat-lite) · [LGPO.zip (Microsoft SCT)](https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip)
- Windows 10 (2021): [SCC 5.4.2](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/scc-5.4.2_Windows_bundle.zip) · [Win10 SCAP V2R2](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_10_V2R2_STIG_SCAP_1-2_Benchmark.zip) · [STIG GPO July 2021](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_STIG_GPO_July_2021.zip) · [Win10 Manual V2R2](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_10_V2R2_STIG.zip) · [STIG Viewer 2.15 (Win64)](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_STIGViewer_2-15_Win64.zip) / [MSI](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_STIGViewer_2-15_Win64.msi.zip) / [JRE](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_STIGViewer_2-15.zip)

### Лиценз

[MIT License](LICENSE)

---

## English

PowerShell tooling for auditing and hardening Windows systems against the official **DISA STIGs** (**Windows 10/11**, **Windows Server 2016–2025**, browsers, Office, databases, and Entra ID) and **CIS Benchmarks**.

It does not require `gpedit` or `LGPO`, so it also works on **Windows Home** (using only the registry, `auditpol`, and `secedit`). Older folders (`MS Office`, `Windows Defender Antivirus`, `files`) are kept unchanged.

### Quick Start (for non-technical users)

You do not need to know Group Policy or the Windows Registry — the tool detects your Windows version automatically and **only checks your settings by default without changing anything**.

1. **Download and extract** this repository (for example, to `C:\Hardening`).
2. **Step 1 — Safe check only (changes nothing):** open PowerShell inside the `Hardening` folder and run:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\Common\Invoke-Hardening.ps1 -Profile Recommended -ReportDir .\report
   ```
   This creates an easy-to-read HTML report inside `.\report\` that you can open in your browser to see what is already secure and what can be improved.
3. **Step 2 — Review before applying (optional):** open PowerShell **as Administrator** (right-click → *Run as administrator*) and run:
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\Common\Invoke-Hardening.ps1 -Profile Recommended -Review
   ```
   You will see a table of proposed changes with a risk level (`Low` / `Medium` / `High`) and a confirmation prompt (`Y/N`, default `N`). Before changing anything, the tool automatically creates a backup and a Windows System Restore point.
4. **Step 3 — Undo if something breaks:** after applying changes, the tool prints the exact `Rollback` command and backup path — just paste and run it in an Administrator PowerShell window (or use Windows System Restore).

**Which profile should I pick?**
- `Basic` — only the most critical checks (safest option).
- `Recommended` — balanced security for everyday use (**best starting point**).
- `Maximum` — strictest settings; test in a VM or test PC first.

### Features

- **Audit by default:** reads your settings and shows what differs from the STIG. `-WhatIf` shows what `Apply` would change.
- **`Basic` / `Recommended` / `Maximum` profiles** and custom profiles (`-ProfileFile`), with a risk level for every change.
- **16 overlay baselines** (Firewall, Defender with ASR, Edge, Chrome, Firefox, Microsoft 365 Apps, IIS, Exchange, SQL Server, MySQL, DNS, DHCP, .NET, Adobe, Project), applied only when the product is installed.
- **Review and plan before changing anything** (`-Review`, `-SavePlan`, `-ApplyPlan`): one table across all engines and a `Y/N` prompt.
- **Backup, System Restore point, backup management and `Rollback`:** `-ListBackups` lists available backups (no elevation required), `-Mode Rollback -Latest` restores the newest valid backup, and every `Rollback` validates backup integrity before touching the system and reads every restored setting back afterwards (stopping with an error on any mismatch). `-RemoveBackupsOlderThan <days>` (with `-WhatIf` / `-Confirm`) cleans up old backups while always keeping the newest backup for each engine. For IIS, Rollback puts back the exact config files (`applicationHost.config`, .NET root and site `web.config`). The unlisted-extensions rule (IIS-SITE-008) is audit-only, because without a list of allowed extensions the site stops serving (HTTP 404.7).
- **Lockout protection:** high-risk Firewall rules are skipped during RDP/WinRM sessions, and local account rules never disable the current user or the last administrator. MySQL settings the installed server would not start with are skipped (checked with `mysqld --validate-config`).
- **Reports** in HTML and JSON and STIG Viewer `.cklb` checklists, including a multi-machine rollup.
- **Import, Diff & Merge external results (`Import-HardeningResults.ps1`, `Export-HardeningReport.ps1`):** read-only — imports XCCDF 1.1/1.2 TestResult (SCC, OpenSCAP), SCC ARF, STIG Viewer `.ckl`/`.cklb`, and prior Hardening JSON reports; compares two runs (`-CompareWith`: newly failing, remediated, status changed, added/removed) or merges manual checklists with live scan results (`-MergeExternal`, reporting conflicts and carrying comments into `.cklb`):
  ```powershell
  .\Microsoft\Common\Import-HardeningResults.ps1 -Path .\new.cklb -CompareWith .\old-scc-xccdf.xml -OutDir .\cmp -Language bg
  .\Microsoft\Common\Export-HardeningReport.ps1 -InputReport .\report\hardening-report.json -MergeExternal .\manual.ckl -OutDir .\merged
  .\Microsoft\Common\Export-HardeningReport.ps1 -Rows $rows -CompareWith .\last\hardening-report.json -OutDir .\now
  ```
- **Import Microsoft 365 ScubaGear 2.0 results (`Microsoft\M365\Import-ScubaResults.ps1`):** reads a CISA ScubaGear 2.0 `ScubaResults_*.json` file (offline, no tenant connection, ignoring the `Raw` section) and exports standard HTML, JSON, and `.cklb` reports via `Export-HardeningReport.ps1`. Script messages and report chrome are EN/BG, while requirement and detail text from ScubaGear remains in English. **Tested on sample data only:**
  ```powershell
  .\Microsoft\M365\Import-ScubaResults.ps1 -Path .\ScubaResults_2026.json -ReportDir .\reports\m365 -Language en
  ```
- **Scheduled drift detection:** `Microsoft\Common\Invoke-HardeningDriftCheck.ps1` runs read-only `Audit` across `Registry`, `Policy`, and `Modular`, compares against `%ProgramData%\Hardening\Drift\drift-state.json`, and writes structured English `Key: value` events to the Windows Event Log (`Application`, source `Hardening`: `4100` summary, `4101` new drift — `Error` for `CAT1` / `Warning` otherwise, `4102` resolved, `4103` error, `4104` truncation cap above `-MaxRuleEvents`). The first run saves the baseline with no `4101` events (unless `-ReportAllDiff` is set); a changed `TargetOS` or profile, and rules of an engine or set the previous run did not cover (for example `Policy` skipped without elevation), are also a new starting point, not drift. Register the `\Hardening\DriftCheck` task (`SYSTEM`): `.\Microsoft\Common\Invoke-HardeningDriftCheck.ps1 -Register -Profile Recommended -Time 03:00` (or `-EveryHours 6`; run once with `-NoEventLog -Engine Registry`; remove with `-Unregister`). **Warning:** the task points at this folder's path — re-run `-Register` if you move the folder. Query events: `Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Hardening' }`.
- **Exceptions / waivers (`exceptions.csv`, `-ExceptionFile`):** record approved rule exceptions with columns `Id,Reason,Expires` (`yyyy-MM-dd`, template in `Microsoft/Common/Templates/exceptions.example.csv`). While active, a non-compliant rule is reported as `EXCEPTION` (`ИЗКЛЮЧЕНИЕ`) and skipped by `Apply` and `-Review`; once expired, normal checking resumes automatically. In `.cklb`, waived rules remain `Open` with the reason and expiry date in comments. `-ExportGpo` and `-ExportIntune` leave actively waived rules out (a GPO or Intune profile would enforce them) and list them in `waived-rules.csv`; export again after a waiver expires.
- **Remote execution over WinRM** (backups stay on each target in `C:\ProgramData\Hardening\Backups`, Rollback one target at a time), **Intune** export (OMA-URI + Proactive Remediations) and **GPO** export.
- **Compare STIG releases (`Compare-StigRelease.ps1`):** read-only comparison of two DISA STIG releases (`.zip`/`.xml`) and/or generated settings CSVs — lists added, removed, renumbered (new VulnId, same STIG ID), severity-changed, and modified rules plus expected-value diffs, with optional Markdown export (`-MarkdownPath`):
  ```powershell
  .\Microsoft\Common\Compare-StigRelease.ps1 -Old .\files\U_MS_Windows_10_V2R2_STIG.zip -New .\files\U_MS_Windows_10_V3R6_STIG.zip -MarkdownPath .\stig-diff.md
  .\Microsoft\Common\Compare-StigRelease.ps1 -OldSettings '.\Microsoft\Windows 11\stig-settings.csv' -NewSettings <temp>\stig-settings.csv
  ```
- **Desktop GUI (WPF, EN/BG):** a thin desktop UI over the existing PowerShell scripts (no extra dependencies; works on Windows PowerShell 5.1 and PowerShell 7+, including Windows Home). Supports local Audit, checkbox-based rule and risk selection, `-WhatIf` preview, confirmed `Apply`, `Rollback`, remote Audit from a host list or AD OU (**Audit only** in the GUI — use the CLI for remote Apply/Rollback), HTML/JSON/`.cklb` export, and drag-and-drop Import/Compare/Merge. Starts non-elevated for read-only Audit and shows a "Restart as Administrator" banner for `Apply`/`Rollback`/Policy audit:
  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\GUI\Start-HardeningGui.ps1 -Language en
  ```
- **Bilingual output** (`-Language en|bg`) and rules generated directly from the official DISA STIG XML.

### Requirements

- Windows 10/11 (Home / Pro / Enterprise) or Windows Server 2016–2025.
- Windows PowerShell 5.1 or PowerShell 7+.
- **Administrator privileges** for `-Mode Apply`, `-Mode Rollback`, and all `-Policy` modes (including Audit, because `auditpol` and `secedit` require elevation).

### Warnings

- Security hardening can break access to older NAS devices, legacy SMB shares, or older software (e.g. SMB signing, NTLMv2-only, account lockout after 3 failed passwords, 14-character minimum passwords).
- **Run `Audit` first**, test `Apply` in a VM or test machine, and read the per-OS `README.md`.
- Backup files (`Microsoft/Common/backup-*.json`, `policy-backup-*/`, `modular-backup-*/`) contain machine-specific settings and are listed in `.gitignore` — do not publish them.

### Documentation (Wiki)

| Page | What you find there |
|---|---|
| [Quick Start](https://github.com/svetlyobg/Hardening/wiki/Quick-Start) | Audit → Review → Rollback in three steps |
| [Desktop GUI (WPF)](https://github.com/svetlyobg/Hardening/wiki/GUI) | bilingual WPF interface for Audit, Review, Apply, Rollback, Remote, and Compare/Merge |
| [Parameters](https://github.com/svetlyobg/Hardening/wiki/Parameters) | every `Run-Hardening.ps1` parameter, with examples |
| [Folder Structure](https://github.com/svetlyobg/Hardening/wiki/Folder-Structure) | what is in each folder, where backups and reports go |
| [Supported Systems and Baselines](https://github.com/svetlyobg/Hardening/wiki/Supported-Systems-and-Baselines) | OS rule sets, overlay baselines, Entra ID |
| [Profiles and Risk Levels](https://github.com/svetlyobg/Hardening/wiki/Profiles-and-Risk-Levels) | profiles, risk levels, plans, lockout guards |
| [Reporting and STIG Viewer](https://github.com/svetlyobg/Hardening/wiki/Reporting-and-STIG-Viewer) | HTML / JSON reports and `.cklb` checklists |
| [Import, Compare & Merge Results](https://github.com/svetlyobg/Hardening/wiki/Import-and-Compare-Results) | importing XCCDF / SCC ARF / `.ckl` / `.cklb` / JSON, Diff and Merge |
| [Scheduled Drift Detection](https://github.com/svetlyobg/Hardening/wiki/Drift-Detection) | scheduled read-only drift checks to Windows Event Log (`4100–4104`) |
| [Remote, Intune and GPO](https://github.com/svetlyobg/Hardening/wiki/Remote-Intune-and-GPO) | WinRM, Intune and GPO export |
| [STIG Release Diff](https://github.com/svetlyobg/Hardening/wiki/Stig-Release-Diff) | comparing STIG releases and generated settings CSVs |
| [Troubleshooting and Rollback](https://github.com/svetlyobg/Hardening/wiki/Troubleshooting-and-Rollback) | undoing changes and common errors |
| [Contributing and Adding Baselines](https://github.com/svetlyobg/Hardening/wiki/Contributing-and-Adding-Baselines) | a newer STIG, a new baseline, tests |

### Reference Links (STIG & SCAP)

**2026**
- [Security Content Application Protocols SCC 5.14.1 Windows](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/scc-5.14.1_Windows_bundle.zip)
- [Microsoft Windows 11 STIG - Ver 2, Rel 11](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_11_V2R11_STIG.zip)
- [Microsoft Windows Server 2025 STIG - Ver 1, Rel 4](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_Server_2025_V1R4_STIG.zip)
- [Microsoft Windows 11 STIG SCAP Benchmark - Ver 2, Rel 8](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_11_V2R8_STIG_SCAP_1-3_Benchmark.zip)

**Legacy & Reference Links**
- [SCAP 1.3 Content](https://www.cyber.mil/stigs/SCAP) | [STIG Viewer Library](https://stigviewer.com/stigs) | [Public Cyber Exchange STIGs](https://public.cyber.mil/stigs/)
- [YouTube Tutorial](https://youtu.be/6ehIeAxzXSY) · [CIS-CAT Lite](https://learn.cisecurity.org/cis-cat-lite) · [LGPO.zip (Microsoft SCT)](https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip)
- Windows 10 (2021): [SCC 5.4.2](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/scc-5.4.2_Windows_bundle.zip) · [Win10 SCAP V2R2](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_10_V2R2_STIG_SCAP_1-2_Benchmark.zip) · [STIG GPO July 2021](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_STIG_GPO_July_2021.zip) · [Win10 Manual V2R2](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_10_V2R2_STIG.zip) · [STIG Viewer 2.15 (Win64)](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_STIGViewer_2-15_Win64.zip) / [MSI](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_STIGViewer_2-15_Win64.msi.zip) / [JRE](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_STIGViewer_2-15.zip)

### License

[MIT License](LICENSE)
