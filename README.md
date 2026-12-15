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

[Български](#български) · [English](#english) · 📖 [Wiki](https://github.com/svetlyobg/Hardening/wiki): [Quick Start](https://github.com/svetlyobg/Hardening/wiki/Quick-Start) · [Profiles & Risk](https://github.com/svetlyobg/Hardening/wiki/Profiles-and-Risk-Levels) · [Troubleshooting & Rollback](https://github.com/svetlyobg/Hardening/wiki/Troubleshooting-and-Rollback)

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

PowerShell инструменти и скриптове за одит и втвърдяване (hardening) на Windows системи спрямо официалните **DISA STIG** стандарти (**Windows 10/11**, **Windows Server 2016–2025**, браузъри, Office, бази данни и Entra ID) и **CIS Benchmarks**.

Новата автоматизация не изисква `gpedit` или `LGPO`, така че работи и на **Windows Home** (използва само регистъра, `auditpol` и `secedit`). По-старите папки (`MS Office`, `Windows Defender Antivirus`, `files`) са запазени без промяна.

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

- **Одит по подразбиране (`Audit`):** само чете текущите настройки и отчита разликите спрямо STIG — не прави промени.
- **Преглед преди промяна (`-WhatIf`):** показва точно какво ще промени `Apply`, без да го прилага.
- **Профили в данни (`-Profile Basic|Recommended|Maximum` от `Microsoft/Common/profiles.psd1`):** `Basic` (`CAT1` / `Audit` / `Firewall`), `Recommended` (`CAT1+CAT2` / `Audit+Account` / `Firewall+Defender+Edge+Chrome+Firefox+M365Apps` с ASR в режим `Audit`), `Maximum` (всички `CAT1–CAT3` / `Audit+Account+Right` / `Firewall+Defender+Edge+Chrome+Firefox+M365Apps` с ASR в режим `Block` + `LocalAccount`/`Script`). Може да се подаде и собствен файл с `-ProfileFile`.
- **Наслагващи се набори (`-Baseline Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS,Exchange|Auto|None` от `Microsoft/Baselines/`):** общи за всички ОС STIG набори (**Windows Defender Firewall V2R2**, **Microsoft Defender Antivirus V2R10** с ASR правила, **Microsoft Edge V2R5**, **Google Chrome V2R11**, **Mozilla Firefox V6R9** — само HKLM регистрови политики, **Microsoft 365 Apps / Office 365 ProPlus V3R5** — HKLM и HKCU per-user политики, **Microsoft IIS 10.0** — Server V3R8 и Site V2R17, и **Microsoft Exchange Server 2019/SE** — Mailbox V2R4 и Edge V2R3 чрез `.NET` strong crypto/diagnostics регистрови правила и модулния `Exchange` провайдър). За `HKCU\*` правилата Audit проверява всички заредени потребителски профили (`HKEY_USERS\<SID>` или `HKCU` без админ права), а `Apply`/`Rollback` обновяват заредените профили и `Default User` (`C:\Users\Default\NTUSER.DAT`), с пълен backup и автоматично освобождаване на hive-а. Приложимостта се проверява автоматично (`Test-BaselineApplicability` — `DefenderActive`, `EdgeInstalled`, `ChromeInstalled`, `FirefoxInstalled`, `OfficeInstalled`, `IisInstalled`, `ExchangeInstalled`; неприложим набор се отчита като един ред `НЕПРИЛОЖИМО` и се проверява отново при `-ApplyPlan`). След `Apply` за браузърен/Office набор се извежда бележка, че промените важат след рестарт на приложението. По-строгото текущо ASR състояние никога не се понижава (`Block(1) > Warn(6) > Audit(2) > Off(0)`). Когато наборът `Defender` е приложим, припокриващите се модулни ASR редове (`MOD-ASR-*`) се пропускат в `-Review`/`-ApplyPlan` с причина. High-risk правилата на Firewall (`EnableFirewall=1`, `DefaultInboundAction=1`, `*LocalPolicyMerge=0`) се пропускат при активна RDP/WinRM сесия (защита срещу заключване). `-ApplyPlan -WhatIf` без админ права е позволен само за планове с единствено регистрови елементи; при `Policy`/`Modular` елементи спира веднага с грешка за права.
- **Преглед преди прилагане и план (`-Review`, `-SavePlan`, `-ApplyPlan`):** `-Review` прави само одит през регистъра, политиките и модулните правила и показва една обща таблица на промените с колона `Риск` (`Нисък`/`Среден`/`Висок`, определена от данните в CSV/`profiles.psd1`), след което пита за потвърждение (`Y/N`, по подразбиране `N`) или излиза с `-NoPrompt`. `-SavePlan plan.json` записва плана, а `-ApplyPlan plan.json` прилага само планираните редове (вземайки стойностите от текущите CSV файлове и пропускайки редове, чиято текуща стойност или правило са се променили).
- **Автоматичен архив, System Restore и връщане (`Rollback`):** при `Apply` на клиентски Windows се създава най-много една System Restore точка на стартиране (освен с `-SkipRestorePoint`); на Windows Server се показва препоръка за VM checkpoint/snapshot. Всеки engine записва резервно копие преди промяната, а комбинираният `Apply` отпечатва общ списък с всички архиви и точните `Rollback` команди.
- **Политики за одит, акаунти и права (`-Policy`):** промените в одит политиката (`auditpol`) само включват липсващото логване и никога не изключват съществуващо. Потребителските права (`Right`) са изключени по подразбиране и се прилагат само при изрично `-PolicyType Right`.
- **Двуезичен изход (`-Language en|bg`):** английски по подразбиране, български с `-Language bg`.
- **Разширено откриване на средата и модулен енджин:** `Get-SystemEnvironment.ps1` открива Workgroup / Domain / Entra / Hybrid join, виртуализация, Server Core и инсталирани роли (`IIS`, `DNS`, `ADDS`, `HyperV`). `Invoke-ModularHardening.ps1` + `Microsoft/Common/Providers/` добавят модулни доставчици за `Service`, `Feature` (отчита `PENDING_REBOOT` / `ИЗИСКВА_РЕСТАРТ`), `Firewall` (чете ефективната стойност от `ActiveStore`, разпознава GPO презаписване и пази активните RDP/WinRM сесии на хоста), `Defender` (вкл. ASR правила), `SecurityState` (само одит: BitLocker, Secure Boot, TPM, VBS/Credential Guard; отчита `NEEDS_ADMIN` / `НУЖНИ_ПРАВА` без права на администратор), `LocalAccount` (изключен по подразбиране, никога не деактивира текущия потребител или последния активен локален администратор) и `Script` (само одит, изключен по подразбиране — изпълнява PowerShell код от CSV, затова проверките трябва да са само за четене и CSV файлът да е от доверен източник). `Rollback` препрочита и верифицира всяка възстановена настройка.
- **Общ вход, отдалечено изпълнение и Intune експорт (`Microsoft/Common/Invoke-Hardening.ps1`, `-ExportIntune`):** `Invoke-Hardening.ps1` автоматично разпознава ОС (Windows 11 / Server 2025) локално или изпълнява проверки паралелно през WinRM (`-ComputerName` / `-Session`) с централен rollup отчет (като архивите остават на целевите машини). `-ExportIntune` (`Export-HardeningIntune.ps1`) експортира Microsoft Graph OMA-URI JSON профил + `Detect-Hardening.ps1` / `Remediate-Hardening.ps1` за Intune Proactive Remediations и Azure Arc Run Command.
- **Отчети и STIG Viewer (`.cklb`) (`-ReportDir`, `-ReportFormat Html,Json,Cklb`):** `Microsoft/Common/Export-HardeningReport.ps1` генерира двуезичен HTML и JSON отчет (% съответствие по `CAT1`/`CAT2`/`CAT3`, по набор и по машина), STIG Viewer v3 `.cklb` checklist (`OK`/`APPLIED` → `not_a_finding`, `DIFF`/`FAILED` → `open`, `NOT_APPLICABLE` → `not_applicable`, `*-needs-review.csv` → `not_reviewed`), както и обобщен отчет за много машини (`-MergeReports`) с класация на най-често провалящите се правила.
- **Генериране от STIG XML:** конверторите в `Microsoft/Common/` превръщат официалния DISA `...Manual-xccdf.xml` в CSV файлове с правила.

### Изисквания

- Windows 11 (Home / Pro / Enterprise) или Windows Server 2025 (споделените правила работят и на Server 2022).
- Windows PowerShell 5.1 или PowerShell 7+.
- **Администраторски права** за `-Mode Apply`, `-Mode Rollback` и за всички режими с `-Policy` (включително одит, тъй като `auditpol` и `secedit` го изискват).

### Предупреждения

- Втвърдяването на сигурността може да прекъсне достъпа до стари NAS устройства, стари SMB споделяния или по-стар софтуер (напр. SMB signing, NTLMv2-only, заключване след 3 грешни пароли, минимална дължина на паролата 14 символа).
- **Винаги пускайте първо `Audit`**, тествайте `Apply` във виртуална машина или тестова система и прегледайте `README.md` в съответната OS папка.
- Резервните копия (`Microsoft/Common/backup-*.json` и `Microsoft/Common/policy-backup-*/`) съдържат настройки на конкретната машина и са добавени в `.gitignore` — не ги споделяйте публично.

### Структура на папките

```text
Hardening/
├── .github/workflows/                      GitHub Actions CI (PSScriptAnalyzer + Pester 5) и releases
├── docs/                                   екранни снимки, `VM-TESTING.md` (VM чеклист), `wiki/` (източник на Wiki)
├── files/                                  STIG Viewer, LGPO, CIS-CAT, официални STIG/SCAP архиви
├── Microsoft/
│   ├── Baselines/                          наслагващи се набори (общи за всички ОС; baseline.psd1 + CSV)
│   │   ├── AdobeAcrobat/                   Adobe Acrobat Pro DC Continuous V2R1 STIG
│   │   ├── AdobeReader/                    Adobe Acrobat Reader DC Continuous V2R1 STIG
│   │   ├── Chrome/                         Google Chrome V2R11 STIG
│   │   ├── Defender/                       Microsoft Defender Antivirus V2R10 STIG с ASR
│   │   ├── DHCP/                           Windows Server DHCP Server hardening набор
│   │   ├── DNS/                            Windows Server DNS V2R6 STIG
│   │   ├── DotNet4/                        Microsoft .NET Framework 4.0 V2R9 STIG
│   │   ├── Edge/                           Microsoft Edge V2R5 STIG
│   │   ├── Exchange/                       Microsoft Exchange Server 2019/SE STIG (Mailbox V2R4 и Edge V2R3)
│   │   ├── Firefox/                        Mozilla Firefox V6R9 STIG
│   │   ├── Firewall/                       Windows Defender Firewall V2R2 STIG
│   │   ├── IIS/                            Microsoft IIS 10.0 STIG (Server V3R8 и Site V2R17)
│   │   ├── M365Apps/                       Microsoft 365 Apps / Office 365 ProPlus V3R5 STIG
│   │   ├── MySQL/                          Oracle MySQL Server 8.0+ V2R3 STIG
│   │   ├── Project2016/                    Microsoft Project 2016 V2R1 STIG
│   │   └── SqlServer/                      Microsoft SQL Server 2022 Instance V1R4 и Database V1R3 STIG (2016–2025)
│   ├── Common/                             общи енджини, доставчици, конвертори, отчети и Intune експорт
│   │   ├── Providers/                      модулни доставчици (Defender, Exchange, Feature, Firewall, IIS, LocalAccount, MySQL, Script, SecurityState, Service, SqlServer)
│   │   ├── Convert-StigPolicyToCsv.ps1     STIG XML -> CSV за одит, акаунти и права
│   │   ├── Convert-StigToCsv.ps1           STIG XML -> CSV за правила в регистъра
│   │   ├── Export-HardeningGpo.ps1         експорт на GPO пакети (Combined / PerRule)
│   │   ├── Export-HardeningIntune.ps1      експорт на Intune OMA-URI JSON и Proactive Remediation скриптове
│   │   ├── Export-HardeningReport.ps1      HTML / JSON / STIG Viewer .cklb и обобщен отчет за много машини
│   │   ├── Get-HardeningProfile.ps1        зареждане на профили/набори и проверка за приложимост
│   │   ├── Get-StigUpdates.ps1             проверка на каталога на cyber.mil за нови STIG версии
│   │   ├── Get-SystemEnvironment.ps1       откриване на ОС, домейн/Entra join, виртуализация, роли и приложения
│   │   ├── Invoke-Hardening.ps1            общ вход (автоматично разпознаване на ОС + WinRM отдалечено изпълнение)
│   │   ├── Invoke-ModularHardening.ps1     модулен енджин: Audit | Apply | Rollback
│   │   ├── Invoke-PolicyHardening.ps1      одит, акаунт политики и права (auditpol + secedit)
│   │   ├── Invoke-RegistryHardening.ps1    правила в регистъра (HKLM/HKCU): Audit | Apply | Rollback
│   │   ├── Invoke-ReviewAndPlan.ps1        обединен работен процес -Review, -SavePlan, -ApplyPlan
│   │   └── profiles.psd1                   профили Basic / Recommended / Maximum и правила за риск
│   ├── EntraID/                            самостоятелен одит (само четене) за Microsoft Entra ID V1R2 STIG
│   │   ├── entra-stig-rules.csv            официални DISA Entra ID V1R2 правила
│   │   └── Invoke-EntraAudit.ps1           облачен одит чрез Microsoft Graph (с поддръжка на -ReportDir)
│   ├── MS Office/                          стари скриптове за Office (без промяна)
│   ├── Windows 10/                         автоматизация за Windows 10 V3R6 (+ стари V-xxxxx скриптове)
│   ├── Windows 11/                         автоматизация за Windows 11 V2R11
│   │   ├── custom-settings.csv             допълнителни правила извън STIG (за редактиране)
│   │   ├── modular-settings.csv            модулни правила (услуги, компоненти, Defender, състояние на сигурността)
│   │   ├── policy-needs-review.csv         политики, които не са автоматизирани, с причина
│   │   ├── policy-settings.csv             правила за одит / акаунти / потребителски права
│   │   ├── README.md
│   │   ├── Run-Hardening.ps1               основен скрипт за стартиране
│   │   ├── stig-needs-review.csv           STIG правила, които не са автоматизирани, с причина
│   │   └── stig-settings.csv               STIG правила за регистъра (V-ID, severity, path, value)
│   ├── Windows Defender Antivirus/         стари скриптове за Defender (без промяна)
│   ├── Windows Server 2016/                автоматизация за Server 2016 V2R10 (добавя -Role Member|DC)
│   ├── Windows Server 2019/                автоматизация за Server 2019 V3R9 (добавя -Role Member|DC)
│   ├── Windows Server 2022/                автоматизация за Server 2022 V2R11 (добавя -Role Member|DC)
│   └── Windows Server 2025/                автоматизация за Server 2025 V1R4 (добавя -Role Member|DC)
└── tests/                                  Pester 5 тестове само за четене (15 тестови файла) + `vm/` скрипт за VM тест
```

### Употреба

Стартирайте PowerShell от папката за съответната ОС (като Администратор за `-Policy`, `Apply` и `Rollback`):

```powershell
cd "Microsoft\Windows 11"
.\Run-Hardening.ps1                                                    # одит на регистъра (без промени)
.\Run-Hardening.ps1 -Language bg                                       # одит на български
.\Run-Hardening.ps1 -Policy                                            # одит на одит/акаунт политики
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit -WhatIf      # преглед на промените
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit              # прилагане (прави архив преди това)
.\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-YYYYMMDD-HHMMSS.json
```

Ако изпълнението на скриптове е блокирано от ExecutionPolicy (важи само за текущия прозорец):

```powershell
Set-ExecutionPolicy Bypass -Scope Process
.\Run-Hardening.ps1 -Language bg
```

Или с еднократно стартиране:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Run-Hardening.ps1 -Language bg
```

Повече подробности (включително `Rollback` и `-Role DC`) има в `Microsoft/Windows 11/README.md` и `Microsoft/Windows Server 2025/README.md`.

### Параметри на `Run-Hardening.ps1`

| Параметър | Стойности | По подразбиране | Описание |
|---|---|---|---|
| `-Mode` | `Audit`, `Apply`, `Rollback` | `Audit` | Режим на работа: само одит, прилагане или връщане от архив. |
| `-Profile` | име от `profiles.psd1` | — | Готов или собствен профил (`Basic`, `Recommended`, `Maximum` и др.). |
| `-ProfileFile` | път до `.psd1` | `..\Common\profiles.psd1` | Собствен файл с профили и правила за риск. |
| `-Baseline` | `Firewall`, `Defender`, `Edge`, `Chrome`, `Firefox`, `M365Apps`, `Auto`, `None` | от профила (без профил: няма) | Наслагващи се STIG набори от `Microsoft/Baselines/`. Изричен `-Baseline` има предимство пред `-Profile`. |
| `-Severity` | `CAT1`, `CAT2`, `CAT3` | всички | Филтрира правилата по критичност (има приоритет над `-Profile`). |
| `-BackupFile` | път до `.json` | — | Архивен файл за `-Mode Rollback` (при правила за регистъра). |
| `-Policy` | switch | изключен | Стартира `Invoke-PolicyHardening.ps1` вместо енджина за регистъра. |
| `-PolicyType` | `Audit`, `Account`, `Right` | `Audit`, `Account` | Типове политики при `-Policy` (има приоритет над `-Profile`). `Right` се задава изрично или с `-Profile Maximum`. |
| `-Modular` | switch | изключен | Стартира `Invoke-ModularHardening.ps1` върху `modular-settings.csv` (поддържа и `-Mode Rollback -BackupDir`). |
| `-RuleType` | имена на доставчици | стандартните | Филтрира типовете модулни правила (`Service`, `Feature`, `Firewall`, `Defender`, `SecurityState`, `LocalAccount`, `Script`). |
| `-Review` | switch | изключен | Обединен одит и таблица с риск за всички енджини, с потвърждение `Y/N` преди `Apply` (взаимно изключващ се с `-ApplyPlan`, `Rollback`, `-ExportGpo`). |
| `-NoPrompt` | switch | изключен | Само с `-Review`: отпечатва таблицата (и записва `-SavePlan`) и излиза без потвърждение. |
| `-SavePlan` | път до `.json` | — | Само с `-Review`: записва одобрения списък с промени в `plan.json`. |
| `-ApplyPlan` | път до `.json` | — | Прилага само редовете от `plan.json` (отказва при несъвпадащ хост/ОС/версия и пропуска редове с променена текуща стойност или правило). |
| `-Role` | `Member`, `DC` | `Member` | Само за Windows Server 2025: Member/Standalone сървър или Domain Controller. |
| `-BackupDir` | път до папка | — | Архивна папка за `-Policy -Mode Rollback`. |
| `-SkipRestorePoint` | switch | изключен | Пропуска създаването на Windows System Restore точка преди `Apply`. |
| `-ExportGpo` | `Combined`, `PerRule` | — | Експортира GPO файлове (`lgpo-registry.txt`, `GptTmpl.inf`, `audit.csv`) като един пакет (`Combined`) или отделна папка за всяка политика (`PerRule`). |
| `-ExportDir` | път до папка | автоматична | Целева папка за `-ExportGpo`. |
| `-Language` | `en`, `bg` | `en` | Език на изхода в конзолата. |
| `-WhatIf` | switch | изключен | Показва планираните промени без да ги прилага. |

### Обновяване до по-нов STIG

Проверете дали има нова версия с `Microsoft/Common/Get-StigUpdates.ps1`. Скриптът само чете публичния каталог на [cyber.mil](https://www.cyber.mil/stigs/downloads) и не променя системата:

```powershell
cd Microsoft\Common
.\Get-StigUpdates.ps1 -Language bg                 # STIG zip-овете във files/ спрямо най-новата версия + нови/обновени записи
.\Get-StigUpdates.ps1 -All                         # целият каталог, не само Windows/Microsoft
.\Get-StigUpdates.ps1 -Keyword 'vmware','server 2025'
.\Get-StigUpdates.ps1 -Download -WhatIf            # кои нови файлове ще се свалят
```

Отчетите (`stigs_repo_versions.csv`, `stigs_all.csv`, `stigs_new_and_updated.csv`, `stigs_new_links.txt`) и базата от предишната проверка (`stigs_baseline.json`) се записват в `Microsoft/Common/stig-updates/`, която git пренебрегва. При `-Download` се свалят само файлове от `dl.dod.cyber.mil` и `dl.cyber.mil` в `stig-updates/downloads/`. Те не се разархивират и не се пускат. Ако сваляне се провали, базата не се обновява и промените се показват отново при следващата проверка.

След това сложете новия zip във `files/`, разархивирайте `...Manual-xccdf.xml` и пуснете двата конвертора в `Microsoft/Common/`. След това `git diff` показва точно кои правила са се променили.

Скриптът ползва същата публична (гост) заявка, с която страницата на cyber.mil зарежда каталога. Ако cyber.mil смени вътрешния идентификатор `@udd/01pRw0000002mOj`, скриптът спира с грешка. Тогава отворете страницата с `F12 → Network → Fetch/XHR`, намерете POST заявката `execute?language=en-US...`, вземете новия `classname` от раздела **Payload** и го сменете в `Get-StigUpdates.ps1`.

### Тестове

Папката `tests/` съдържа **Pester 5** тестове (само четене — не докосват регистъра, `auditpol` или `secedit`), които проверяват помощните функции в `Invoke-PolicyHardening.ps1`, `Get-SystemEnvironment.ps1`, всички модулни доставчици в `Microsoft/Common/Providers/` и валидират всички `*-settings.csv` файлове за Windows 11 и Windows Server 2025.

```powershell
# Еднократно инсталиране на Pester 5 (ако не е наличен):
Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser -Force -SkipPublisherCheck

# Стартиране на тестовете от корена на хранилището:
Invoke-Pester -Path .\tests -Output Detailed
```

При всеки push и pull request GitHub Actions (`.github/workflows/test.yml`) автоматично стартира `PSScriptAnalyzer` и Pester тестовете на `windows-latest` под PowerShell 7 и Windows PowerShell 5.1 (с обобщение в Job Summary). При push на таг `v*` (напр. `v2.1.0`) `.github/workflows/release.yml` създава GitHub Release с автоматично генерирани бележки.

**Тест на живо върху VM (Apply → Rollback).** Тестовете не променят системата, затова `Apply`/`Rollback` се проверяват отделно на еднократна тестова VM с `tests\vm\Invoke-VmRoundTrip.ps1`: за всеки двигател (`Registry`, `Policy`, `Modular`) той прави Audit → Apply → Audit → Rollback → Audit, сравнява ред по ред началното състояние със състоянието след Rollback и записва `roundtrip-summary.md` с резултат `PASS` / `WARN` / `FAIL`. Скриптът отказва да работи без администраторски права или на физическа машина (освен с `-AllowPhysicalHost`); `-WhatIf` прави само одит. Пълният чеклист по OS/роля е в [`docs/VM-TESTING.md`](docs/VM-TESTING.md).

```powershell
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Policy,Modular -Profile Recommended -Language bg
```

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

PowerShell tooling and scripts for auditing and hardening Windows systems against the official **DISA STIGs** (**Windows 10/11**, **Windows Server 2016–2025**, browsers, Office, databases, and Entra ID) and **CIS Benchmarks**.

The automated engines do not require `gpedit` or `LGPO`, so they also work on **Windows Home** (using only the registry, `auditpol`, and `secedit`). Older folders (`MS Office`, `Windows Defender Antivirus`, `files`) are kept unchanged.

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

- **Audit by default (`Audit`):** reads your current settings and prints what differs from the STIG without making any changes.
- **Dry-run preview (`-WhatIf`):** shows exactly what `Apply` would change without modifying the system.
- **Data-driven profiles (`-Profile Basic|Recommended|Maximum` from `Microsoft/Common/profiles.psd1`):** `Basic` (`CAT1` / `Audit` / `Firewall`), `Recommended` (`CAT1+CAT2` / `Audit+Account` / `Firewall+Defender+Edge+Chrome+Firefox+M365Apps` with ASR in `Audit` mode), `Maximum` (all `CAT1–CAT3` / `Audit+Account+Right` / `Firewall+Defender+Edge+Chrome+Firefox+M365Apps` with ASR in `Block` mode + `LocalAccount`/`Script`). Custom profile files are supported via `-ProfileFile`.
- **Overlay baselines (`-Baseline Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS,Exchange|Auto|None` from `Microsoft/Baselines/`):** OS-independent STIG baselines (**Windows Defender Firewall V2R2**, **Microsoft Defender Antivirus V2R10** with ASR rules, **Microsoft Edge V2R5**, **Google Chrome V2R11**, **Mozilla Firefox V6R9** — HKLM registry policies only, **Microsoft 365 Apps / Office 365 ProPlus V3R5** — HKLM and HKCU per-user policies, **Microsoft IIS 10.0** — Server V3R8 & Site V2R17, and **Microsoft Exchange Server 2019/SE** — Mailbox V2R4 & Edge V2R3 via `.NET` strong crypto/diagnostics registry rules and the modular `Exchange` provider). For `HKCU\*` rules, `Audit` reads all loaded interactive user profiles (`HKEY_USERS\<SID>`, falling back to `HKCU` when non-elevated), while `Apply`/`Rollback` updates loaded profiles and `Default User` (`C:\Users\Default\NTUSER.DAT`) with full backup and guaranteed hive unload. Applicability is checked automatically (`Test-BaselineApplicability` — `DefenderActive`, `EdgeInstalled`, `ChromeInstalled`, `FirefoxInstalled`, `OfficeInstalled`, `IisInstalled`, `ExchangeInstalled`; inapplicable baselines report a single `NOT_APPLICABLE` row and are re-checked during `-ApplyPlan`). After `Apply` on browser/Office baselines, a note reminds that changes take effect after restarting the browser/Office. A stricter current ASR state is never downgraded (`Block(1) > Warn(6) > Audit(2) > Off(0)`). When the `Defender` baseline is applicable, overlapping modular ASR rows (`MOD-ASR-*`) are skipped in `-Review`/`-ApplyPlan` with a reason. High-risk Firewall rules (`EnableFirewall=1`, `DefaultInboundAction=1`, `*LocalPolicyMerge=0`) are skipped during active RDP/WinRM sessions (lockout protection). `-ApplyPlan -WhatIf` without Administrator privileges is allowed only for Registry-only plans; plans with `Policy`/`Modular` items fail upfront with a clear elevation error.
- **Review before Apply & plans (`-Review`, `-SavePlan`, `-ApplyPlan`):** `-Review` runs read-only Audits across Registry, Policy, and Modular rules and prints one unified table of planned changes with a data-driven `Risk` column (`Low`/`Medium`/`High`), then prompts `Y/N` (default `N`) or exits with `-NoPrompt`. `-SavePlan plan.json` saves the plan and `-ApplyPlan plan.json` applies only planned rows (reading wanted values from current CSVs and skipping rows whose live value or rule changed).
- **Automatic backup, System Restore & `Rollback`:** on client Windows, `Apply` creates at most one System Restore point per run (unless `-SkipRestorePoint` is set); on Windows Server, it prints a VM checkpoint/snapshot recommendation instead. Each engine writes a backup before changing anything, and combined `Apply` prints one summary with all backup paths and exact `Rollback` commands.
- **Audit, account & user-rights policies (`-Policy`):** audit policy changes only enable missing logging and never turn anything off. User rights (`Right`) are excluded by default and only run when explicitly requested with `-PolicyType Right`.
- **Bilingual output (`-Language en|bg`):** English by default, Bulgarian with `-Language bg`.
- **Extended environment detection & modular engine:** `Get-SystemEnvironment.ps1` detects Workgroup / Domain / Entra / Hybrid join, virtualization, Server Core, and installed roles (`IIS`, `DNS`, `ADDS`, `HyperV`). `Invoke-ModularHardening.ps1` + `Microsoft/Common/Providers/` provide modular rule providers for `Service`, `Feature` (reports `PENDING_REBOOT` / `ИЗИСКВА_РЕСТАРТ`), `Firewall` (reads effective state from `ActiveStore`, detects GPO overrides, and protects active host RDP/WinRM sessions), `Defender` (including ASR rules), `SecurityState` (audit-only: BitLocker, Secure Boot, TPM, VBS/Credential Guard; reports `NEEDS_ADMIN` / `НУЖНИ_ПРАВА` when not elevated), `LocalAccount` (opt-in only, never disables/renames the current user or the last enabled local administrator), and `Script` (audit-only and opt-in only — executes PowerShell expressions from the CSV, so checks must be read-only and the CSV must come from a trusted source). `Rollback` re-reads and verifies every restored entry.
- **Unified entry point, WinRM remote execution & Intune export (`Microsoft/Common/Invoke-Hardening.ps1`, `-ExportIntune`):** `Invoke-Hardening.ps1` auto-detects the OS (Windows 11 / Server 2025) locally or executes across multiple hosts in parallel over WinRM (`-ComputerName` / `-Session`) with a central multi-machine rollup report (keeping backups on each target host). `-ExportIntune` (`Export-HardeningIntune.ps1`) exports a Microsoft Graph OMA-URI JSON profile plus `Detect-Hardening.ps1` / `Remediate-Hardening.ps1` scripts for Intune Proactive Remediations and Azure Arc Run Command.
- **Compliance reports & STIG Viewer (`.cklb`) (`-ReportDir`, `-ReportFormat Html,Json,Cklb`):** `Microsoft/Common/Export-HardeningReport.ps1` exports bilingual HTML & JSON compliance reports (% by `CAT1`/`CAT2`/`CAT3`, by set, and by machine), STIG Viewer v3 `.cklb` checklists (`OK`/`APPLIED` → `not_a_finding`, `DIFF`/`FAILED` → `open`, `NOT_APPLICABLE` → `not_applicable`, `*-needs-review.csv` → `not_reviewed`), and multi-machine rollup reports (`-MergeReports`) ranking the most frequently failing rules.
- **Data-driven STIG converters:** converters in `Microsoft/Common/` turn official DISA `...Manual-xccdf.xml` files into CSV rule sets.

### Requirements

- Windows 11 (Home / Pro / Enterprise) or Windows Server 2025 (shared rules also apply to Server 2022).
- Windows PowerShell 5.1 or PowerShell 7+.
- **Administrator privileges** for `-Mode Apply`, `-Mode Rollback`, and all `-Policy` modes (including Audit, because `auditpol` and `secedit` require elevation).

### Warnings

- Security hardening can break access to older NAS devices, legacy SMB shares, or older software (e.g. SMB signing, NTLMv2-only, account lockout after 3 failed passwords, 14-character minimum passwords).
- **Run `Audit` first**, test `Apply` in a VM or test machine, and read the per-OS `README.md`.
- Backup files (`Microsoft/Common/backup-*.json` and `Microsoft/Common/policy-backup-*/`) contain machine-specific settings and are listed in `.gitignore` — do not publish them.

### Folder structure

```text
Hardening/
├── .github/workflows/                      GitHub Actions CI (PSScriptAnalyzer + Pester 5) and releases
├── docs/                                   screenshots, `VM-TESTING.md` (VM checklist), `wiki/` (Wiki source)
├── files/                                  STIG Viewer, LGPO, CIS-CAT, official STIG/SCAP archives
├── Microsoft/
│   ├── Baselines/                          overlay baselines (shared across all OSes; baseline.psd1 + CSVs)
│   │   ├── AdobeAcrobat/                   Adobe Acrobat Pro DC Continuous V2R1 STIG
│   │   ├── AdobeReader/                    Adobe Acrobat Reader DC Continuous V2R1 STIG
│   │   ├── Chrome/                         Google Chrome V2R11 STIG
│   │   ├── Defender/                       Microsoft Defender Antivirus V2R10 STIG with ASR
│   │   ├── DHCP/                           Windows Server DHCP Server hardening overlay
│   │   ├── DNS/                            Windows Server DNS V2R6 STIG
│   │   ├── DotNet4/                        Microsoft .NET Framework 4.0 V2R9 STIG
│   │   ├── Edge/                           Microsoft Edge V2R5 STIG
│   │   ├── Exchange/                       Microsoft Exchange Server 2019/SE STIG (Mailbox V2R4 & Edge V2R3)
│   │   ├── Firefox/                        Mozilla Firefox V6R9 STIG
│   │   ├── Firewall/                       Windows Defender Firewall V2R2 STIG
│   │   ├── IIS/                            Microsoft IIS 10.0 STIG (Server V3R8 & Site V2R17)
│   │   ├── M365Apps/                       Microsoft 365 Apps / Office 365 ProPlus V3R5 STIG
│   │   ├── MySQL/                          Oracle MySQL Server 8.0+ V2R3 STIG
│   │   ├── Project2016/                    Microsoft Project 2016 V2R1 STIG
│   │   └── SqlServer/                      Microsoft SQL Server 2022 Instance V1R4 & Database V1R3 STIG (2016–2025)
│   ├── Common/                             shared engines, providers, converters, reporting & Intune export
│   │   ├── Providers/                      modular providers (Defender, Exchange, Feature, Firewall, IIS, LocalAccount, MySQL, Script, SecurityState, Service, SqlServer)
│   │   ├── Convert-StigPolicyToCsv.ps1     STIG XML -> audit/account/rights CSV
│   │   ├── Convert-StigToCsv.ps1           STIG XML -> registry rules CSV
│   │   ├── Export-HardeningGpo.ps1         GPO artifact export (Combined / PerRule)
│   │   ├── Export-HardeningIntune.ps1      Intune OMA-URI JSON & Proactive Remediation scripts
│   │   ├── Export-HardeningReport.ps1      HTML / JSON / STIG Viewer .cklb & multi-machine rollup
│   │   ├── Get-HardeningProfile.ps1        profile/baseline loader & applicability checks
│   │   ├── Get-StigUpdates.ps1             cyber.mil STIG catalog version checker
│   │   ├── Get-SystemEnvironment.ps1       OS, domain/Entra join, virtualization, roles & app detection
│   │   ├── Invoke-Hardening.ps1            unified entry point (Auto-OS + WinRM remote execution)
│   │   ├── Invoke-ModularHardening.ps1     modular provider engine: Audit | Apply | Rollback
│   │   ├── Invoke-PolicyHardening.ps1      audit, account policy & user rights (auditpol + secedit)
│   │   ├── Invoke-RegistryHardening.ps1    registry rules (HKLM/HKCU): Audit | Apply | Rollback
│   │   ├── Invoke-ReviewAndPlan.ps1        unified -Review, -SavePlan, -ApplyPlan workflow
│   │   └── profiles.psd1                   Basic / Recommended / Maximum profiles & risk rules
│   ├── EntraID/                            standalone read-only Microsoft Entra ID V1R2 STIG tenant audit
│   │   ├── entra-stig-rules.csv            official DISA Entra ID V1R2 rule catalog
│   │   └── Invoke-EntraAudit.ps1           cloud tenant audit via Microsoft Graph (supports -ReportDir)
│   ├── MS Office/                          legacy Office scripts (unchanged)
│   ├── Windows 10/                         automated hardening for Windows 10 V3R6 (+ legacy per-finding scripts)
│   ├── Windows 11/                         automated hardening for Windows 11 V2R11
│   │   ├── custom-settings.csv             extra rules not in the STIG (edit freely)
│   │   ├── modular-settings.csv            modular provider rules (services, features, Defender, security state)
│   │   ├── policy-needs-review.csv         policy rules not automated, with reason
│   │   ├── policy-settings.csv             audit / account / user-right rules from STIG
│   │   ├── README.md
│   │   ├── Run-Hardening.ps1               main entry-point script
│   │   ├── stig-needs-review.csv           STIG rules not automated, with reason
│   │   └── stig-settings.csv               registry rules from STIG (V-ID, severity, path, value)
│   ├── Windows Defender Antivirus/         legacy Defender scripts (unchanged)
│   ├── Windows Server 2016/                automated hardening for Server 2016 V2R10 (adds -Role Member|DC)
│   ├── Windows Server 2019/                automated hardening for Server 2019 V3R9 (adds -Role Member|DC)
│   ├── Windows Server 2022/                automated hardening for Server 2022 V2R11 (adds -Role Member|DC)
│   └── Windows Server 2025/                automated hardening for Server 2025 V1R4 (adds -Role Member|DC)
└── tests/                                  read-only Pester 5 test suite (15 test files) + `vm/` round-trip script
```

### Usage

Run PowerShell from the target OS folder (as Administrator for `-Policy`, `Apply`, and `Rollback`):

```powershell
cd "Microsoft\Windows 11"
.\Run-Hardening.ps1                                                    # registry rules, audit only
.\Run-Hardening.ps1 -Language bg                                       # audit with Bulgarian output
.\Run-Hardening.ps1 -Policy                                            # audit policy + account policy, audit only
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit -WhatIf      # preview changes
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit              # apply (saves backup first)
.\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-YYYYMMDD-HHMMSS.json
```

If script execution is blocked by ExecutionPolicy (affects only the current PowerShell window):

```powershell
Set-ExecutionPolicy Bypass -Scope Process
.\Run-Hardening.ps1
```

Or as a one-off invocation:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Run-Hardening.ps1
```

More detail (including `Rollback` and `-Role DC`) is in `Microsoft/Windows 11/README.md` and `Microsoft/Windows Server 2025/README.md`.

### `Run-Hardening.ps1` Parameters

| Parameter | Values | Default | Description |
|---|---|---|---|
| `-Mode` | `Audit`, `Apply`, `Rollback` | `Audit` | Execution mode: read-only audit, apply changes, or restore from backup. |
| `-Profile` | name from `profiles.psd1` | — | Preset or custom profile (`Basic`, `Recommended`, `Maximum`, etc.). |
| `-ProfileFile` | path to `.psd1` | `..\Common\profiles.psd1` | Custom profiles and risk rules data file. |
| `-Baseline` | `Firewall`, `Defender`, `Edge`, `Chrome`, `Firefox`, `M365Apps`, `Auto`, `None` | from profile (none without profile) | Overlay STIG baselines from `Microsoft/Baselines/`. Explicit `-Baseline` takes precedence over `-Profile`. |
| `-Severity` | `CAT1`, `CAT2`, `CAT3` | all | Filter rules by STIG severity category (overrides `-Profile`). |
| `-BackupFile` | path to `.json` | — | Registry backup file used with `-Mode Rollback`. |
| `-Policy` | switch | off | Runs `Invoke-PolicyHardening.ps1` instead of the registry engine. |
| `-PolicyType` | `Audit`, `Account`, `Right` | `Audit`, `Account` | Policy types when `-Policy` is set (overrides `-Profile`). `Right` requires explicit selection or `-Profile Maximum`. |
| `-Modular` | switch | off | Runs `Invoke-ModularHardening.ps1` on `modular-settings.csv` (also supports `-Mode Rollback -BackupDir`). |
| `-RuleType` | provider names | standard | Filter modular rule types (`Service`, `Feature`, `Firewall`, `Defender`, `SecurityState`, `LocalAccount`, `Script`). |
| `-Review` | switch | off | Unified Audit + Risk table across all engines, with `Y/N` confirmation before `Apply` (mutually exclusive with `-ApplyPlan`, `Rollback`, `-ExportGpo`). |
| `-NoPrompt` | switch | off | With `-Review`, print the table (and write `-SavePlan`) and exit without prompting. |
| `-SavePlan` | path to `.json` | — | With `-Review`, save the reviewed change list to `plan.json`. |
| `-ApplyPlan` | path to `.json` | — | Apply only the rows in `plan.json` (refuses mismatched host/OS/schema and skips rows whose live value or rule changed). |
| `-Role` | `Member`, `DC` | `Member` | Windows Server 2025 only: Member/Standalone server or Domain Controller. |
| `-BackupDir` | folder path | — | Policy backup directory used with `-Policy -Mode Rollback`. |
| `-SkipRestorePoint` | switch | off | Skip creating a Windows System Restore point before `Apply`. |
| `-ExportGpo` | `Combined`, `PerRule` | — | Export GPO artifacts (`lgpo-registry.txt`, `GptTmpl.inf`, `audit.csv`) as one package (`Combined`) or one folder per rule (`PerRule`). |
| `-ExportDir` | folder path | auto | Output folder for `-ExportGpo`. |
| `-Language` | `en`, `bg` | `en` | Console output language. |
| `-WhatIf` | switch | off | Preview changes without modifying the system. |

### Updating to a newer STIG

Check for a newer release with `Microsoft/Common/Get-StigUpdates.ps1`. It only reads the public [cyber.mil](https://www.cyber.mil/stigs/downloads) catalog and does not change the system:

```powershell
cd Microsoft\Common
.\Get-StigUpdates.ps1                              # STIG zips in files/ vs the latest release + new/updated entries
.\Get-StigUpdates.ps1 -All                         # the whole catalog, not only Windows/Microsoft
.\Get-StigUpdates.ps1 -Keyword 'vmware','server 2025'
.\Get-StigUpdates.ps1 -Download -WhatIf            # which new files would be downloaded
```

Reports (`stigs_repo_versions.csv`, `stigs_all.csv`, `stigs_new_and_updated.csv`, `stigs_new_links.txt`) and the previous-run baseline (`stigs_baseline.json`) go to `Microsoft/Common/stig-updates/`, which git ignores. `-Download` saves files only from `dl.dod.cyber.mil` and `dl.cyber.mil` to `stig-updates/downloads/`; they are never extracted or run. If a download fails, the baseline is not updated, so the same changes are reported again next time.

Then put the new zip in `files/`, extract the `...Manual-xccdf.xml`, and run the two converters in `Microsoft/Common/`. Then run `git diff` to see exactly which rules changed.

The script uses the same public (guest) request the cyber.mil page uses to load its catalog. If cyber.mil changes the internal id `@udd/01pRw0000002mOj`, the script stops with an error. Open the page with `F12 → Network → Fetch/XHR`, find the POST request `execute?language=en-US...`, copy the new `classname` from the **Payload** tab and replace it in `Get-StigUpdates.ps1`.

### Tests

The `tests/` folder contains read-only **Pester 5** tests (they never touch the registry, `auditpol`, or `secedit`) covering the pure helpers in `Invoke-PolicyHardening.ps1`, `Get-SystemEnvironment.ps1`, all modular providers under `Microsoft/Common/Providers/`, and validating every `*-settings.csv` file under Windows 11 and Windows Server 2025.

```powershell
# One-time install of Pester 5 (if not already installed):
Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser -Force -SkipPublisherCheck

# Run tests from the repository root:
Invoke-Pester -Path .\tests -Output Detailed
```

On every push and pull request, GitHub Actions (`.github/workflows/test.yml`) automatically runs `PSScriptAnalyzer` and the Pester suite on `windows-latest` under both PowerShell 7 and Windows PowerShell 5.1 (with a Job Summary). Pushing a `v*` tag (e.g. `v2.1.0`) makes `.github/workflows/release.yml` create a GitHub Release with generated notes.

**Live VM verification (Apply → Rollback).** The tests never change the system, so `Apply`/`Rollback` are verified separately on a disposable test VM with `tests\vm\Invoke-VmRoundTrip.ps1`. For each engine (`Registry`, `Policy`, `Modular`) it runs Audit → Apply → Audit → Rollback → Audit, compares the original state with the state after Rollback row by row, and writes `roundtrip-summary.md` with a `PASS` / `WARN` / `FAIL` verdict. It refuses to run without elevation or on a physical host (unless `-AllowPhysicalHost`); `-WhatIf` only audits. The full per-OS/role checklist is in [`docs/VM-TESTING.md`](docs/VM-TESTING.md).

```powershell
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Policy,Modular -Profile Recommended
```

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
