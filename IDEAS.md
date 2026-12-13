# Идеи за развитие (за Antigravity)

Целта: един инструмент, който проверява (Audit) и закалява (Apply/Rollback) **само Windows** системи
срещу DISA STIG и други baseline-и — от домашен Windows Home до корпоративна среда с Active Directory,
Entra ID (Azure), виртуални сървъри, IIS и т.н.

Прочети `CLAUDE.md` преди всяка задача — там е текущата архитектура и правилата.

---

## Задължителни правила за всяка задача

- **Двуезичност:** и приложението, и скриптовете са на **английски (по подразбиране) и български**
  (`-Language en|bg`). Всеки нов текст, статус, заглавие на колона и съобщение за грешка се добавя на двата езика.
  Вътрешните стойности (`OK`, `DIFF`, `APPLIED`...) остават на английски, превежда се само показваното.
- Файловете с кирилица се пазят като **UTF-8 с BOM** (за Windows PowerShell 5.1).
- Режимът по подразбиране е **Audit** (само четене). Apply/Rollback не се пускат на машината, на която се разработва;
  проверката става с Audit, `-WhatIf` и Pester тестове.
- Всяка промяна минава през `$PSCmdlet.ShouldProcess`; `$ErrorActionPreference = 'Stop'`;
  редът е винаги **backup → промяна → проверка**, с работещ Rollback.
- Генерираните CSV (`stig-*`, `policy-*`) не се редактират на ръка — променя се converter-ът и се регенерира.
- Windows Home е **един от случаите**, не ограничение: там се ползват само регистър, `auditpol`, `secedit`
  и PowerShell cmdlet-и. Където има gpedit/домейн/Intune, може да се ползват и те.
- Converter-ите не гадаят: каквото не може да се изрази точно, отива в `*-needs-review.csv` с причина.
- README файловете (основният и за всяка ОС) се обновяват заедно с промените, на двата езика.

---

## 1. Поддържани среди

| Среда | Как се открива | Как се управлява |
|---|---|---|
| Workgroup / самостоятелна машина (вкл. Home) | `Win32_ComputerSystem.PartOfDomain = False` | локално или WinRM |
| On-prem Active Directory (член / DC) | `DomainRole` 1/3 или 4/5 | локално, WinRM, експорт към GPO |
| Entra ID joined (Azure AD) | `dsregcmd /status` → `AzureAdJoined : YES` | локално, Intune (CSP/OMA-URI), Azure Arc / Run Command |
| Hybrid joined (AD + Entra) | `DomainJoined` и `AzureAdJoined` = YES | GPO или Intune (да се предупреди за конфликт) |
| Entra Domain Services (managed domain) | домейн член без достъп до Domain Admins | GPO в AADDC OU-тата |
| Виртуални машини (Hyper-V, VMware, Azure VM) | `Win32_ComputerSystem.Model` / `Manufacturer` | както горното; snapshot преди Apply, ако е наличен |

Задачи:
- Да се разшири `Get-SystemEnvironment.ps1` с откриване на Entra/Hybrid join (`dsregcmd /status`),
  виртуализация, Server Core vs Desktop Experience и инсталирани роли (IIS, DNS, AD DS, Hyper-V...).
- Отчетът да показва средата, а правилата да се филтрират по нея (например „само DC“, „само ако има IIS“).
- Правилото, което не е приложимо за средата, излиза като `NOT_APPLICABLE` / `НЕПРИЛОЖИМО`, не като грешка.

## 2. Повече типове правила (не само регистър)

Общ модел: всеки тип е модул с `Get-*` (чете), `Test-*` (сравнява, чиста функция — тества се с Pester)
и `Set-*` (прилага), плюс backup/rollback. Нов тип = нов модул, без промяна в ядрото.

- `Registry` — съществува (HKLM + HKCU чрез заредените потребителски профили и Default User hive).
- `Audit`, `Account`, `Right` — съществуват (`auditpol`/`secedit`).
- `Service` — тип на стартиране и състояние.
- `Feature` — Windows Optional Features и Server Roles/Features (SMBv1, PowerShell 2.0, Telnet, TFTP...).
- `Firewall` — профили (Domain/Private/Public), действие по подразбиране, логване, вкл. `Get/Set-NetFirewallProfile`.
- `Defender` — `Get/Set-MpPreference`, ASR правила, Tamper Protection (само проверка).
- `BitLocker`, `SecureBoot`, `TPM`, `VBS/Credential Guard` — главно проверка.
- `LocalAccount` — вграденият Administrator/Guest, неактивни акаунти, LAPS.
- `Acl` — права върху файлове, папки, ключове в регистъра и споделени папки.
- `Certificate` — DoD/доверени root сертификати, изтекли сертификати (проверка).
- `IIS` — виж т. 3.
- `Script` — само проверка, с изрично описан PowerShell тест за неща без собствен тип.

Converter-ите да разпознават тези случаи в XCCDF и да ги слагат в правилния CSV, вместо в `needs-review`.

## 3. IIS сървъри

- Нов набор правила от **DISA IIS 10.0 Server STIG** и **IIS 10.0 Site STIG**.
- Проверките през модула `WebAdministration` / `IISAdministration` и `appcmd`:
  логване, TLS/шифри (през регистъра SCHANNEL), заглавия (Server header, X-Powered-By),
  directory browsing, request filtering, лимити, права на application pool identity, премахнати примерни сайтове,
  права върху `inetpub` и конфигурационните файлове.
- Site-правилата се прилагат **за всеки сайт** поотделно; отчетът показва сайт по сайт.
- Backup: `appcmd add backup` (или копие на `applicationHost.config`) преди всяка промяна.
- Наборът се включва автоматично само ако ролята Web-Server е инсталирана.

## 4. Други baseline-и, които си струва да се покрият

Провери актуалните версии на <https://public.cyber.mil/stigs/downloads/> преди работа.

**Операционни системи (DISA STIG):**
- Windows 10, Windows 11 (има), Windows Server 2016, 2019, 2022, 2025 (има).

**Наслагващи се набори (важат върху всяка ОС):**
- Windows Defender Firewall with Advanced Security STIG.
- Microsoft Defender Antivirus STIG (сега е стар материал в `Windows Defender Antivirus/` — да се направи data-driven).
- **Attack Surface Reduction (ASR) правила** (част от Defender STIG): всяко правило по GUID,
  с режим Block / Audit / Warn; препоръка — първо Audit режим, после Block. Rollback връща предишния режим.
- Браузъри: **Microsoft Edge STIG**, **Google Chrome STIG**, **Mozilla Firefox STIG**.
  Edge и Chrome са регистрови политики (пасват на текущия engine); Firefox — регистрови политики или `policies.json`.
  Наборът се включва само ако браузърът е инсталиран, иначе `NOT_APPLICABLE`.
- .NET Framework 4.0 STIG.

**Сървърни роли и продукти:**
- IIS 10.0 Server и Site (т. 3).
- Active Directory Domain и Active Directory Forest STIG (за DC).
- Windows Server DNS STIG.
- Microsoft SQL Server (Instance и Database STIG).
- Microsoft Exchange (Mailbox и Edge STIG) — **направено** (`Providers/Exchange.ps1` + `Microsoft/Baselines/Exchange/` по DISA Exchange 2019/SE Mailbox V2R4 и Edge V2R3).
- Hyper-V — по Microsoft Security Baseline / CIS, ако няма актуален DISA STIG.

**Microsoft 365:**
- **Microsoft 365 Apps (Office)** на машината — DISA STIG за Office 365 ProPlus / Office 2016/2019
  (сега е стар материал в `MS Office/` — да се направи data-driven). Това са регистрови политики, пасват на текущия engine.
- **Microsoft 365 tenant (облак)** — Exchange Online, SharePoint/OneDrive, Teams, Entra ID, Defender for Office 365.
  Не е настройка на Windows машина, а на tenant-а, през Microsoft Graph / Exchange Online PowerShell.
  Подходящи baseline-и: **CISA SCuBA (ScubaGear)** и **CIS Microsoft 365 Foundations Benchmark**.
  Предложение: отделен модул **само за Audit** в началото, с отделен отчет.

**Алтернативни baseline-и (по избор, като отделни профили):**
- Microsoft Security Baselines (Security Compliance Toolkit) — за Windows, Server, Edge, M365 Apps.
- CIS Benchmarks (CIS-CAT има в `files/`).

## 4а. Профили, преглед преди Apply и System Restore

**Вече има** (виж `CLAUDE.md`): профили `-Profile Basic|Recommended|Maximum` и System Restore point
преди Apply (освен с `-SkipRestorePoint`), заедно с JSON / `audit.csv` / `secpol.inf` backup-ите. Остава:

- **Профилите да покриват и новите типове и набори**, не само CAT нивото: например
  Basic = CAT1 + Firewall включен + Defender основни;
  Recommended = CAT1–2 + ASR в Audit режим + браузъри + M365 Apps;
  Maximum = всичко, ASR в Block, вкл. `Right`.
  Профилите да са описани в данни (например `profiles.psd1`), а не в кода, и да може да се добави собствен профил.
- **Преглед на разликите преди Apply** (`-Review`): engine-ът първо прави Audit и показва таблица
  `Id | Severity | Набор | Текуща стойност | Нова стойност | Риск`, после пита: всички / избрани / нито едно.
  Изборът може да се запише във файл и да се ползва повторно (`-ApplyPlan plan.json`) — удобно за много машини
  и за одобрение от друг човек преди промяната. В GUI това е екранът с отметки.
  Правилата с риск от заключване (`Right`, Firewall Block, ASR Block, акаунти) се маркират изрично.
- **System Restore** да се разшири:
  - на Windows Server няма System Restore → предупреждение и предложение за VM snapshot / checkpoint
    (Hyper-V `Checkpoint-VM`, ако скриптът има достъп до хоста) или Windows Server Backup;
  - ако System Restore е изключен или е създаден restore point в последните 24 ч. (ограничение на Windows),
    това се казва ясно в отчета, а Apply продължава само с JSON/policy backup-ите;
  - новите типове (Service, Feature, Firewall, ASR, IIS...) пазят собствен backup в същата папка
    с дата, така че Rollback покрива всичко, не само регистъра и политиките.

## 5. Архитектура за много ОС и много машини

- Един общ `Common/Invoke-Hardening.ps1`; per-OS папките съдържат само данни (CSV) и манифест
  (поддържани build-ове, редакции, роли). Двата `Run-Hardening.ps1` стават тънки или отпадат.
- Автоматичен избор на набор по откритата ОС + наслагващите се набори (Firewall, Defender, Edge, IIS, Office...).
- **Отдалечено изпълнение:** `-ComputerName` / `-Session` през WinRM (`Invoke-Command`), паралелно.
  Backup-ът остава на целевата машина, резултатите се събират централно.
- За машини без WinRM / само в Entra: експорт към **Intune** (CSP/OMA-URI профили) или Azure Arc Run Command.
- Експорт към **GPO** има (`Export-HardeningGpo.ps1`) — да покрие и новите типове, където GPO го позволява.

## 6. Приложение (GUI)

- Двуезично (EN/BG) приложение върху същите скриптове — например WPF или WinForms на PowerShell,
  без допълнителни зависимости.
- Екрани: избор на машини (локално / списък / от AD OU), профил (Basic/Recommended/Maximum),
  набори (ОС, Firewall, IIS, Office...), Audit → преглед на разликите → избор на правила → Apply (с `-WhatIf` преглед) → Rollback.
- Цветове като в конзолата: зелено OK/APPLIED, жълто DIFF, червено FAILED, сиво NOT_APPLICABLE.
- Приложението не съдържа логика за проверки — само извиква engine-а, за да остане един източник на истина.

## 7. Отчети

- HTML и JSON отчет на EN/BG: процент съответствие по CAT1/2/3, по набор и по машина.
- Експорт към **STIG Viewer checklist (`.cklb`)**: OK → NotAFinding, DIFF → Open,
  `needs-review` → Not_Reviewed, NOT_APPLICABLE → Not_Applicable.
- Обобщен отчет за много машини: кои правила се провалят най-често.

## 8. Качество и поддръжка

- **Pester тестове** за всяка `Test-*` функция и валидация на CSV (уникални Id, позволени Type/Severity/Op, пътища).
- **CI** (GitHub Actions, `windows-latest`): PSScriptAnalyzer + Pester, никога Apply.
- **Изключения (waivers):** `exceptions.csv` с `Id, Reason, Expires`; в отчета `EXCEPTION`, след срока отново се проверява.
- **Сравнение между версии на STIG:** добавени / премахнати / променени правила при нов release.
- **Backup-и:** `-ListBackups`, `-Rollback -Latest`, проверка на целостта, изтриване на по-стари от N дни.
- **Drift:** планирана Audit задача, която пише в Event Log при нов DIFF.
- Преводите в отделни `.psd1` ресурси (`Import-LocalizedData`) вместо вътре в скриптовете.

## Предложен ред

1. Pester + CI (т. 8) — мрежа за безопасност преди големите промени.
2. Модулен engine с нови типове правила (т. 2) и разширено откриване на средата (т. 1).
3. Преглед преди Apply и профили в данни (т. 4а).
4. Firewall, Defender + ASR, Edge/Chrome/Firefox, M365 Apps като data-driven набори (т. 4) — **направено** (стъпки 4а, 4б и 4в с HKCU per-user поддръжка; M365 tenant остава за т. 9).
5. IIS (т. 3) — **направено** (`Providers/IIS.ps1` + `Microsoft/Baselines/IIS/` по DISA IIS 10.0 Server V3R8 и Site V2R17, със site-by-site / app-pool проверки и `appcmd` backup).
6. Отчети и `.cklb` (т. 7) — **направено** (`Export-HardeningReport.ps1` + `-ReportDir`/`-ReportFormat` за EN/BG HTML, JSON, STIG Viewer `.cklb` и multi-machine rollup `-MergeReports`).
7. Отдалечено изпълнение, Intune/GPO експорт (т. 5) — **направено** (`Invoke-Hardening.ps1` с auto-OS + паралелен WinRM и централен rollup; `Export-HardeningIntune.ps1` + `-ExportIntune` за OMA-URI JSON и Intune Remediations / Azure Arc).
8. Server 2016/2019/2022, Windows 10, AD/DNS/SQL (т. 4) — **направено** (Windows 10 V3R6, Server 2016 V2R10 / 2019 V3R9 / 2022 V2R11, `DotNet4` V2R9, `DNS` V2R6, `SqlServer` 2022, `Exchange` 2019/SE; AD Domain/Forest STIG остава по избор).
9. GUI (т. 6) и Microsoft 365 tenant audit (т. 4).
