# Windows Server 2025 hardening

Same engine as Windows 11 (`..\Common\Invoke-RegistryHardening.ps1`).

```powershell
.\Run-Hardening.ps1                                           # Audit only
.\Run-Hardening.ps1 -Baseline Firewall,Defender               # OS STIG + Firewall & Defender baselines (or Auto / None)
.\Run-Hardening.ps1 -Profile Recommended                      # Basic | Recommended (Firewall+Defender, ASR Audit) | Maximum (ASR Block)
.\Run-Hardening.ps1 -Profile Recommended -Review -NoPrompt    # Unified diff + Risk table across OS + baselines + modular
.\Run-Hardening.ps1 -Language bg                              # Bulgarian console output (default: en)
.\Run-Hardening.ps1 -Mode Apply -Severity CAT1,CAT2 -WhatIf   # preview
.\Run-Hardening.ps1 -Mode Apply -Severity CAT1,CAT2           # as Administrator
```

## Files
| File | What |
|---|---|
| `stig-settings.csv` | Generated from the DISA **Windows Server 2025 STIG V1R4** (`WN25-...`). Unambiguous HKLM registry rules only. |
| `stig-needs-review.csv` | Rules not automated, with the reason (audit policy, user rights, DC-only, conditional, ranges...). |
| `custom-settings.csv` | Extra server rules not in the STIG (RDP NLA, admin shares ...). `SRV-06` can break backup/management tools - review first. |
| `modular-settings.csv` | Hand-written provider rules for `-Modular` (see below). |

## Policy rules (audit policy, password/lockout policy, user rights)
Elevated PowerShell required, even for Audit. `policy-settings.csv` has 72 rules (39 Audit, 8 Account, 25 Right).
```powershell
.\Run-Hardening.ps1 -Policy                                 # member / standalone server rules, audit only
.\Run-Hardening.ps1 -Policy -Role DC                        # domain controller rules (`-DC-` in the STIG id)
.\Run-Hardening.ps1 -Policy -Mode Apply -PolicyType Audit -WhatIf
```
- User rights (`-PolicyType Right`) are never included unless you ask: a wrong list can lock out RDP, SMB or local logon.
- `policy-needs-review.csv`: Deny-rights, Hyper-V "Virtual Machines" account, "Add workstations to domain" etc.
- Backups and rollback work the same as on Windows 11 (see its README).

## Modular rules / Модулни правила (`-Modular`)
`modular-settings.csv`: services, SMBv1, firewall profiles, Defender/ASR, audit-only Secure Boot/TPM/VBS, and four opt-in local-account rules (`MOD-ACC-001`..`004`, member servers only).
```powershell
.\Run-Hardening.ps1 -Modular                                # default providers, audit only
.\Run-Hardening.ps1 -Modular -RuleType LocalAccount         # local-account rules only (also part of -Profile Maximum)
```
- IIS, Exchange and SQL Server modular rules (`AppliesTo = Role:<X>`) run when that role is detected. IIS Apply writes ASP.NET (`system.web`) settings to the .NET root `web.config`, others to `applicationHost.config` or the site's `web.config`; it first copies all of these files to the backup folder, and Rollback restores them exactly (deleting `web.config` files that Apply created). IIS-SITE-008 (`allowUnlisted=false` for file extensions) is audit-only: with no list of allowed extensions it blocks every file (HTTP 404.7), so add the site's extensions and set it manually.
- Модулните правила за IIS, Exchange и SQL Server (`AppliesTo = Role:<X>`) се изпълняват, когато ролята е открита. IIS Apply записва ASP.NET (`system.web`) настройките в основния .NET `web.config`, а останалите в `applicationHost.config` или в `web.config` на сайта; преди това копира всички тези файлове в архивната папка и `Rollback` ги възстановява точно (изтрива създадените от Apply `web.config` файлове). IIS-SITE-008 (`allowUnlisted=false` за разширенията) е само за одит: без списък с разрешени разширения блокира всички файлове (HTTP 404.7), затова добавете разширенията на сайта и го задайте ръчно.
- SQL Server settings that the service reads only at startup are reported as `PENDING_REBOOT` with the service to restart (for example `MSSQL$SQLEXPRESS`): the `InstanceReg` registry values (ForceEncryption, HideInstance, AuditLevel, LoginMode) after Apply, and static `sp_configure` options (such as `remote access`) whose configured value is set but not yet in use, also in Audit. An option that is compliant in use but configured to a non-compliant value (for example after Rollback, before the restart) is DIFF. Current then shows `<in use> -> <configured>`, for example `0 -> 1`. Restart that service, then audit again. Rollback checks the restored configured values and warns which services to restart.
- Настройките на SQL Server, които услугата чете само при стартиране, се показват като `ИЗИСКВА_РЕСТАРТ` с услугата за рестарт (например `MSSQL$SQLEXPRESS`): стойностите в регистъра `InstanceReg` (ForceEncryption, HideInstance, AuditLevel, LoginMode) след Apply и статичните опции на `sp_configure` (като `remote access`), чиято зададена стойност още не е в сила, включително при одит. Опция, която е съответстваща в момента, но е зададена на несъответстваща стойност (например след `Rollback`, преди рестарта), е `РАЗЛИКА`. Тогава текущата стойност се показва като `<в сила> -> <зададена>`, например `0 -> 1`. Рестартирайте услугата и пуснете одита отново. `Rollback` проверява възстановените зададени стойности и предупреждава кои услуги да се рестартират.
- MySQL Apply writes only what the installed server accepts at startup: it reads the version and edition from the service's `mysqld.exe` and skips, with the reason, options removed in 8.4 (`ssl_fips_mode`, `default_authentication_plugin`), MySQL Enterprise Audit options on Community (`audit_log*`) and the encryption options when no keyring is configured. Every other change is first checked with `mysqld --validate-config` and skipped if rejected. `my.ini` keeps its encoding and line endings, written changes show `PENDING_REBOOT` with the service to restart (for example `MySQL84`), and Rollback warns to restart it too.
- MySQL Apply записва само това, което инсталираният сървър приема при стартиране: чете версията и изданието от `mysqld.exe` на услугата и пропуска, с причина, опциите, премахнати в 8.4 (`ssl_fips_mode`, `default_authentication_plugin`), опциите на MySQL Enterprise Audit в Community (`audit_log*`) и опциите за криптиране, когато няма настроен keyring. Всяка друга промяна първо се проверява с `mysqld --validate-config` и се пропуска, ако бъде отхвърлена. `my.ini` запазва кодировката и края на редовете си, записаните промени се показват като `ИЗИСКВА_РЕСТАРТ` с услугата за рестарт (например `MySQL84`), а `Rollback` също предупреждава за рестарт.
- `LocalAccount`: Guest disabled (`WN25-SO-000010`), Administrator and Guest renamed (`WN25-SO-000030`/`-000040`, audit-only: Apply needs an explicit new name in the CSV instead of `NotDefault`), no enabled local account unused for over 35 days (`WN25-00-000190`, audit-only). Apply never disables or renames the account running the script or the last enabled local administrator.
- `LocalAccount`: деактивиран Guest (`WN25-SO-000010`), преименувани Administrator и Guest (`WN25-SO-000030`/`-000040`, само одит: за Apply задайте конкретно ново име в CSV вместо `NotDefault`), няма активен локален акаунт, неизползван над 35 дни (`WN25-00-000190`, само одит). Apply никога не деактивира и не преименува акаунта, с който работи скриптът, нито последния активен локален администратор.

- Update the STIG with `..\Common\Convert-StigToCsv.ps1` and `..\Common\Convert-StigPolicyToCsv.ps1` (see the Windows 11 README).
- Other Domain Controller specifics (LDAP server signing, Kerberos policy) are in the needs-review lists.
- Works on Server 2022 for the shared rules, but its STIG has different V-IDs; generate its own CSV with the converter.
- Test on a non-production server first.

## Overlay Baselines (`-Baseline`) / Наслагващи се набори
- Use `-Baseline Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS` (or `Auto` / `None`) to include OS-independent STIG sets from `..\Baselines\`. On Servers where Defender, browsers, Office, or IIS are absent (or Defender is in passive mode), each inapplicable baseline reports a single `NOT_APPLICABLE` row (and is re-checked during `-ApplyPlan`). Changes to browser/Office baselines take effect after restarting the application. Per-user (`HKCU\*`) rules (such as `M365Apps`) audit loaded user profiles and update both loaded profiles and `Default User` (`NTUSER.DAT`) during `Apply`/`Rollback`. Explicit `-Baseline` overrides `-Profile` (`Basic` = `Firewall`, `Recommended` = `Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS` with ASR `Audit`, `Maximum` = all seven with ASR `Block`). Stricter current ASR states are never downgraded (`Block(1) > Warn(6) > Audit(2) > Off(0)`). When the `Defender` baseline is active, overlapping modular ASR rows (`MOD-ASR-*`) are skipped in `-Review`/`-ApplyPlan`. High-risk Firewall rules (`EnableFirewall=1`, `DefaultInboundAction=1`, `*LocalPolicyMerge=0`) are skipped during `Apply` when an active RDP/WinRM session is detected. `-ApplyPlan -WhatIf` without Administrator is allowed only for Registry-only plans.
- Използвайте `-Baseline Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS` (или `Auto` / `None`) за включване на общите STIG набори от `..\Baselines\`. На сървъри без Defender, браузъри, Office или IIS (или с Defender в пасивен режим) всеки неприложим набор се отчита с един ред `НЕПРИЛОЖИМО` (и се проверява отново при `-ApplyPlan`). Промените за браузърите/Office важат след рестарт на приложението. Per-user (`HKCU\*`) правилата (като `M365Apps`) проверяват заредените профили и обновяват заредените профили + `Default User` (`NTUSER.DAT`) при `Apply`/`Rollback`. Изричен `-Baseline` има предимство пред `-Profile`. По-строгото текущо ASR състояние никога не се понижава (`Block(1) > Warn(6) > Audit(2) > Off(0)`). При активен набор `Defender` припокриващите се модулни ASR редове (`MOD-ASR-*`) се пропускат в `-Review`/`-ApplyPlan`. High-risk правилата на Firewall (`EnableFirewall=1`, `DefaultInboundAction=1`, `*LocalPolicyMerge=0`) се пропускат при `Apply` при активна RDP/WinRM сесия. `-ApplyPlan -WhatIf` без администратор е позволен само за планове с единствено регистрови елементи.

## Reports & STIG Viewer (`.cklb`) / Отчети
- Add `-ReportDir .\reports` (and optional `-ReportFormat Html,Json,Cklb`) to any Audit or `-Review` run to export bilingual HTML/JSON compliance reports and a STIG Viewer v3 `.cklb` checklist. Merge reports from multiple servers with `..\Common\Export-HardeningReport.ps1 -MergeReports '.\reports\*\hardening-report.json' -OutDir .\rollup`.
- Добавете `-ReportDir .\reports` (и по избор `-ReportFormat Html,Json,Cklb`) към одит или `-Review`, за да генерирате двуезичен HTML/JSON отчет и STIG Viewer v3 `.cklb` файл. Обединяване за много сървъри: `..\Common\Export-HardeningReport.ps1 -MergeReports '.\reports\*\hardening-report.json' -OutDir .\rollup -Language bg`.

## Exceptions / Waivers (`exceptions.csv`, `-ExceptionFile`) / Изключения
- Place `exceptions.csv` in this folder (next to `custom-settings.csv`) or pass `-ExceptionFile <path>` to record approved rule waivers. Format (UTF-8 CSV, see `..\Common\Templates\exceptions.example.csv`): `Id,Reason,Expires` where `Id` matches a rule's `Id` or `StigId` (case-insensitive) and `Expires` is `yyyy-MM-dd` (active through the end of that day). While active, non-compliant rules are reported as `EXCEPTION` (`ИЗКЛЮЧЕНИЕ`) and left untouched by `Apply`, `-Review`, and `-ApplyPlan`; expired waivers warn and resume normal checking automatically. In STIG Viewer `.cklb`, waived rules are exported as `open` (accepted risk, not compliance) with the reason and expiry date in comments. `-ExportGpo` and `-ExportIntune` leave actively waived rules out (a GPO or Intune profile would enforce them) and list them in `waived-rules.csv`; export again after a waiver expires.
- Поставете `exceptions.csv` в тази папка (до `custom-settings.csv`) или подайте `-ExceptionFile <път>`, за да запишете одобрени изключения. Формат (UTF-8 CSV, вижте `..\Common\Templates\exceptions.example.csv`): `Id,Reason,Expires`, където `Id` съвпада с `Id` или `StigId` на правилото (без значение от регистъра), а `Expires` е `yyyy-MM-dd` (активно до края на деня). Докато изключението е активно, несъответстващите правила се отчитат като `ИЗКЛЮЧЕНИЕ` (`EXCEPTION`) и не се променят от `Apply`, `-Review` и `-ApplyPlan`; след изтичане се извежда предупреждение и проверката се възобновява автоматично. В STIG Viewer `.cklb` изключенията се записват като `open` (приет риск) с причината и датата в коментарите. `-ExportGpo` и `-ExportIntune` не включват правила с активно изключение (GPO или Intune профил би ги наложил) и ги изброяват в `waived-rules.csv`; експортирайте отново след изтичането на изключението.
