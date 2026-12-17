# Hardening Wiki

PowerShell tooling that **audits and hardens Windows against the DISA STIG**: Windows 10/11, Windows Server 2016–2025, 16 overlay baselines (Firewall, Defender, browsers, Office, IIS, Exchange, SQL Server, MySQL, ...) and a read-only Microsoft Entra ID tenant audit.

- **Safe by default:** every run is a read-only `Audit` unless you ask for `Apply`.
- **Backup first:** each engine writes a backup before it changes anything, and every change can be undone with `Rollback`.
- **Works on Windows Home:** only the registry, `auditpol` and `secedit` (no `gpedit`, no `LGPO`).
- **Windows PowerShell 5.1 and PowerShell 7+**, output in English or Bulgarian (`-Language bg`).

## Pages

| Page | What you find there |
|---|---|
| [Quick Start](Quick-Start) | Audit → Review → Rollback in three steps (EN / BG) |
| [Desktop GUI (WPF)](GUI) | bilingual WPF interface for Audit, Review, Apply, Rollback, Remote, and Compare/Merge |
| [Parameters](Parameters) | every `Run-Hardening.ps1` parameter, examples, what cannot be combined |
| [Folder Structure](Folder-Structure) | what is in each folder, where backups and reports go |
| [Supported Systems and Baselines](Supported-Systems-and-Baselines) | OS rule sets, the 16 overlay baselines, Entra ID |
| [Profiles and Risk Levels](Profiles-and-Risk-Levels) | `Basic` / `Recommended` / `Maximum`, `RiskRules`, plans, lockout guards |
| [Reporting and STIG Viewer](Reporting-and-STIG-Viewer) | HTML / JSON reports, `.cklb` checklists, `-MergeReports` |
| [Remote, Intune and GPO](Remote-Intune-and-GPO) | WinRM, Intune OMA-URI, Proactive Remediations, GPO export |
| [Troubleshooting and Rollback](Troubleshooting-and-Rollback) | undoing changes, common errors, status values |
| [Contributing and Adding Baselines](Contributing-and-Adding-Baselines) | updating a STIG, adding a baseline or provider, tests |

## Начало (БГ)

PowerShell инструменти за **одит и закаляване на Windows по DISA STIG**: Windows 10/11, Windows Server 2016–2025, 16 допълнителни набора (Firewall, Defender, браузъри, Office, IIS, Exchange, SQL Server, MySQL, ...) и одит само за четене на Microsoft Entra ID.

- По подразбиране всяко изпълнение е **само проверка** (`Audit`) и не променя нищо.
- Преди всяка промяна се прави **резервно копие**, а всичко може да се върне с `Rollback`.
- Работи и на **Windows Home** (само регистър, `auditpol` и `secedit`).
- Започнете от [Бърз старт](Quick-Start#бърз-старт-бг).

Source of these pages: [`docs/wiki/`](https://github.com/svetlyobg/Hardening/tree/main/docs/wiki) in the repository.
