# Folder Structure

> **БГ:** Какво има във всяка папка на хранилището: OS папките с `Run-Hardening.ps1`, общите енджини в `Microsoft/Common/`, допълнителните набори в `Microsoft/Baselines/` и тестовете.

```text
Hardening/
├── .github/workflows/                      GitHub Actions: CI (PSScriptAnalyzer + Pester 5) and releases
├── docs/                                   screenshots, VM-TESTING.md (VM checklist), wiki/ (source of this wiki)
├── files/                                  official DISA STIG / SCAP archives (U_*_VxRy_*.zip), STIG Viewer, LGPO, CIS-CAT
├── Microsoft/
│   ├── Baselines/                          overlay baselines, shared by every OS (baseline.psd1 + CSVs)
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
│   ├── Common/                             shared engines, providers, converters, reporting & export
│   │   ├── Providers/                      modular providers (Defender, Exchange, Feature, Firewall, IIS, LocalAccount,
│   │   │                                   MySQL, Script, SecurityState, Service, SqlServer)
│   │   ├── Templates/                      report-template.docx (Word assessment report with {{fields}}) + README
│   │   ├── Convert-StigPolicyToCsv.ps1     STIG XML -> audit / account / user-rights CSV
│   │   ├── Convert-StigToCsv.ps1           STIG XML -> registry rules CSV
│   │   ├── Export-HardeningGpo.ps1         GPO artifact export (Combined / PerRule)
│   │   ├── Export-HardeningIntune.ps1      Intune OMA-URI JSON & Proactive Remediation scripts
│   │   ├── Export-HardeningReport.ps1      HTML / JSON / STIG Viewer .cklb & multi-machine rollup
│   │   ├── Get-HardeningProfile.ps1        profile / baseline loader & applicability checks
│   │   ├── Get-StigUpdates.ps1             cyber.mil STIG catalog version checker
│   │   ├── Get-SystemEnvironment.ps1       OS, domain / Entra join, virtualization, roles & app detection
│   │   ├── Invoke-Hardening.ps1            unified entry point (auto OS detection + WinRM remote execution)
│   │   ├── Invoke-ModularHardening.ps1     modular provider engine: Audit | Apply | Rollback
│   │   ├── Invoke-PolicyHardening.ps1      audit, account policy & user rights (auditpol + secedit)
│   │   ├── Invoke-RegistryHardening.ps1    registry rules (HKLM / HKCU): Audit | Apply | Rollback
│   │   ├── Invoke-ReviewAndPlan.ps1        unified -Review, -SavePlan, -ApplyPlan workflow
│   │   └── profiles.psd1                   Basic / Recommended / Maximum profiles & risk rules
│   ├── EntraID/                            standalone read-only Microsoft Entra ID V1R2 STIG tenant audit
│   │   ├── entra-stig-rules.csv            official DISA Entra ID V1R2 rule catalog
│   │   └── Invoke-EntraAudit.ps1           tenant audit via Microsoft Graph (supports -ReportDir)
│   ├── MS Office/                          legacy Office scripts (kept unchanged)
│   ├── Windows 10/                         Windows 10 V3R6 (+ legacy per-finding V-xxxxx scripts)
│   ├── Windows 11/                         Windows 11 V2R11
│   │   ├── custom-settings.csv             extra registry rules not in the STIG (hand-edited)
│   │   ├── modular-settings.csv            modular provider rules (services, features, Defender, security state)
│   │   ├── policy-needs-review.csv         policy rules that are not automated, with the reason
│   │   ├── policy-settings.csv             audit / account / user-right rules from the STIG
│   │   ├── README.md
│   │   ├── Run-Hardening.ps1               main entry point for this OS
│   │   ├── stig-needs-review.csv           registry rules that are not automated, with the reason
│   │   └── stig-settings.csv               registry rules from the STIG (V-ID, severity, path, value)
│   ├── Windows Defender Antivirus/         legacy Defender scripts (kept unchanged)
│   ├── Windows Server 2016/                Server 2016 V2R10 (adds -Role Member|DC)
│   ├── Windows Server 2019/                Server 2019 V3R9 (adds -Role Member|DC)
│   ├── Windows Server 2022/                Server 2022 V2R11 (adds -Role Member|DC)
│   └── Windows Server 2025/                Server 2025 V1R4 (adds -Role Member|DC)
└── tests/                                  read-only Pester 5 tests (15 files) + vm/ live round-trip script
```

Every OS folder has the same layout as `Windows 11/`. `stig-*.csv` and `policy-*.csv` are **generated** from the official STIG XML: never edit them by hand, see [Contributing and Adding Baselines](Contributing-and-Adding-Baselines#updating-to-a-newer-stig). `custom-settings.csv` and `modular-settings.csv` are hand-written and may be edited.

## Files the tool creates

All of these are written to `Microsoft/Common/`, and git ignores them. They hold settings of one specific machine: do not publish them.

| Path | Written by | Used for |
|---|---|---|
| `backup-<timestamp>.json` | Registry `Apply` | `-Mode Rollback -BackupFile` |
| `policy-backup-<timestamp>/` | `-Policy -Mode Apply` | `-Policy -Mode Rollback -BackupDir` |
| `modular-backup-<timestamp>/` | `-Modular -Mode Apply` | `-Modular -Mode Rollback -BackupDir` |
| `stig-updates/` | `Get-StigUpdates.ps1` | catalog reports, previous-run baseline, `downloads/` |

Reports go to the folder you pass to `-ReportDir`, and GPO / Intune exports to `-ExportDir` (see [Parameters](Parameters)).
