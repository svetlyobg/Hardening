# Remote, Intune and GPO

> **БГ:** Как да проверите или закалите много компютри наведнъж през WinRM и как да изнесете правилата като Intune профил, Intune Remediations / Azure Arc скриптове или GPO пакет.

## Many machines over WinRM

`Microsoft/Common/Invoke-Hardening.ps1` runs the same wrapper on several hosts in parallel:

```powershell
.\Microsoft\Common\Invoke-Hardening.ps1 -ComputerName SRV01,SRV02 -Profile Recommended -ReportDir .\fleet-reports
.\Microsoft\Common\Invoke-Hardening.ps1 -Session $sessions -Baseline Auto -Mode Audit -ReportDir .\fleet-reports -Language bg
```

- `-ComputerName` or `-Session` (existing `PSSession` objects), `-ThrottleLimit` (default 8).
- Each target detects its own OS, so a mix of Windows 11 and Server 2016–2025 is fine.
- The script copies the read-only rule data to the target (never this machine's own backups or reports), runs there with `ExecutionPolicy Bypass` for that process only, then removes the temporary files.
- **Backups stay on each target**, in `C:\ProgramData\Hardening\Backups` (Administrators and SYSTEM only). The results print each path. Roll back one machine at a time:

  ```powershell
  .\Microsoft\Common\Invoke-Hardening.ps1 -ComputerName SRV01 -Mode Rollback -BackupFile C:\ProgramData\Hardening\Backups\backup-20261215-120000.json
  .\Microsoft\Common\Invoke-Hardening.ps1 -ComputerName SRV01 -Modular -Mode Rollback -BackupDir C:\ProgramData\Hardening\Backups\modular-backup-20261215-120000
  ```
- Per-host reports plus a rollup (`rollup-report.html` / `.json`) are written locally under `-ReportDir`.
- `-Mode Audit|Apply|Rollback`, `-WhatIf`, `-Profile`, `-Baseline`, `-Severity`, `-Policy`, `-Modular`, `-RuleType` and `-Language` are passed through. `-Review`, `-ApplyPlan`, `-ExportGpo` and `-ExportIntune` run only locally.

Requirements: WinRM enabled on the targets, an account that is Administrator there, and the targets in the same domain or listed in `TrustedHosts`. In a workgroup, a local account other than the built-in Administrator also needs `LocalAccountTokenFilterPolicy = 1` on the target (set it back afterwards).

> High-risk Firewall changes are skipped while a WinRM connection is active (lockout guard). Apply those from the console or with Intune / GPO. See [Profiles and Risk Levels](Profiles-and-Risk-Levels#lockout-guards).

## Intune and Azure Arc (`-ExportIntune`)

```powershell
cd "Microsoft\Windows 11"
.\Run-Hardening.ps1 -Profile Recommended -ExportIntune
.\Run-Hardening.ps1 -Profile Recommended -ExportIntune -ExportDir C:\Exports\intune
```

Output in `Microsoft/Common/intune-export-<timestamp>/` (git-ignored):

| File | Use |
|---|---|
| `intune-custom-profile.json` | Microsoft Graph body for a **custom OMA-URI configuration profile** (`./Device/Vendor/MSFT/Policy/Config/...`). All ASR rules are combined into one `AttackSurfaceReductionRules` setting. |
| `oma-uri-settings.csv` | the same mappings as a table, for review or manual entry in the Intune portal |
| `unmapped-rules.csv` | registry rules with no built-in Policy CSP path, with the reason |
| `Detect-Hardening.ps1` | detection script for **Intune Remediations** (Proactive Remediations) or **Azure Arc Run Command** |
| `Remediate-Hardening.ps1` | the matching remediation script; it covers all exported rules, including the unmapped ones |

Severity and ASR mode follow the profile (or `-Severity`, `-Baseline`). Test the profile on a pilot group before you assign it widely.

## Group Policy (`-ExportGpo`)

```powershell
.\Run-Hardening.ps1 -Profile Recommended -ExportGpo Combined     # one package
.\Run-Hardening.ps1 -Profile Recommended -ExportGpo PerRule      # one folder per rule
```

Output in `Microsoft/Common/gpo-export-<timestamp>/` (git-ignored): `lgpo-registry.txt`, `GptTmpl.inf`, `audit.csv` and `README-IMPORT.txt` with the import steps:

1. Local Group Policy (Pro / Enterprise / standalone server, needs Microsoft `LGPO.exe`):
   ```bat
   LGPO.exe /t lgpo-registry.txt
   LGPO.exe /s GptTmpl.inf
   LGPO.exe /a audit.csv
   ```
2. Domain: convert to `registry.pol` with `LGPO.exe /r lgpo-registry.txt /w registry.pol`, create a GPO in GPMC and place `registry.pol`, `GptTmpl.inf` and `audit.csv` in it (or a GPO backup).

`PerRule` is useful when you want to roll out or test rules one at a time.

> Domain-joined machines: a local `Apply` can be overwritten by domain Group Policy at the next `gpupdate`, and the tool warns about this. Hybrid-joined machines (AD + Entra ID) get a warning that GPO and Intune policies may conflict. On managed machines, deploying through GPO or Intune is usually the better route.
