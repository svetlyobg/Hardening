# Troubleshooting and Rollback

> **БГ:** Как да върнете промените (Rollback) и как да решите най-честите проблеми.

## Undo changes (Rollback)

Every `Apply` writes a backup **before** it changes anything and prints the exact `Rollback` command at the end. Run it in an **Administrator** PowerShell window from the OS folder (for example `Microsoft\Windows 11`).

| Engine | Backup | Rollback command |
|---|---|---|
| Registry | `Microsoft/Common/backup-<timestamp>.json` | `.\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-YYYYMMDD-HHMMSS.json` (or `-Mode Rollback -Latest`) |
| Policy | `Microsoft/Common/policy-backup-<timestamp>/` | `.\Run-Hardening.ps1 -Policy -Mode Rollback -BackupDir ..\Common\policy-backup-YYYYMMDD-HHMMSS` (or `-Policy -Mode Rollback -Latest`) |
| Modular | `Microsoft/Common/modular-backup-<timestamp>/` | `.\Run-Hardening.ps1 -Modular -Mode Rollback -BackupDir ..\Common\modular-backup-YYYYMMDD-HHMMSS` (or `-Modular -Mode Rollback -Latest`) |

### Managing backups (`-ListBackups`, `-Latest`, retention cleanup)

```powershell
.\Run-Hardening.ps1 -ListBackups                         # list backups for all engines (no elevation needed)
.\Run-Hardening.ps1 -Policy -ListBackups                 # filter by engine (-Policy or -Modular)
.\Run-Hardening.ps1 -Mode Rollback -Latest -WhatIf       # preview restoring the newest valid registry backup
.\Run-Hardening.ps1 -RemoveBackupsOlderThan 30 -WhatIf   # preview deleting backups older than 30 days
```

- **Integrity check before every Rollback:** whether you use `-Latest` or an explicit `-BackupFile` / `-BackupDir`, the wrapper validates the backup structure (valid JSON, required fields, `audit.csv` + `secpol.inf`, `manifest.json` + known providers + config-file snapshots, and no leftover `.tmp` files) before touching the system. If anything is wrong, Rollback stops with the list of problems and changes nothing.
- **Retention safety:** `-RemoveBackupsOlderThan <days>` goes through `-WhatIf` / `-Confirm` and **always keeps the newest backup for each engine**, even if every backup is older than the retention window. Use `-BackupRoot <path>` to point at a custom backup directory.

- Add `-WhatIf` to see what Rollback would restore.
- Registry Rollback restores the original value **and type**, and deletes values that did not exist before. `HKCU` rules are restored in each user profile, including offline profiles and the Default User.
- Every engine reads every restored setting back afterwards and stops with `Rollback INCOMPLETE` / `Rollback е НЕПЪЛЕН` (listing each value that does not match) if anything differs from the backup. Registry Rollback checks user profiles before it unloads their hives, and on success prints how many values it verified.
- IIS: before its first change, a modular `Apply` copies every IIS config file it can write (`applicationHost.config`, the .NET root `web.config` and each site's `web.config`) to `<backup>\iis-config\`. Rollback puts those files back exactly and deletes site `web.config` files that `Apply` created.
- SQL Server: Rollback checks the restored *configured* values (a static `sp_configure` option such as `remote access` keeps its old `value_in_use` until the service restarts) and prints a warning naming each SQL Server service to restart (for example `MSSQL$SQLEXPRESS`), also for the `InstanceReg` registry values. Until that restart, an Audit shows such an option as `DIFF` with Current `<in use> -> <configured>` (for example `0 -> 1`).
- MySQL: Rollback writes the previous values back into `my.ini` (same encoding and line endings, so the file is byte-identical after a full round trip) and warns to restart the MySQL service (for example `MySQL84`); mysqld reads `my.ini` only at startup.
- A `-Review` or `-ApplyPlan` run may use several engines: it prints one summary with every backup and command.
- Remote runs (`-ComputerName`) keep backups **on each target** in `C:\ProgramData\Hardening\Backups`: roll back one target at a time with `-ComputerName <host> -Mode Rollback -BackupFile <path>` (or `-Policy` / `-Modular` with `-BackupDir`), or `-ComputerName <host> -Mode Rollback -Latest` to restore the newest valid backup from `C:\ProgramData\Hardening\Backups` on that target.
- Last resort: **Windows System Restore** (client Windows creates one restore point per run unless `-SkipRestorePoint`) or your **VM checkpoint** (recommended on Windows Server).

Backups contain machine-specific settings and are git-ignored: keep them until you are sure, and do not publish them.

## Common problems

| Symptom | Cause and fix |
|---|---|
| `...cannot be loaded because running scripts is disabled` | Run `Set-ExecutionPolicy Bypass -Scope Process`, or start with `powershell -NoProfile -ExecutionPolicy Bypass -File ...`. |
| `-Policy` fails even in Audit | `auditpol` and `secedit` need elevation: open PowerShell as Administrator. |
| Many rows show `NEEDS_ADMIN` | Modular checks such as BitLocker, TPM or Credential Guard need elevation. Run as Administrator. |
| A baseline shows one `NOT_APPLICABLE` row | The product is not installed (or Defender is not the active antivirus). This is expected. |
| `PENDING_REBOOT` after Apply | A Windows feature changed and needs a reboot, or a SQL Server or MySQL setting is set but only takes effect after restarting the service named in Reason (for example `MSSQL$SQLEXPRESS` or `MySQL84`). Restart it and audit again. |
| MySQL rows `SKIPPED` | The installed server would not start with that option: removed in MySQL 8.4 (`ssl_fips_mode`, `default_authentication_plugin`), MySQL Enterprise Audit only (`audit_log*`), encryption with no keyring configured, or rejected by `mysqld --validate-config` (the Reason quotes its error). Audit still reports these rows as `DIFF`. |
| Firewall rows `SKIPPED` | You are connected over RDP or WinRM. Apply Firewall rules from the console, or use GPO / Intune. |
| IIS-SITE-008 `SKIPPED` | Audit-only on purpose: blocking unlisted file extensions with no allow list makes every page return HTTP 404.7. Add the site's extensions under `requestFiltering/fileExtensions` in IIS Manager, then set `allowUnlisted` to `false` by hand. |
| ASR rows `SKIPPED` | The `Defender` baseline already manages that ASR rule, so the modular duplicate is skipped. |
| `-ApplyPlan` refuses the plan | The plan was made on another computer, for another OS or with an older schema. Run `-Review -SavePlan` again on this machine. |
| `-ApplyPlan` skips rows | The rule or the live value changed after the review. Review again. |
| Browser / Office setting not active | Restart the browser or Office app after `Apply`. |
| Setting reverts after a while | Domain Group Policy or Intune overwrites local changes. Deploy with [GPO or Intune](Remote-Intune-and-GPO) instead. |
| Entra audit: `Microsoft.Graph.Authentication module is not installed` | `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser` |
| Garbled Bulgarian text | Use a UTF-8 capable console (Windows Terminal) or PowerShell 7. |

## What can break after hardening

STIG settings are strict. The most common side effects:

- **Old NAS devices or SMB shares stop working:** SMB signing and NTLMv2-only authentication.
- **Users get locked out:** account lockout after 3 failed logons, minimum password length 14.
- **Old software or scripts fail:** disabled legacy protocols (SCHANNEL), UAC, FIPS mode.
- **Office macros or add-ins are blocked:** M365Apps baseline.
- **Remote access is lost:** Firewall default inbound block (guarded during remote sessions), user rights (`Maximum` only).

Always run `Audit` first, use `-Review` to see the `Risk` column, and test `Apply` on a VM. The repository has a full VM round-trip check: [`docs/VM-TESTING.md`](https://github.com/svetlyobg/Hardening/blob/main/docs/VM-TESTING.md).

## Reporting a bug

Open an [issue](https://github.com/svetlyobg/Hardening/issues) with your Windows version (`winver`), PowerShell version (`$PSVersionTable.PSVersion`), the command you ran and the error. Remove computer names, user names and other private data from the output first.
