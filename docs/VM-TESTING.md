# Live VM Apply / Rollback verification

This is the checklist for issue #4. Unit tests and CI never change a system, so every
`Apply` and `Rollback` path still has to be proven once on real Windows. Run these
checks **only on disposable test VMs**. Never run them on your dev machine or on production.

The tool is [`tests/vm/Invoke-VmRoundTrip.ps1`](../tests/vm/Invoke-VmRoundTrip.ps1). For each
engine (`Registry`, `Policy`, `Modular`) it runs the OS `Run-Hardening.ps1` wrapper five times:

| Step | Mode | Report folder |
|---|---|---|
| 1 | Audit (original state) | `<Engine>\1-before` |
| 2 | Apply | `<Engine>\2-apply` |
| 3 | Audit | `<Engine>\3-after-apply` |
| 4 | Rollback with the backup that step 2 created | - |
| 5 | Audit | `<Engine>\4-after-rollback` |

It then compares step 1 with step 5 row by row (`State` and the current value) and writes
`roundtrip-summary.md`, `roundtrip-summary.json` and `transcript.txt` to
`Microsoft\Common\vm-roundtrip-<timestamp>\` (git-ignored).

| Verdict | Meaning |
|---|---|
| **PASS** | Apply and Rollback ran, and every row after Rollback equals the original row. |
| **WARN** | The round trip is exact, but Apply left `FAILED` rows, or there was nothing to change. |
| **FAIL** | Apply or Rollback threw, Apply changed settings without a backup, or a row differs after Rollback. |

The script refuses to run when it is not elevated or the host is not virtual. Use
`-AllowPhysicalHost` only for a throw-away physical test box. `-WhatIf` runs only the
read-only "before" Audit, so you can check the setup anywhere first.

## Before every run

1. Take a **VM checkpoint / snapshot**. That is your real safety net. The tool's own backups are
   what's being tested.
2. Copy or clone the repo to the VM and note the commit (`git rev-parse --short HEAD`).
3. Open **PowerShell as Administrator** in the repo root:
   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process -Force
   .\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry -WhatIf      # setup check, read-only
   ```
4. Run the matrix row's command below. Use the console, not RDP/WinRM, for Firewall-related
   rows: High-risk Firewall changes are skipped on purpose while a remote session is active.
   A Hyper-V **Enhanced Session** is an RDP session too: switch the VM window to Basic Session
   (**View** → untick **Enhanced Session**). `qwinsta` must show `>console` as the active session.
5. Attach `roundtrip-summary.md` to issue #4 and tick the row. On FAIL, also attach the
   `<Engine>\*\hardening-report.json` files and `transcript.txt`, then revert the VM checkpoint.

`-IgnoreId <Id,...>` excludes rows whose values change by themselves (for example a service
that Windows restarts). Write down every ignored Id and the reason in the issue.

Known rows that change by themselves:
- `V-213431` (Defender `DisableAutoExclusions`): on Windows 11 the value was written and verified
  by Apply, then gone in the next Audit, and later present again without any Apply. Defender
  (Tamper Protection) manages its own policy values. Rollback was still exact.

## Test matrix

### 1. Windows 11 (Basic / Recommended, System Restore, HKCU M365Apps)

VM: Windows 11 Pro, Microsoft 365 Apps installed, a second local user who has signed in once
(`net user testuser <password> /add`, sign in, sign out), and System Restore turned on
(`Enable-ComputerRestore -Drive "C:\"`; it is often off on VMs, and the restore point check then fails).

```powershell
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry -Profile Basic
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Policy,Modular -Profile Recommended -Language bg
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry -Baseline M365Apps
```

Also check by hand:
- [ ] A restore point "Hardening ..." exists after the first Apply (`Get-ComputerRestorePoint`).
- [ ] M365Apps HKCU rows: Apply wrote both the signed-in user's hive and `C:\Users\Default\NTUSER.DAT`.
      After the run, `reg query HKU` shows no leftover `Hardening_DefaultUser_*` hive.
- [ ] Rollback for a user who signed out after Apply (offline-profile hive branch). Apply only
      writes the hives of users who are signed in, and the round-trip script runs Rollback seconds
      after Apply, so this check is manual. From the checkpoint:
      1. As the first user: Start → user icon → **Switch user** → sign in as the second user, then
         switch back. Leave the second user signed in.
      2. In `Microsoft\Windows 11`, as Administrator:
         `.\Run-Hardening.ps1 -Mode Apply -Baseline M365Apps -SkipRestorePoint`
         The new `backup-*.json` must contain `UserProfile` entries for **both** user SIDs.
      3. Sign the second user out (Task Manager → **Users** → right-click → **Sign out**).
      4. `.\Run-Hardening.ps1 -Mode Rollback -BackupFile ..\Common\backup-<timestamp>.json`
         It must end with `Verified <N> values: all match the backup.` (not `Rollback INCOMPLETE`;
         Registry Rollback reads every value back, offline profiles included), and `reg query HKU` must show no leftover
         `Hardening_*` hive.

### 2. Windows Server 2025 (OS + Policy + Modular)

VM: Windows Server 2025, Desktop Experience, workgroup. Repeat once as a domain member if possible.

```powershell
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Policy,Modular
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Policy,Modular -Profile Maximum
```

- [ ] `Policy` Rollback did not throw `Rollback INCOMPLETE` (it re-reads `auditpol` and `secedit`).
- [ ] `-Profile Maximum` includes `Right` and `LocalAccount`: you can still sign in as the test
      admin afterwards, and the last enabled local administrator was not disabled.
      With the built-in Administrator as the only admin, Apply reports `MOD-ACC-002` as `SKIPPED`
      (current user) and `MOD-ACC-003` as `SKIPPED` (`NotDefault` needs an explicit name).
      The account running the round trip is itself an enabled admin, so the self-lockout guard fires
      first; the last-admin guard is covered by the unit tests (`ModularProviders.Tests.ps1`).
- [ ] Optional: repeat on Server 2016 / 2019 / 2022 (the OS is detected automatically).

### 3. IIS 10.0 Server & Site provider

VM: Windows Server with the Web Server (IIS) role, Default Web Site plus one extra site and app pool.

```powershell
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Modular -Baseline IIS
```

- [ ] Before step 2, note the backup list: `& $env:windir\system32\inetsrv\appcmd.exe list backup`.
      After Apply there is exactly one new backup (or the fallback `applicationHost.config` copy).
- [ ] Sites still start and answer after Rollback (`Get-IISSite`, `Invoke-WebRequest http://localhost/`).
      The round trip hashes `applicationHost.config`, the .NET root `web.config` files and each site's
      `web.config` before Apply and after Rollback: any file not restored exactly is listed and fails the engine.
- [ ] The modular IIS rows are evaluated (`OK`/`DIFF`), not `NOT_APPLICABLE`: if they are, the role
      detection or the `Role:IIS` tag is broken and nothing was tested.

### 4. Exchange Server 2019 / SE

VM: lab Exchange Mailbox server (and an Edge server if available). Run it from the Exchange host itself.

```powershell
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Registry,Modular -Baseline Exchange
```

- [ ] The Exchange snap-in loaded (no `ExchangeShellUnavailable` rows in `1-before`).
- [ ] IMAP4 / POP3 services are back to their original start type after Rollback.

### 5. SQL Server and MySQL

VM: SQL Server 2022 (one default + one named instance, plus SQL Express if possible) and
MySQL 8.0 on Windows.

```powershell
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Modular -Baseline SqlServer
.\tests\vm\Invoke-VmRoundTrip.ps1 -Engine Modular -Baseline MySQL
```

- [ ] SQL: `sp_configure` values and `show advanced options` match the original on every instance.
- [ ] MySQL: `my.ini` is identical to the original after Rollback (the round-trip script compares
      its SHA-256 and reports any change as FAIL), and the service restarts cleanly.
- [ ] MySQL: after a separate `-Modular -Baseline MySQL -Mode Apply`, the written rows are
      `PENDING_REBOOT` naming the service, and `Restart-Service <service>` succeeds (the round trip
      itself never restarts MySQL). Then Rollback, restart, and check the hash again.

### 6. Remote parallel execution via WinRM

Two or more VMs in the same domain (or `TrustedHosts` set up), WinRM enabled. Run from a
management VM:

```powershell
cd Microsoft\Common
.\Invoke-Hardening.ps1 -ComputerName VM1,VM2 -Mode Audit -Profile Recommended -ReportDir .\fleet-before
.\Invoke-Hardening.ps1 -ComputerName VM1,VM2 -Mode Apply -Profile Recommended -ReportDir .\fleet-apply
```

- [ ] Both hosts ran in parallel. The per-host reports and the combined rollup report were written locally.
- [ ] Apply changed both hosts (the `fleet-apply` reports say `Mode: Apply`, compliance went up).
- [ ] The temporary staging folder (`%TEMP%\HardeningRemote_*`) was removed on each target, and the
      backups are in `C:\ProgramData\Hardening\Backups` (Administrators and SYSTEM only).
- [ ] Roll back each target with the backup path shown in the Apply output, then repeat the Audit.
      It must match `fleet-before`:
      ```powershell
      .\Invoke-Hardening.ps1 -ComputerName VM1 -Mode Rollback -BackupFile C:\ProgramData\Hardening\Backups\backup-<timestamp>.json
      .\Invoke-Hardening.ps1 -ComputerName VM1,VM2 -Mode Audit -Profile Recommended -ReportDir .\fleet-after
      ```
- [ ] A Windows client target with the default `Restricted` execution policy also runs (the remote
      process uses `Bypass` for itself only).

### 7. Rollback restores the exact original state

This row is covered by every run above. It is ticked when all rows 1–6 have **PASS** (or WARN
with every FAILED row explained) and no differences remain after Rollback.

## Reporting template (paste into issue #4)

```text
VM:        <OS, build, edition> on <Hyper-V / VMware / ...>
Commit:    <short sha>
Command:   <exact command>
Verdict:   PASS | WARN | FAIL
Notes:     <ignored Ids and why, manual checks, anything unexpected>
```
