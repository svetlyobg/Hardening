# Microsoft/Common/Providers/

Providers for the modular engine `../Invoke-ModularHardening.ps1`, discovered automatically from this folder: `Service`, `Feature`, `Firewall`, `Defender`, `SecurityState`, `IIS`, `Exchange`, `MySQL`, `SqlServer`, `LocalAccount`, `Script`.

## Provider contract

Each `<Type>.ps1` implements `Get-<Type>ProviderInfo`, `Get-<Type>State`, pure `Test-<Type>Compliant`, and, when `SupportsApply = $true`, `ConvertTo-<Type>BackupEntry`, `Set-<Type>State` and `Restore-<Type>State`. Rollback correctness is checked by `Test-RollbackEntryRestored` in the engine.

## Engine behaviour

- Apply writes each previous state atomically to `Common/modular-backup-<timestamp>/manifest.json` **before** changing it, then re-verifies. Rollback re-reads every restored entry and throws `Rollback INCOMPLETE` / `Rollback е НЕПЪЛЕН` on any mismatch.
- Non-elevated Audit reports rows that need elevation as `NEEDS_ADMIN` / `НУЖНИ_ПРАВА` instead of crashing. Per-row `try/catch` marks exceptions `FAILED` with a `Reason`, keeps written backups, and still prints the full table and summary.
- Rows can be limited with `AppliesTo` tags (for example `Role:IIS`; the `Role:` prefix is optional), checked by `Test-RuleApplicability`.

## Safety rules per provider

- `SecurityState` and `Script` are strictly audit-only (no `Set`).
- `LocalAccount` and `Script` are `OptInOnly` (off by default like policy `Right`; need `-RuleType` or `-Profile Maximum`). `Script` checks must be read-only and come only from trusted CSVs. `LocalAccount` never disables or renames the current user or the last enabled member of local Administrators (`S-1-5-32-544`).
- `Firewall` reads the effective state from `ActiveStore`, writes to the local store, reports GPO overrides, and skips inbound-blocking changes while the current session, other RDP sessions or established WinRM connections are active (fail-safe when unsure). `Test-RemoteSessionActive` is reused by the registry engine for High-risk Firewall registry rules.
- `Feature` reports `EnablePending` / `DisablePending` / `RestartNeeded` as `PENDING_REBOOT` / `ИЗИСКВА_РЕСТАРТ`.
- `Service` normalizes `AutomaticDelayedStart` to `Automatic` for PowerShell 5.1 `Set-Service`.
- `Defender`: ASR rows (`MOD-ASR-*`) are skipped when the `Defender` baseline manages the same GUID (`Get-BaselineManagedAsrGuid` / `Test-ModularAsrManagedByBaseline`).
- `IIS`: targets `Server:<section>`, `Site:*:<section>`, `Site:*:Limits`, `AppPool:*`, audit-only `SamplePaths`, `PathAcl:<path>` and `requestFiltering` `fileExtensions.allowUnlisted` (`Get-IisAuditOnlyReason`: with no allow list it blocks every file, HTTP 404.7); operators `eq`, `ne`, `contains`, `le`, `ge`, `le_nz` (numbers and `TimeSpan`), `absent`, `no_nonadmin_write`. Config path via `Resolve-IisConfigPath`: server-level `system.web/*` goes to the .NET root `web.config` (`MACHINE/WEBROOT`; `applicationHost.config` has no declaration for it and IIS stops serving), other server sections to `MACHINE/WEBROOT/APPHOST`, site sections to the site's `web.config`. Before the first change: one `appcmd add backup` (fallback: copy of `applicationHost.config`) plus `Save-IisConfigFileSnapshot` of every file Apply can write (`Get-IisConfigFileList`) into `<backup>\iis-config\` with `index.json`. Rollback restores that snapshot once (`Restore-IisConfigFileSnapshot`: copy back, delete files Apply created); per-value restore is only the fallback for older backups. The engine passes `-Context` (with `BackupDir`) to every `Restore-*State` that accepts it.
- `Exchange`: loads `Microsoft.Exchange.Management.PowerShell.SnapIn`; single and multi-object targets (`RemoteDomain:*`, `MailboxDatabase:*`, `OwaVirtualDirectory:*`); missing snap-in gives `ExchangeShellUnavailable` instead of an error.
- `SqlServer`: discovers every local instance (default and named, 2016-2025) from `HKLM\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL`; targets `InstanceReg`, `SpConfigure` (toggles `show advanced options` and restores it), audit-only `SecurityCheck`. Options missing on Express count as compliant when the wanted value is 0.
- `MySQL`: finds Windows MySQL services and `my.ini` from `ImagePath`; Audit/Apply/Backup/Rollback on `my.ini`, audit-only `PathAcl`.
- Multi-object providers (IIS, Exchange, SqlServer) keep per-object results in `Current.Instances` / per-site lists: wrap them in `@(...)` for Windows PowerShell 5.1.
