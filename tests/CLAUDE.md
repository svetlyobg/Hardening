# tests/

Pester 5 unit tests. They never modify the system (no registry writes, `auditpol`, or `secedit` calls). Scripts are loaded by dot-sourcing (for example `. .\Microsoft\Common\Invoke-PolicyHardening.ps1 -PolicyFile x`), which returns right after the `$MyInvocation.InvocationName -eq '.'` guard, so keep new logic above that guard.

```powershell
Invoke-Pester -Path .\tests -Output Detailed    # from the repo root, Pester 5+
```

CI runs the suite under PowerShell 7 and Windows PowerShell 5.1 with `TestDrive` enabled (tests rely on it; `TestRegistry` is off). Check new tests on 5.1 too: `Count` on a single `[pscustomobject]` is `$null` there, so wrap results in `@(...)`.

## Test files

- `Invoke-PolicyHardening.Tests.ps1` — `Test-Compliant`, `ConvertTo-SidSet`, `Test-AuditCompliant`, `Get-SecPolicyDifference`.
- `Get-SystemEnvironment.Tests.ps1` — `ConvertFrom-DsregcmdOutput`, `Get-VirtualizationPlatform`, `Test-RuleApplicability`, `Get-JoinCompatibilityWarning`.
- `ModularProviders.Tests.ps1` — provider discovery, safety metadata (`SecurityState`/`Script` audit-only, `LocalAccount`/`Script` opt-in), `Resolve-ActiveRuleType`, every provider's pure `Test-*Compliant`, backup entry builders, GPO override & pending-reboot detection, remote-access / self-lockout / last-local-admin guards, elevation detection, `Test-RollbackEntryRestored`.
- `ProfilesAndPlan.Tests.ps1` — `Import-HardeningProfileConfig`, `Resolve-HardeningProfile` (`Basic`/`Recommended`/`Maximum` + validation), `Get-RuleRiskLevel` (`RiskRules` + per-row `Risk`), canonical serializers (`ConvertTo-CanonicalRegistryValue`, `ConvertTo-CanonicalModularCurrent`, `ConvertTo-CanonicalPolicyCurrent`), `Test-PlanItemCurrentMatch`, `Test-HardeningPlanDocument`, `-IncludeId` / `ConvertTo-SecPolicyInfContent` filtering.
- `Get-StigUpdates.Tests.ps1` — catalog cleaning, old/new baseline formats, keyword filter, `Compare-StigCatalog`, `VxRy` parsing, `Compare-RepoStigVersion`, download host allowlist. No network calls.
- `BaselinesAndAsr.Tests.ps1` — `Test-BaselineApplicability` detectors, `Resolve-InstalledSoftwareFromRegistryData`, `Get-AvailableBaseline`, `Resolve-RequestedBaseline`, profiles with `Baselines`/`AsrMode`, ASR rewriting and strictness order (`Test-AsrStricterCompliant`), `Get-BaselineManagedAsrGuid` / `Test-ModularAsrManagedByBaseline`, `Test-ApplyPlanElevationRequirement`, `Test-ApplyPlanBaselineApplicability`, baseline `RiskRules`, `Merge-RegistryRuleSet` duplicates/conflicts, plan `Set` validation, `Test-RegistryRemoteLockoutSkip`, registry backup entries / `Resolve-RollbackTargetPath` / Rollback read-back `Test-RegistryRollbackValueMatch`, `Convert-StigToCsv.ps1` browser/Office check-content & HKCU handling.
- `ExchangeProvider.Tests.ps1` — `Providers/Exchange.ps1`: provider info, `-Detect ExchangeInstalled`, `Resolve-ExchangeRuleTarget`, `ConvertTo-ExchangeTypedValue`, multi-object compliance/formatting/backup/rollback, unavailable shell, registry risk.
- `IisProvider.Tests.ps1` — `Providers/IIS.ps1`: provider info, `-Detect IisInstalled`, `Resolve-IisRuleTarget`, `Test-IisSingleValueCompliant` operators incl. `le_nz` TimeSpan/numeric, site/AppPool compliance/formatting/backup/rollback, `Test-IisAclNonAdminWrite`, SCHANNEL risk.
- `MySqlProvider.Tests.ps1` — `Providers/MySQL.ps1`: provider info, `Resolve-MySqlConfigPathFromImagePath`, `Get-MySqlIniSectionValue`, `ConvertTo-UpdatedMySqlIniContent`, `Test-MySqlValueCompliant`, `Resolve-MySqlApplyValue`, temp `my.ini` Apply/Backup/Rollback, audit-only `PathAcl`, `-Detect MySqlInstalled`.
- `SqlServerProvider.Tests.ps1` — `Providers/SqlServer.ps1`: provider info, `Test-SqlServerOptionNameValid`, `Resolve-SqlServerInstanceRegKey`, `Test-SqlServerValueMatch`, multi-instance `InstanceReg` & `SpConfigure` Audit/Apply/Backup/Rollback, Express missing options, audit-only `SecurityCheck` EN/BG, SQL login errors, `Baselines/SqlServer/modular-settings.csv`.
- `EntraAudit.Tests.ps1` — `Microsoft/EntraID/Invoke-EntraAudit.ps1`: 10-rule catalog, compliant / non-compliant / unlicensed `MANUAL_REVIEW` evaluation, mocked `-GraphInvoker` snapshot, `Export-HardeningReport.ps1` integration.
- `RemoteAndIntune.Tests.ps1` — `Invoke-Hardening.ps1` (`Resolve-TargetOsFromEnvironment`, `Resolve-RemoteTargetList`, `ConvertTo-RemoteExecutionSummary`) and `Export-HardeningIntune.ps1` (`ConvertTo-IntuneOmaUriEntry`, `ConvertTo-IntuneOmaUriProfile`, `ConvertTo-IntuneRemediationScript` syntax-checked, end-to-end export).
- `ReportingAndCklb.Tests.ps1` — `Export-HardeningReport.ps1`: `ConvertTo-CklbStatus`, `ConvertTo-CklbSeverity`, `Get-HardeningComplianceSummary`, `ConvertTo-StigChecklistDocument` with needs-review merging, HTML EN/BG & XSS escaping, `Merge-HardeningMachineReport`, end-to-end JSON/HTML/CKLB + rollup.
- `VmRoundTrip.Tests.ps1` — pure helpers of `vm/Invoke-VmRoundTrip.ps1`: host gate, row keys, `Compare-RoundTripState` (Changed/Missing/Added, repeated keys, `-IgnoreId`), `Get-RoundTripApplyStat`, `Find-NewHardeningBackup`, `Get-RoundTripVerdict`, `ConvertTo-RoundTripMarkdown`.
- `SettingsCsv.Tests.ps1` — every `*-settings.csv` in the OS folders and `Microsoft/Baselines/*`: required columns, unique `Id` per file and across folders, `baseline.psd1` keys and `StigFile` present in `files/`, allowed `Severity`/`Risk`, registry `Type`, clean `HKLM\`/`HKCU\` paths/names (no parentheses, double spaces, trailing punctuation, padded segments), policy `Type`/`Op`, modular provider `Type` and OS-appropriate starter rules.

## tests/vm/Invoke-VmRoundTrip.ps1 (not a unit test)

Live Apply/Rollback round trip for disposable test VMs (issue #4). **Never run it on the dev host.** For each `-Engine Registry|Policy|Modular` it runs the OS wrapper as Audit -> Apply -> Audit -> Rollback (with the backup Apply created) -> Audit, compares the original rows with the rows after Rollback (`State` + current value), and writes `roundtrip-summary.md`/`.json` + `transcript.txt` to the git-ignored `Microsoft/Common/vm-roundtrip-<timestamp>/`. It refuses non-elevated or physical hosts (`-AllowPhysicalHost` overrides); `-WhatIf` runs only the read-only Audit. Checklist per OS/role: `docs/VM-TESTING.md`.

Scripts that have their own `param()` block (such as `Invoke-Hardening.ps1`) are loaded in a child scope there: dot-sourcing them into a script with overlapping parameter names resets those parameters.
