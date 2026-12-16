# Scheduled Drift Detection

> **БГ:** Планирана проверка за отклонение (drift detection) само за четене с запис в Windows Event Log (`Application`, източник `Hardening`, Event ID `4100–4104`) и автоматична планирана задача `\Hardening\DriftCheck`.

`Microsoft\Common\Invoke-HardeningDriftCheck.ps1` runs the OS `Run-Hardening.ps1` wrapper in **read-only `Audit` mode** across the selected engines (`Registry`, `Policy`, `Modular`), compares the live results against the previous snapshot stored in `%ProgramData%\Hardening\Drift\drift-state.json`, and writes structured English `Key: value` events to the Windows Event Log for SIEM or monitoring agents.

## Quick usage

```powershell
# Run once to console only (no Event Log writes, no elevation needed for Registry/Modular)
.\Microsoft\Common\Invoke-HardeningDriftCheck.ps1 -NoEventLog -Engine Registry,Modular

# Register a daily scheduled task at 03:00 running as SYSTEM (Administrator required)
.\Microsoft\Common\Invoke-HardeningDriftCheck.ps1 -Register -Profile Recommended -Time 03:00

# Preview registration without making changes
.\Microsoft\Common\Invoke-HardeningDriftCheck.ps1 -Register -Profile Recommended -EveryHours 6 -WhatIf

# Remove the scheduled task (Event Log source and state folder are kept)
.\Microsoft\Common\Invoke-HardeningDriftCheck.ps1 -Unregister
```

> **Important:** The registered task `\Hardening\DriftCheck` points to the current full path of `Invoke-HardeningDriftCheck.ps1`. If you move or rename the repository folder, re-run `-Register`.

## First-run behavior and state file

- On the **first run** (when `drift-state.json` does not exist yet), the current compliance snapshot is saved as the baseline and **no `4101` NewDrift events** are emitted — existing non-compliance is reported only in the `4100` summary. Pass `-ReportAllDiff` to emit `4101` for every current `DIFF`/`FAILED` rule on every run, including the first run.
- On subsequent runs, rules that moved from `OK`, `APPLIED`, `EXCEPTION` (e.g. an expired waiver), `NOT_APPLICABLE`, or absent to `DIFF`/`FAILED` are reported as **NewDrift** (`4101`), and rules that moved from `DIFF`/`FAILED` to `OK` are reported as **Resolved** (`4102`).
- **Scope changes are a new starting point, not drift.** If the `TargetOS` or `-Profile` differs from the previous run, the current state is saved as the new starting point with no `4101`/`4102` events (`ScopeChanged: True` and `ScopeChangeReason` in the `4100` summary). Rules of an engine or set the previous run did not cover (for example `Policy`, skipped when a manual run was not elevated, or a baseline that just became applicable) are recorded as a starting point and counted as `NewScopeRules`; a new rule inside an engine and set that was already covered (STIG update, expired waiver) is still NewDrift.
- `-Engine` and `-Baseline` accept comma-separated lists, also as one string, which is how the scheduled task (`powershell.exe -File`) passes them.
- State files are written atomically and only updated when every selected engine succeeds. If `drift-state.json` is corrupt or has an unsupported schema version, it is preserved as `drift-state.json.bad-<timestamp>` and the run is treated as a first run.
- The state folder (`%ProgramData%\Hardening\Drift` by default) is locked down to Administrators and `SYSTEM` when running elevated.

## Windows Event Log IDs

Event Log messages are always **English** with one `Key: value` per line (even when `-Language bg` is used for console output), so SIEM parsers work identically on every host.

| Event ID | Level | Meaning |
|---|---|---|
| `4100` | Information | Run summary: machine, TargetOS, profile, engines, rule counts (`Total`, `OK`, `DIFF`, `NewDrift`, `Resolved`, `StillDrifted`, `Excepted`), first-run flag, state file path. |
| `4101` | Warning (`Error` for `CAT1`) | One event per `NewDrift` rule (or per `DIFF`/`FAILED` rule with `-ReportAllDiff`): `Id`, `StigId`, `Severity`, `Engine`, `Set`, `Setting`, `PreviousState`, `CurrentState`, `CurrentValue`, `WantedValue`. |
| `4102` | Information | One event per `Resolved` rule (`DIFF`/`FAILED` → `OK`). |
| `4103` | Error | An engine or run error (includes `Engine` and `Error`). |
| `4104` | Warning | Truncation notice when per-rule events exceed `-MaxRuleEvents` (default `50`), reporting how many events were omitted. |

## Querying drift events

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Hardening' } -MaxEvents 20 |
    Format-Table TimeCreated, Id, LevelDisplayName, Message -Wrap
```

## Exit codes

- `0` — no new drift and no errors
- `1` — new drift detected
- `2` — one or more engines failed (state file is not updated)
