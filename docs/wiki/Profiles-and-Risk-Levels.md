# Profiles and Risk Levels

> **БГ:** Профилите `Basic` / `Recommended` / `Maximum` решават кои правила се проверяват. Колоната `Risk` показва колко вероятно е промяната да прекъсне нещо. Планът (`-SavePlan` / `-ApplyPlan`) прилага точно прегледания списък, а защитите срещу заключване пазат отдалечения достъп.

## Profiles

Profiles live in `Microsoft/Common/profiles.psd1`. Pick one with `-Profile <Name>`, or use your own file with `-ProfileFile`. Explicit `-Severity`, `-PolicyType`, `-RuleType` or `-Baseline` override the profile. Without `-Profile` and `-Baseline` only the OS STIG runs.

| | `Basic` | `Recommended` | `Maximum` |
|---|---|---|---|
| Registry severity | `CAT1` | `CAT1`, `CAT2` | `CAT1`, `CAT2`, `CAT3` |
| Policy types | `Audit` | `Audit`, `Account` | `Audit`, `Account`, `Right` |
| Modular providers | standard* | standard* | standard* + `LocalAccount`, `Script` |
| Baselines | `Firewall` | all 16 | all 16 |
| ASR mode | — | `Audit` | `Block` |

\* standard = `Service`, `Feature`, `Firewall`, `Defender`, `SecurityState`, `IIS`, `Exchange`, `MySQL`, `SqlServer`.

Baselines run only where they apply (see [Supported Systems and Baselines](Supported-Systems-and-Baselines)), so "all 16" on a plain desktop usually means Firewall, Defender, Edge and whatever browsers and Office you have.

### A custom profile

Copy `profiles.psd1`, add an entry and pass the file:

```powershell
@{
    Profiles = @{
        Workstation = @{
            Description = @{ en = 'CAT1+CAT2, Firewall and Edge only'; bg = 'CAT1+CAT2, само Firewall и Edge' }
            Severity   = @('CAT1', 'CAT2')
            PolicyType = @('Audit')
            RuleType   = @('Service', 'Firewall', 'Defender', 'SecurityState')
            Baselines  = @('Firewall', 'Edge')
        }
    }
    RiskRules   = @()
    DefaultRisk = 'Low'
}
```

```powershell
.\Run-Hardening.ps1 -Profile Workstation -ProfileFile C:\path\my-profiles.psd1 -Review
```

## Risk levels

`-Review` shows a `Risk` column for every planned change: how likely it is to break something, **not** how severe the finding is (`CAT1` is not automatically `High`).

| Risk | Typical examples |
|---|---|
| `High` | user rights (`Right`), local accounts, Firewall default inbound block, disabling services, ASR in `Block`, NTLM / LM restrictions, SMB signing, UAC, FIPS, SCHANNEL protocols, SQL `ForceEncryption` / `LoginMode` |
| `Medium` | account policy, disabling Windows features, Office macro settings, Firewall / Defender / Office / server-role baselines |
| `Low` | audit policy, ASR in `Audit`, browser and Adobe baselines, everything else (`DefaultRisk`) |

How the level is chosen:
1. A `Risk` column in the CSV row always wins.
2. Otherwise the `RiskRules` in `profiles.psd1` are checked top to bottom and the **first** match wins. All keys of a rule must match. Exact keys (`Engine`, `Type`, `Set`, `Target`, `Property`, `Value`, `Severity`, `Name`, `Path`) compare case-insensitively; `*Match` keys (`PathMatch`, `NameMatch`, `ValueMatch`, `TargetMatch`, `PropertyMatch`) are regular expressions.
3. Nothing matched: `DefaultRisk` (`Low`).

## Review, plans and `-ApplyPlan`

```powershell
.\Run-Hardening.ps1 -Profile Recommended -Review                                   # table + Y/N prompt (default N)
.\Run-Hardening.ps1 -Profile Recommended -Review -SavePlan plan.json -NoPrompt     # save the list, change nothing
.\Run-Hardening.ps1 -ApplyPlan plan.json -WhatIf                                   # preview the plan
.\Run-Hardening.ps1 -ApplyPlan plan.json                                           # apply only the planned rows
```

- `-Review` audits Registry, Policy (when elevated) and Modular rules read-only and prints one table.
- `-ApplyPlan` refuses a plan made for another computer, another OS or another schema version.
- Wanted values always come from the current CSVs, never from the plan file. Rows whose rule was removed or changed, or whose live value changed since the review, are skipped with a reason.
- Non-elevated `-ApplyPlan -WhatIf` works only for registry-only plans; plans with Policy or Modular rows stop upfront with an elevation error.
- At the end you get one summary with every backup path and the exact `Rollback` commands.
- `-Review` cannot be combined with `-Mode Apply`, `-ApplyPlan`, `-Mode Rollback` or the exports.

## Lockout guards

These protections are always on, whatever the profile:

| Guard | What it does |
|---|---|
| Remote session check | High-risk Firewall changes (`EnableFirewall=1`, `DefaultInboundAction=1`, `*LocalPolicyMerge=0`, inbound block) are skipped while an RDP or WinRM session is active, or when the check itself fails. Run them from the console. |
| User rights off by default | `Right` runs only with `-PolicyType Right` or `-Profile Maximum`. |
| Local accounts | `LocalAccount` is opt-in and never disables or renames the current user or the last enabled local administrator. |
| Audit policy | `Apply` only turns missing auditing **on**, never off. |
| ASR | A stricter current state is never downgraded (`Block > Warn > Audit > Off`). When the `Defender` baseline manages an ASR rule, the duplicate modular row is skipped. |
| `Script` checks | audit-only and opt-in: the CSV must be trusted. |
| Domain / hybrid join | `Apply` warns that Group Policy or Intune may overwrite local changes. |
| Restore point | Client Windows: at most one System Restore point per run (`-SkipRestorePoint` to skip). Server: a reminder to take a VM checkpoint instead. |
