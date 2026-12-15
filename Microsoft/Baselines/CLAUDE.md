# Microsoft/Baselines/

OS-independent overlay STIG baselines, one folder per product: `Firewall`, `Defender` (with ASR rules), `Edge`, `Chrome`, `Firefox` (HKLM only), `M365Apps` (HKLM + HKCU, 103 rows), `Project2016`, `AdobeReader`, `AdobeAcrobat`, `IIS` (Server V3R8 + Site V2R17: SCHANNEL/HTTP.sys in `custom-settings.csv`, server/site/app-pool rules in `modular-settings.csv`), `Exchange`, `DotNet4`, `DNS`, `DHCP`, `MySQL`, `SqlServer`.

## Folder format

- `baseline.psd1`: `Name`, `DisplayName` (en/bg), `StigFile` (must exist in `files/`), `Detect`.
- Generated `stig-settings.csv` / `stig-needs-review.csv` (never hand-edit: regenerate with `Common/Convert-StigToCsv.ps1`).
- Optional hand-written `custom-settings.csv` (registry) and `modular-settings.csv` (provider rules, often with `AppliesTo = Role:<X>`).
- `.psd1` files with Cyrillic `DisplayName` are UTF-8 with BOM.
- `tests/SettingsCsv.Tests.ps1` validates every CSV and `baseline.psd1` here; Ids must be unique across all baselines and OS folders.

## Selection and applicability

- `-Baseline <Name[,...]>|Auto|None` is validated dynamically in every wrapper and takes precedence over `-Profile`. Profiles (`Common/profiles.psd1`): `Basic` = `Firewall`; `Recommended` = `Firewall,Defender,Edge,Chrome,Firefox,M365Apps,IIS` + `AsrMode=Audit`; `Maximum` = all + `AsrMode=Block`. Without `-Profile` and `-Baseline` only the OS STIG runs.
- `Detect` is evaluated by `Test-BaselineApplicability` in `Common/Get-SystemEnvironment.ps1` (`Always`, `DefenderActive`, `EdgeInstalled`, `ChromeInstalled`, `FirefoxInstalled`, `OfficeInstalled`, `ProjectInstalled`, `IisInstalled`, `ExchangeInstalled`, `DhcpInstalled`, `MySqlInstalled`, ...) using read-only HKLM/HKCU `App Paths` / `Uninstall` / `ClickToRun` / service inspection, and re-checked during `-ApplyPlan` (`Test-ApplyPlanBaselineApplicability`). An inapplicable baseline gives a single `NOT_APPLICABLE` / `НЕПРИЛОЖИМО` row.

## Special handling

- ASR rules under `...\ASR\Rules` are rewritten via `Resolve-AsrRuleWantedValue` and never downgrade a stricter current state: `Block(1) > Warn(6) > Audit(2) > Off(0)` (`Test-AsrStricterCompliant`). When `Defender` applies, overlapping modular `MOD-ASR-*` rows are reported as `SKIPPED`.
- High-risk Firewall registry rules (`EnableFirewall=1`, `DefaultInboundAction=1`, `*LocalPolicyMerge=0`) are skipped during Apply while an RDP/WinRM session is active or the check fails (`Test-RegistryRemoteLockoutSkip`).
- Baseline-specific `RiskRules` live in `Common/profiles.psd1`.
