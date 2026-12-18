@{
    ReadmeBody = @'
Intune / Azure Arc Export ({0}, {1})
=============================================
Total rules: {2} | OMA-URI (CSP): {3} | No direct CSP (via Remediation script): {4}

Files:
- intune-custom-profile.json  : Microsoft Graph JSON profile (#microsoft.graph.windows10CustomConfiguration)
- oma-uri-settings.csv        : Table of OMA-URI settings for manual Intune portal import
- unmapped-rules.csv          : Rules without a direct built-in Policy CSP (covered by Remediation script)
- Detect-Hardening.ps1        : Detection script (Intune Proactive Remediations / Azure Arc Run Command)
- Remediate-Hardening.ps1     : Remediation script (Intune Proactive Remediations / Azure Arc Run Command)
'@
    ReadmeWaived = @'

Rules NOT exported because of an active waiver (exceptions.csv): {0} - see waived-rules.csv.
The profile does not expire with the waiver: export again after a waiver's Expires date to enforce the rule.
'@
    ExportReady = 'Intune export ready in: {0} (OMA-URI: {1}, Remediation scripts: {2} rules)'
    WaivedNote  = 'Left out because of an active waiver: {0} rules (waived-rules.csv). Export again after they expire.'
}
