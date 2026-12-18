@{
    HybridJoinWarn          = 'Machine is Hybrid joined (AD + Entra ID): Group Policy (GPO) and Intune policies may conflict.'
    DomainMemberApplyWarn   = 'Machine is a domain member ({0}): local changes may be overwritten by Domain Group Policies on gpupdate.'
    DefenderNotInstalled    = 'Microsoft Defender Antivirus is not installed on this system.'
    DefenderNotActive       = "Microsoft Defender Antivirus is not in active mode (AMRunningMode = '{0}'; passive mode or another antivirus is active)."
    EdgeNotInstalled        = 'Microsoft Edge is not installed on this machine.'
    ChromeNotInstalled      = 'Google Chrome is not installed on this machine.'
    FirefoxNotInstalled     = 'Mozilla Firefox is not installed on this machine.'
    OfficeNotInstalled      = 'Microsoft 365 Apps / Office is not installed on this machine.'
    IisNotInstalled         = 'IIS (Web-Server / W3SVC) role is not installed on this machine.'
    ExchangeNotInstalled    = 'Microsoft Exchange Server (MSExchangeIS / MSExchangeTransport) is not installed on this machine.'
    DotNet4NotInstalled     = 'Microsoft .NET Framework 4.x is not installed on this machine.'
    DnsNotInstalled         = 'Windows Server DNS role is not installed on this machine.'
    SqlServerNotInstalled   = 'Microsoft SQL Server is not installed on this machine.'
    DhcpNotInstalled        = 'Windows Server DHCP role (DHCPServer) is not installed on this machine.'
    MySqlNotInstalled       = 'MySQL Server is not installed on this machine.'
    AdobeReaderNotInstalled = 'Adobe Acrobat Reader DC is not installed on this machine.'
    AdobeAcrobatNotInstalled = 'Adobe Acrobat Professional DC is not installed on this machine.'
    ProjectNotInstalled     = 'Microsoft Project is not installed on this machine.'
    UnknownBaselineCheck    = "Unknown baseline applicability check: '{0}'."
    None                    = 'none'
    SystemSummary           = 'System: {0} | Edition: {1} | Release: {2} | Build: {3} | Role: {4} | Join: {5} | Platform: {6} | Roles: {7}'
    Win10Unsupported        = "UNSUPPORTED WINDOWS VERSION: Detected '{0}' (build {1}). This rule set targets Windows 10 (build 10240-21999)."
    Win11Unsupported        = "UNSUPPORTED WINDOWS VERSION: Detected '{0}' (edition {1}, release {2}, build {3}). This rule set targets Windows 11 (build 22000+)."
    WinHomeNote             = "Windows Home ({0}) detected: registry/auditpol/secedit rules will run, but some '...\Policies\...' keys are only honored on Pro/Enterprise."
    ServerUnsupported       = "UNSUPPORTED WINDOWS VERSION: Detected '{0}' (build {1}). This rule set targets {2} (build {3}+)."
    DcRoleMemberWarn        = 'This machine is a Domain Controller, but -Role Member is selected. Use -Role DC for Domain Controller rules.'
    Server2025Unsupported   = "UNSUPPORTED WINDOWS VERSION: Detected '{0}' (edition {1}, release {2}, build {3}). This rule set targets Windows Server 2025 (build 26100+)."
    Server2025Partial       = 'PARTIALLY SUPPORTED VERSION: Detected build {0} (older than Server 2025 / 26100). Shared rules apply to Server 2022, but STIG V-IDs differ.'
    UnsupportedServerBuild  = 'Unsupported Windows Server version (build {0}; requires 14393+).'
    UnsupportedClientBuild  = 'Unsupported Windows client version (build {0}; requires Windows 10/11 build 10240+).'
}
