@{
    HybridJoinWarn          = 'Машината е Hybrid joined (AD + Entra ID): възможен е конфликт между домейнови GPO и Intune политики.'
    DomainMemberApplyWarn   = 'Машината е член на домейн ({0}): локалните промени могат да бъдат презаписани от домейновите Group Policies при gpupdate.'
    DefenderNotInstalled    = 'Microsoft Defender Antivirus не е инсталиран на тази система.'
    DefenderNotActive       = "Microsoft Defender Antivirus не е в активен режим (AMRunningMode = '{0}'; пасивен режим или друг антивирус е активен)."
    EdgeNotInstalled        = 'Microsoft Edge не е инсталиран на тази машина.'
    ChromeNotInstalled      = 'Google Chrome не е инсталиран на тази машина.'
    FirefoxNotInstalled     = 'Mozilla Firefox не е инсталиран на тази машина.'
    OfficeNotInstalled      = 'Microsoft 365 Apps / Office не е инсталиран на тази машина.'
    IisNotInstalled         = 'Ролята IIS (Web-Server / W3SVC) не е инсталирана на тази машина.'
    ExchangeNotInstalled    = 'Microsoft Exchange Server (MSExchangeIS / MSExchangeTransport) не е инсталиран на тази машина.'
    DotNet4NotInstalled     = 'Microsoft .NET Framework 4.x не е инсталиран на тази машина.'
    DnsNotInstalled         = 'Ролята Windows Server DNS не е инсталирана на тази машина.'
    SqlServerNotInstalled   = 'Microsoft SQL Server не е инсталиран на тази машина.'
    DhcpNotInstalled        = 'Ролята Windows Server DHCP (DHCPServer) не е инсталирана на тази машина.'
    MySqlNotInstalled       = 'MySQL Server не е инсталиран на тази машина.'
    AdobeReaderNotInstalled = 'Adobe Acrobat Reader DC не е инсталиран на тази машина.'
    AdobeAcrobatNotInstalled = 'Adobe Acrobat Professional DC не е инсталиран на тази машина.'
    ProjectNotInstalled     = 'Microsoft Project не е инсталиран на тази машина.'
    UnknownBaselineCheck    = "Непозната проверка за приложимост на набор: '{0}'."
    None                    = 'няма'
    SystemSummary           = 'Среда: {0} | Редакция: {1} | Версия: {2} | Build: {3} | Роля: {4} | Присъединяване: {5} | Платформа: {6} | Роли: {7}'
    Win10Unsupported        = "НЕПОДДЪРЖАНА ВЕРСИЯ НА WINDOWS: Засечено е '{0}' (build {1}). Този набор правила е за Windows 10 (build 10240–21999)."
    Win11Unsupported        = "НЕПОДДЪРЖАНА ВЕРСИЯ НА WINDOWS: Засечено е '{0}' (редакция {1}, версия {2}, build {3}). Този набор правила е за Windows 11 (build 22000+)."
    WinHomeNote             = "Засечен е Windows Home ({0}): скриптът работи през регистъра/auditpol/secedit, но някои ключове под '...\Policies\...' се прилагат само в Pro/Enterprise."
    ServerUnsupported       = "НЕПОДДЪРЖАНА ВЕРСИЯ НА WINDOWS: Засечено е '{0}' (build {1}). Този набор правила е за {2} (build {3}+)."
    DcRoleMemberWarn        = 'Тази машина е Domain Controller, но е избран -Role Member. Използвайте -Role DC за правилата за Domain Controller.'
    Server2025Unsupported   = "НЕПОДДЪРЖАНА ВЕРСИЯ НА WINDOWS: Засечено е '{0}' (редакция {1}, версия {2}, build {3}). Този набор правила е за Windows Server 2025 (build 26100+)."
    Server2025Partial       = 'ЧАСТИЧНО ПОДДЪРЖАНА ВЕРСИЯ: Засечен е build {0} (преди Server 2025 / 26100). Споделените правила работят на Server 2022, но V-ID номерата се различават.'
    UnsupportedServerBuild  = 'Неподдържана версия на Windows Server (build {0}; изисква се 14393+).'
    UnsupportedClientBuild  = 'Неподдържана клиентска версия на Windows (build {0}; изисква се Windows 10/11 build 10240+).'
}
