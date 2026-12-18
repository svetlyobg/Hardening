@{
    # Defender.ps1
    DefenderAuditOnlySkipped            = 'Пропуснато: {0} е само за проверка (Tamper Protection се управлява интерактивно или през Intune/MDE).'

    # Exchange.ps1
    ExchangeShellUnavailable            = 'Exchange Management Shell snap-in не е наличен в тази PowerShell сесия.'

    # Firewall.ps1
    FirewallRemoteAccessSkipped         = 'Пропуснато за безопасност: активна е отдалечена сесия (RDP/WinRM) и промяната на {0}.{1} може да прекъсне достъпа.'

    # IIS.ps1
    IisAllowUnlistedAuditOnly           = 'Само проверка (Audit-only): allowUnlisted=false без списък с разрешени разширения блокира всички файлове (HTTP 404.7). Добавете разширенията на сайта в requestFiltering/fileExtensions и задайте стойността ръчно.'
    IisSampleOrAclAuditOnly             = 'Само проверка (Audit-only): изтриването на примерни файлове и промяната на NTFS права се извършват ръчно.'

    # LocalAccount.ps1
    LocalAccountMaxInactiveDaysSkipped  = 'Пропуснато: MaxInactiveDays е само за одит (деактивирайте неактивните акаунти ръчно след преглед).'
    LocalAccountSelfLockoutSkipped      = 'Пропуснато за безопасност: акаунтът ''{0}'' е текущият потребител, с който работи скриптът — никога не се деактивира или преименува.'
    LocalAccountLastAdminSkipped        = 'Пропуснато за безопасност: акаунтът ''{0}'' е последният активен член на локалната група Administrators — никога не се деактивира или преименува.'
    LocalAccountRenameNotDefaultSkipped = 'Пропуснато: за преименуване задайте конкретно ново име вместо ''NotDefault''.'

    # MySQL.ps1
    MySqlRemovedSslFipsMode             = 'Само проверка: ssl_fips_mode е премахната в MySQL 8.4 (сървърът е {0}) и mysqld не стартира с нея. FIPS режимът се задава в конфигурацията на OpenSSL.'
    MySqlRemovedDefaultAuthPlugin       = 'Само проверка: default_authentication_plugin е премахната в MySQL 8.4 (сървърът е {0}) и mysqld не стартира с нея. Използвайте authentication_policy (по подразбиране caching_sha2_password).'
    MySqlEnterpriseAuditOnly            = 'Само проверка: {0} е от MySQL Enterprise Audit; този сървър ({1} {2}) не я познава и mysqld не стартира с нея. Нужни са MySQL Enterprise или друг одит плъгин.'
    MySqlKeyringRequired                = 'Пропуснато: {0} изисква keyring компонент (mysqld.my до mysqld.exe), а такъв не е настроен; без него mysqld не стартира. Настройте keyring и пуснете Apply отново.'
    MySqlRestartRequired                = 'Зададено в my.ini; влиза в сила след рестарт на услугата на MySQL ({0}).'
    MySqlPathAclAuditOnly               = 'Проверката за права на файловата система (PathAcl) е само за одит (не променя ACL автоматично).'
    MySqlConfigNotFoundMachine          = 'Конфигурационният файл my.ini на MySQL не е намерен на тази машина.'
    MySqlConfigNotFound                 = 'Конфигурационният файл my.ini на MySQL не е намерен.'
    MySqlValidateConfigRejected         = 'Пропуснато: mysqld --validate-config отхвърля промяната, така че MySQL не би стартирал: {0}'

    # SqlServer.ps1
    SqlServerRestartRequired            = 'Зададено; влиза в сила след рестарт на услугата на SQL Server ({0}).'
    SqlServerSecurityCheckAuditOnly     = 'Проверката SecurityCheck за SQL Server е само за одит (изисква ръчна административна преценка).'
    SqlServerNoInstancesFound           = 'Няма открити локални SQL Server инстанции на тази машина.'
}
