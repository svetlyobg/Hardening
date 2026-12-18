@{
    # Defender.ps1
    DefenderAuditOnlySkipped            = 'Skipped: {0} is audit-only (Tamper Protection is managed interactively or via Intune/MDE).'

    # Exchange.ps1
    ExchangeShellUnavailable            = 'Exchange Management Shell snap-in is not available in this PowerShell session.'

    # Firewall.ps1
    FirewallRemoteAccessSkipped         = 'Skipped for safety: active remote session (RDP/WinRM) detected and changing {0}.{1} could block remote access.'

    # IIS.ps1
    IisAllowUnlistedAuditOnly           = 'Audit-only check: allowUnlisted=false without a list of allowed extensions blocks every file (HTTP 404.7). Add the site''s extensions to requestFiltering/fileExtensions and set it manually.'
    IisSampleOrAclAuditOnly             = 'Audit-only check: removing sample files and modifying NTFS ACLs require manual remediation.'

    # LocalAccount.ps1
    LocalAccountMaxInactiveDaysSkipped  = 'Skipped: MaxInactiveDays is audit-only (review and disable inactive accounts manually).'
    LocalAccountSelfLockoutSkipped      = 'Skipped for safety: account ''{0}'' is the current user running this script - never disabling or renaming it.'
    LocalAccountLastAdminSkipped        = 'Skipped for safety: account ''{0}'' is the last enabled member of the local Administrators group - never disabling or renaming it.'
    LocalAccountRenameNotDefaultSkipped = 'Skipped: specify an explicit new account name instead of ''NotDefault'' to rename.'

    # MySQL.ps1
    MySqlRemovedSslFipsMode             = 'Audit-only: ssl_fips_mode was removed in MySQL 8.4 (server is {0}) and mysqld does not start with it. FIPS mode is set in the OpenSSL configuration.'
    MySqlRemovedDefaultAuthPlugin       = 'Audit-only: default_authentication_plugin was removed in MySQL 8.4 (server is {0}) and mysqld does not start with it. Use authentication_policy (caching_sha2_password by default).'
    MySqlEnterpriseAuditOnly            = 'Audit-only: {0} belongs to MySQL Enterprise Audit; this server ({1} {2}) does not know it and mysqld does not start with it. Needs MySQL Enterprise or another audit plugin.'
    MySqlKeyringRequired                = 'Skipped: {0} needs a keyring component (mysqld.my next to mysqld.exe) and none is configured; without it mysqld does not start. Set up a keyring and run Apply again.'
    MySqlRestartRequired                = 'Set in my.ini; takes effect after restarting the MySQL service ({0}).'
    MySqlPathAclAuditOnly               = 'Filesystem ACL check (PathAcl) is audit-only (does not auto-modify ACLs).'
    MySqlConfigNotFoundMachine          = 'MySQL configuration file (my.ini) was not found on this machine.'
    MySqlConfigNotFound                 = 'MySQL configuration file (my.ini) was not found.'
    MySqlValidateConfigRejected         = 'Skipped: mysqld --validate-config rejects the change, so MySQL would not start: {0}'

    # SqlServer.ps1
    SqlServerRestartRequired            = 'Set; takes effect after restarting the SQL Server service ({0}).'
    SqlServerSecurityCheckAuditOnly     = 'SQL Server SecurityCheck rule is audit-only (requires manual DBA remediation).'
    SqlServerNoInstancesFound           = 'No local SQL Server instances were discovered on this machine.'
}
