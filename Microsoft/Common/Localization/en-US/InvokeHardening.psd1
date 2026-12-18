@{
    RemoteUnsupportedMode = 'Remote execution (-ComputerName/-Session) supports -Mode Audit, Apply (with -WhatIf) and Rollback. Run -Review, -ApplyPlan, -ExportGpo, -ExportIntune, -ListBackups, and -RemoveBackupsOlderThan locally.'
    LatestRequiresRollback = '-Latest can only be used together with -Mode Rollback.'
    RemoteRollbackOneTarget = 'Remote Rollback works on exactly one target: each machine has its own backup.'
    LatestConflict        = '-Latest cannot be combined with -BackupFile or -BackupDir.'
    RemoteRollbackNeedBackup = 'Remote Rollback needs -BackupFile or -BackupDir with the path on the target (shown after Apply), or -Latest.'
    BackupMoveFailed      = 'Backups could not be moved ({0}); they are still in {1}\Common'
    RemoteFinished        = 'Remote execution finished: {0}/{1} succeeded | Reports: {2}'
    BackupOnTarget        = 'backup on the target'
    RollbackHint          = 'Rollback one machine: -ComputerName <host> -Mode Rollback -BackupFile <backup-*.json> (or -Policy/-Modular -BackupDir <folder>)'
}
