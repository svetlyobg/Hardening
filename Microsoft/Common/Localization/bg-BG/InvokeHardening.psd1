@{
    RemoteUnsupportedMode = 'Отдалеченото изпълнение (-ComputerName/-Session) поддържа -Mode Audit, Apply (с -WhatIf) и Rollback. Използвайте -Review, -ApplyPlan, -ExportGpo, -ExportIntune, -ListBackups и -RemoveBackupsOlderThan локално.'
    LatestRequiresRollback = '-Latest може да се използва само заедно с -Mode Rollback.'
    RemoteRollbackOneTarget = 'Отдалечен Rollback работи с точно една машина: архивът е различен на всяка машина.'
    LatestConflict        = '-Latest не може да се комбинира с -BackupFile или -BackupDir.'
    RemoteRollbackNeedBackup = 'Отдалечен Rollback изисква -BackupFile, -BackupDir (пътя на целевата машина, показан след Apply) или -Latest.'
    BackupMoveFailed      = 'Архивите не бяха преместени ({0}); остават в {1}\Common'
    RemoteFinished        = 'Отдалечено изпълнение завърши: {0}/{1} успешни | Отчети: {2}'
    BackupOnTarget        = 'архив на машината'
    RollbackHint          = 'Rollback за една машина: -ComputerName <машина> -Mode Rollback -BackupFile <backup-*.json> (или -Policy/-Modular -BackupDir <папка>)'
}
