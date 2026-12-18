@{
    InvalidBaselineManifest          = "Невалиден baseline.psd1 в '{0}': липсва задължителният ключ '{1}'."
    CannotCombineBaselineNone        = 'Не може да комбинирате -Baseline None с други набори ({0}).'
    UnknownBaseline                  = "Непознат набор (baseline) '{0}'. Валидни стойности: {1}"
    ProfileFileNotFound              = 'Файлът с профили не е намерен: {0}'
    InvalidProfileFile               = "Невалиден файл с профили (липсва секция 'Profiles'): {0}"
    UnknownSeverityInProfile         = "Невалидна стойност Severity '{0}' в профил '{1}' ({2}). Позволени: {3}"
    UnknownPolicyTypeInProfile       = "Невалиден PolicyType '{0}' в профил '{1}' ({2}). Позволени: {3}"
    UnknownRuleTypeInProfile         = "Невалиден RuleType '{0}' в профил '{1}' ({2}). Позволени: {3}"
    UnknownBaselineInProfile         = "Невалиден набор Baselines '{0}' в профил '{1}' ({2}). Позволени: {3}"
    UnknownAsrModeInProfile          = "Невалиден AsrMode '{0}' в профил '{1}' ({2}). Позволени: {3}"
    UnknownDefaultRisk               = "Невалиден DefaultRisk '{0}' в {1}. Позволени: {2}"
    UnknownRiskInRule                = "Невалиден Risk '{0}' в RiskRules[{1}] ({2}). Позволени: {3}"
    UnknownProfile                   = "Непознат профил '{0}'. Валидни профили: {1}"
    UnknownBaselineInResolvedProfile = "Невалиден набор Baselines '{0}' в профил '{1}'. Позволени: {2}"
    UnknownAsrModeInResolvedProfile  = "Невалиден AsrMode '{0}' в профил '{1}'. Позволени: {2}"
    UnknownAsrMode                   = "Невалиден AsrMode '{0}'. Позволени: {1}"
    AsrStigRequiresBlock             = '{0} (STIG изисква Block)'
    AsrManagedByDefender             = 'управлява се от набор Defender (AsrMode={0})'
    NeedAdminApplyPlan               = 'Стартирайте PowerShell като администратор, за да приложите плана.'
    PlanNeedsAdminWhatIf             = 'Планът съдържа {0} елементи, които изискват администраторски права дори при -WhatIf. Стартирайте PowerShell като администратор.'
    UnsupportedPlanSchemaVersion     = "Неподдържана версия на плана (SchemaVersion='{0}'; очаква се 1). Промени не са направени."
    PlanTargetOsMismatch             = "Планът е за '{0}', а текущият скрипт е за '{1}'. Промени не са направени."
    PlanHostMismatch                 = "Планът е създаден за хост '{0}', а текущата машина е '{1}'. Промени не са направени."
    PlanAuditOnlyItem                = 'Планът съдържа невалиден запис само за одит: {0} (Type={1}). Промени не са направени.'
    PlanIncompleteItem               = 'Планът съдържа непълен запис (липсва Engine, Type или Id). Промени не са направени.'
    ModularNeedsAdminWarn            = '{0} модулни правила изискват администраторски права и бяха пропуснати в този преглед: {1}'
    ServerNoSystemRestore            = 'Windows Server не поддържа System Restore. Препоръчително е да направите VM checkpoint/snapshot (напр. Checkpoint-VM в Hyper-V) или Windows Server Backup преди Apply.'
    CreateRestorePointAction         = 'Създаване на точка за възстановяване (System Restore)'
    RestorePointCreated              = 'Създадена е точка за възстановяване (System Restore): {0}'
    RestorePointFailedCode           = 'Неуспешно създаване на System Restore точка (код {0}; Windows позволява макс. 1 на 24 ч. или System Restore е изключен). Продължаваме с архива.'
    RestorePointFailedError          = 'Неуспешно създаване на System Restore точка ({0}). Продължаваме с архива.'
    ExceptionFileNotFound            = 'Файлът с изключения не е намерен: {0}'
    InvalidExceptionFileColumn       = "Невалиден файл с изключения '{0}': липсва задължителната колона '{1}'."
    ExceptionEmptyId                 = "Файл с изключения '{0}' (ред {1}): празен Id — редът е пропуснат."
    ExceptionEmptyReason             = "Файл с изключения '{0}' (ред {1}, Id '{2}'): празна причина (Reason) — редът е пропуснат."
    ExceptionInvalidExpires          = "Файл с изключения '{0}' (ред {1}, Id '{2}'): невалидна дата Expires '{3}' (очаква се yyyy-MM-dd) — редът е пропуснат."
    ExceptionDuplicateId             = "Файл с изключения '{0}' (ред {1}): дублиран Id '{2}' — запазва се първият запис."
    ExceptionReasonFormat            = '{0} (изтича {1})'
    ExceptionExpiredWarning          = 'Изключението за {0} е изтекло на {1}; правилото отново се проверява нормално.'
}
