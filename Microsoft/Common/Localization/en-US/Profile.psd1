@{
    InvalidBaselineManifest          = "Invalid baseline.psd1 in '{0}': missing required key '{1}'."
    CannotCombineBaselineNone        = 'Cannot combine -Baseline None with other baselines ({0}).'
    UnknownBaseline                  = "Unknown baseline '{0}'. Valid values: {1}"
    ProfileFileNotFound              = 'Profile data file not found: {0}'
    InvalidProfileFile               = "Invalid profile data file (missing 'Profiles' section): {0}"
    UnknownSeverityInProfile         = "Unknown Severity '{0}' in profile '{1}' ({2}). Allowed: {3}"
    UnknownPolicyTypeInProfile       = "Unknown PolicyType '{0}' in profile '{1}' ({2}). Allowed: {3}"
    UnknownRuleTypeInProfile         = "Unknown RuleType '{0}' in profile '{1}' ({2}). Allowed: {3}"
    UnknownBaselineInProfile         = "Unknown baseline '{0}' in profile '{1}' ({2}). Allowed: {3}"
    UnknownAsrModeInProfile          = "Unknown AsrMode '{0}' in profile '{1}' ({2}). Allowed: {3}"
    UnknownDefaultRisk               = "Unknown DefaultRisk '{0}' in {1}. Allowed: {2}"
    UnknownRiskInRule                = "Unknown Risk '{0}' in RiskRules[{1}] ({2}). Allowed: {3}"
    UnknownProfile                   = "Unknown profile '{0}'. Valid profiles: {1}"
    UnknownBaselineInResolvedProfile = "Unknown baseline '{0}' in profile '{1}'. Allowed: {2}"
    UnknownAsrModeInResolvedProfile  = "Unknown AsrMode '{0}' in profile '{1}'. Allowed: {2}"
    UnknownAsrMode                   = "Unknown AsrMode '{0}'. Allowed: {1}"
    AsrStigRequiresBlock             = '{0} (STIG requires Block)'
    AsrManagedByDefender             = 'managed by the Defender baseline (AsrMode={0})'
    NeedAdminApplyPlan               = 'Run from an elevated (Administrator) PowerShell to apply the plan.'
    PlanNeedsAdminWhatIf             = 'This plan includes {0} items, which require Administrator privileges even with -WhatIf. Run from an elevated PowerShell.'
    UnsupportedPlanSchemaVersion     = "Unsupported plan SchemaVersion '{0}' (expected 1). No changes were made."
    PlanTargetOsMismatch             = "Plan targets '{0}', but this wrapper is for '{1}'. No changes were made."
    PlanHostMismatch                 = "Plan was created for host '{0}', but this machine is '{1}'. No changes were made."
    PlanAuditOnlyItem                = 'Plan contains an invalid audit-only item: {0} (Type={1}). No changes were made.'
    PlanIncompleteItem               = 'Plan contains an incomplete item (missing Engine, Type, or Id). No changes were made.'
    ModularNeedsAdminWarn            = '{0} modular rule(s) need Administrator and were left out of this review: {1}'
    ServerNoSystemRestore            = 'Windows Server does not support System Restore. Create a VM checkpoint/snapshot (e.g. Checkpoint-VM on Hyper-V) or Windows Server Backup before Apply.'
    CreateRestorePointAction         = 'Create System Restore point'
    RestorePointCreated              = 'System Restore point created: {0}'
    RestorePointFailedCode           = 'Could not create System Restore point (code {0}; Windows allows at most 1 per 24h or System Restore is disabled). Continuing with backup.'
    RestorePointFailedError          = 'Could not create System Restore point ({0}). Continuing with backup.'
    ExceptionFileNotFound            = 'Exception file not found: {0}'
    InvalidExceptionFileColumn       = "Invalid exception file '{0}': missing required column '{1}'."
    ExceptionEmptyId                 = "Exception file '{0}' (line {1}): empty Id - row skipped."
    ExceptionEmptyReason             = "Exception file '{0}' (line {1}, Id '{2}'): empty Reason - row skipped."
    ExceptionInvalidExpires          = "Exception file '{0}' (line {1}, Id '{2}'): invalid Expires date '{3}' (expected yyyy-MM-dd) - row skipped."
    ExceptionDuplicateId             = "Exception file '{0}' (line {1}): duplicate Id '{2}' - keeping first entry."
    ExceptionReasonFormat            = '{0} (expires {1})'
    ExceptionExpiredWarning          = 'Exception for {0} expired on {1}; the rule is checked normally again.'
}
