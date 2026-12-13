# Hardening profiles and data-driven risk classification.
#
# Profile structure:
#   Profiles.<Name>.Severity   : allowed values CAT1, CAT2, CAT3
#   Profiles.<Name>.PolicyType : allowed values Audit, Account, Right
#   Profiles.<Name>.RuleType   : allowed modular provider names (e.g. Service, Feature, Firewall,
#                                Defender, SecurityState, LocalAccount, Script)
#   Profiles.<Name>.Baselines  : optional array of baseline names under Microsoft/Baselines/
#   Profiles.<Name>.AsrMode    : optional ASR mode override: Block (1), Audit (2), Warn (6)
#
# RiskRules matching semantics:
#   - A per-row 'Risk' column in a CSV (Low / Medium / High) ALWAYS overrides RiskRules.
#   - Rules in RiskRules are evaluated top-to-bottom; the FIRST matching rule wins.
#   - All keys inside a rule (except 'Risk') must match (logical AND).
#   - Exact keys (Engine, Type, Set, Target, Property, Value, Severity, Name, Path) use
#     case-insensitive equality (-ieq).
#   - *Match keys (PathMatch, NameMatch, ValueMatch, TargetMatch, PropertyMatch) use
#     case-insensitive regular expressions (-imatch).
#   - If no rule matches, DefaultRisk is used.

@{
    Profiles = @{
        Basic = @{
            Description = @{
                en = 'CAT1 registry rules, Audit policy, Firewall baseline, and standard modular checks'
                bg = 'CAT1 регистрови правила, политика за одит, набор Firewall и стандартни модулни проверки'
            }
            Severity   = @('CAT1')
            PolicyType = @('Audit')
            RuleType   = @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState', 'IIS', 'Exchange', 'MySQL', 'SqlServer')
            Baselines  = @('Firewall')
        }
        Recommended = @{
            Description = @{
                en = 'CAT1+CAT2 registry rules, Audit+Account policy, Firewall+Defender (ASR Audit)+Browser+M365Apps+IIS+Exchange baselines, and standard modular checks'
                bg = 'CAT1+CAT2 регистрови правила, Audit+Account политики, набори Firewall+Defender (ASR Audit)+браузъри+M365Apps+IIS+Exchange и стандартни модулни проверки'
            }
            Severity   = @('CAT1', 'CAT2')
            PolicyType = @('Audit', 'Account')
            RuleType   = @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState', 'IIS', 'Exchange', 'MySQL', 'SqlServer')
            Baselines  = @('Firewall', 'Defender', 'Edge', 'Chrome', 'Firefox', 'M365Apps', 'Project2016', 'AdobeReader', 'AdobeAcrobat', 'IIS', 'Exchange', 'DotNet4', 'DNS', 'DHCP', 'SqlServer', 'MySQL')
            AsrMode    = 'Audit'
        }
        Maximum = @{
            Description = @{
                en = 'All CAT1-CAT3 rules, all overlay baselines (ASR Block), including opt-in types (Right, LocalAccount, Script)'
                bg = 'Всички CAT1-CAT3 правила, всички наслагващи се набори (ASR Block), вкл. opt-in типовете (Right, LocalAccount, Script)'
            }
            Severity   = @('CAT1', 'CAT2', 'CAT3')
            PolicyType = @('Audit', 'Account', 'Right')
            RuleType   = @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState', 'IIS', 'Exchange', 'MySQL', 'SqlServer', 'LocalAccount', 'Script')
            Baselines  = @('Firewall', 'Defender', 'Edge', 'Chrome', 'Firefox', 'M365Apps', 'Project2016', 'AdobeReader', 'AdobeAcrobat', 'IIS', 'Exchange', 'DotNet4', 'DNS', 'DHCP', 'SqlServer', 'MySQL')
            AsrMode    = 'Block'
        }
    }

    RiskRules = @(
        # Policy rules
        @{ Engine = 'Policy';  Type = 'Right';   Risk = 'High' }
        @{ Engine = 'Policy';  Type = 'Account'; Risk = 'Medium' }
        @{ Engine = 'Policy';  Type = 'Audit';   Risk = 'Low' }

        # Modular rules
        @{ Engine = 'Modular'; Type = 'LocalAccount'; Risk = 'High' }
        @{ Engine = 'Modular'; Type = 'Firewall'; Property = 'DefaultInboundAction'; Risk = 'High' }
        @{ Engine = 'Modular'; Type = 'Firewall'; Property = 'AllowInboundRules';    Risk = 'High' }
        @{ Engine = 'Modular'; Type = 'Service';  ValueMatch = 'Disabled|Stopped';   Risk = 'High' }
        @{ Engine = 'Modular'; Type = 'Feature';  Value = 'Disabled';                Risk = 'Medium' }
        @{ Engine = 'Modular'; Type = 'Defender'; Target = 'ASR'; Value = 'Block';   Risk = 'High' }
        @{ Engine = 'Modular'; Type = 'Defender'; Target = 'ASR'; Value = 'Audit';   Risk = 'Low' }

        # Registry rules: Baseline High-risk rules (must precede Medium/Low catch-alls)
        @{ Engine = 'Registry'; PathMatch = '\\ASR\\Rules$'; Value = '1'; Risk = 'High' }
        @{ Engine = 'Registry'; PathMatch = 'WindowsFirewall'; Name = 'EnableFirewall'; Value = '1'; Risk = 'High' }
        @{ Engine = 'Registry'; PathMatch = 'WindowsFirewall'; Name = 'DefaultInboundAction'; Value = '1'; Risk = 'High' }
        @{ Engine = 'Registry'; PathMatch = 'WindowsFirewall'; NameMatch = '^AllowLocal(IPsec)?PolicyMerge$'; Value = '0'; Risk = 'High' }
        @{ Engine = 'Registry'; NameMatch = '^ExtensionInstallBlocklist$'; Value = '*'; Risk = 'High' }
        @{ Engine = 'Registry'; Name = 'DefaultCookiesSetting'; Value = '4'; Risk = 'High' }
        @{ Engine = 'Registry'; PathMatch = 'SCHANNEL\\Protocols'; Risk = 'High' }
        @{ Engine = 'Registry'; Set = 'SqlServer'; NameMatch = '^(ForceEncryption|LoginMode)$'; Risk = 'High' }

        # Registry rules: Browser / Office Medium-risk rules (must precede Set catch-alls)
        @{ Engine = 'Registry'; NameMatch = '^(VBAWarnings|blockcontentexecutionfrominternet|macroruntimescanscope)$'; Risk = 'Medium' }
        @{ Engine = 'Registry'; NameMatch = '^(PasswordManagerEnabled|SyncDisabled|DisableFirefoxAccounts)$'; Risk = 'Medium' }
        @{ Engine = 'Registry'; Name = 'DeveloperToolsAvailability'; Value = '2'; Risk = 'Medium' }
        @{ Engine = 'Registry'; Name = 'DisableDeveloperTools'; Value = '1'; Risk = 'Medium' }
        @{ Engine = 'Registry'; NameMatch = '^(AuthSchemes|EnableOnlineRevocationChecks)$'; Risk = 'Medium' }

        # Registry rules: Baseline defaults by Set
        @{ Engine = 'Registry'; Set = 'Firewall'; Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'Defender'; Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'M365Apps';    Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'Project2016'; Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'IIS';      Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'Exchange';  Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'DotNet4';   Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'DNS';       Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'DHCP';      Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'SqlServer'; Risk = 'Medium' }
        @{ Engine = 'Registry'; Set = 'Edge';     Risk = 'Low' }
        @{ Engine = 'Registry'; Set = 'Chrome';   Risk = 'Low' }
        @{ Engine = 'Registry'; Set = 'Firefox';      Risk = 'Low' }
        @{ Engine = 'Registry'; Set = 'AdobeReader';  Risk = 'Low' }
        @{ Engine = 'Registry'; Set = 'AdobeAcrobat'; Risk = 'Low' }
        @{ Engine = 'Registry'; PathMatch = 'WindowsFirewall';  Risk = 'Medium' }
        @{ Engine = 'Registry'; PathMatch = 'Windows Defender'; Risk = 'Medium' }

        # Registry rules matched by Path / Name (Severity is NOT risk)
        @{ Engine = 'Registry'; NameMatch = '^LmCompatibilityLevel$';                 Risk = 'High' }
        @{ Engine = 'Registry'; NameMatch = '^RestrictNTLM';                          Risk = 'High' }
        @{ Engine = 'Registry'; NameMatch = '^NTLMMin(Client|Server)Sec$';            Risk = 'High' }
        @{ Engine = 'Registry'; NameMatch = '^RestrictAnonymous';                     Risk = 'High' }
        @{ Engine = 'Registry'; PathMatch = 'FipsAlgorithmPolicy';                    Risk = 'High' }
        @{ Engine = 'Registry'; NameMatch = '^(EnableLUA|ConsentPromptBehavior)';     Risk = 'High' }
        @{ Engine = 'Registry'; NameMatch = '^RequireSecuritySignature$';             Risk = 'High' }
        @{ Engine = 'Registry'; NameMatch = '^DisableDomainCreds$';                   Risk = 'High' }
    )

    DefaultRisk = 'Low'
}
