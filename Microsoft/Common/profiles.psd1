# Hardening profiles and data-driven risk classification.
#
# Profile structure:
#   Profiles.<Name>.Severity   : allowed values CAT1, CAT2, CAT3
#   Profiles.<Name>.PolicyType : allowed values Audit, Account, Right
#   Profiles.<Name>.RuleType   : allowed modular provider names (e.g. Service, Feature, Firewall,
#                                Defender, SecurityState, LocalAccount, Script)
#
# RiskRules matching semantics:
#   - A per-row 'Risk' column in a CSV (Low / Medium / High) ALWAYS overrides RiskRules.
#   - Rules in RiskRules are evaluated top-to-bottom; the FIRST matching rule wins.
#   - All keys inside a rule (except 'Risk') must match (logical AND).
#   - Exact keys (Engine, Type, Target, Property, Value, Severity, Name, Path) use
#     case-insensitive equality (-ieq).
#   - *Match keys (PathMatch, NameMatch, ValueMatch, TargetMatch, PropertyMatch) use
#     case-insensitive regular expressions (-imatch).
#   - If no rule matches, DefaultRisk is used.

@{
    Profiles = @{
        Basic = @{
            Description = @{
                en = 'CAT1 registry rules, Audit policy, and standard modular checks'
                bg = 'CAT1 регистрови правила, политика за одит и стандартни модулни проверки'
            }
            Severity   = @('CAT1')
            PolicyType = @('Audit')
            RuleType   = @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState')
        }
        Recommended = @{
            Description = @{
                en = 'CAT1+CAT2 registry rules, Audit+Account policy, and standard modular checks'
                bg = 'CAT1+CAT2 регистрови правила, Audit+Account политики и стандартни модулни проверки'
            }
            Severity   = @('CAT1', 'CAT2')
            PolicyType = @('Audit', 'Account')
            RuleType   = @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState')
        }
        Maximum = @{
            Description = @{
                en = 'All CAT1-CAT3 rules, including opt-in types (Right, LocalAccount, Script)'
                bg = 'Всички CAT1-CAT3 правила, вкл. opt-in типовете (Right, LocalAccount, Script)'
            }
            Severity   = @('CAT1', 'CAT2', 'CAT3')
            PolicyType = @('Audit', 'Account', 'Right')
            RuleType   = @('Service', 'Feature', 'Firewall', 'Defender', 'SecurityState', 'LocalAccount', 'Script')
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
