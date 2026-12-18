@{
    ReadmeBody = @'
Intune / Azure Arc експорт ({0}, {1})
=============================================
Общо правила: {2} | OMA-URI (CSP): {3} | Без директен CSP (чрез Remediation скрипт): {4}

Файлове:
- intune-custom-profile.json  : Microsoft Graph JSON профил (#microsoft.graph.windows10CustomConfiguration)
- oma-uri-settings.csv        : Списък на OMA-URI настройките за ръчно въвеждане в Intune портала
- unmapped-rules.csv          : Правила без директен Policy CSP (прилагат се чрез Remediation скрипта)
- Detect-Hardening.ps1        : Скрипт за проверка (Intune Remediations / Azure Arc)
- Remediate-Hardening.ps1     : Скрипт за прилагане (Intune Remediations / Azure Arc)
'@
    ReadmeWaived = @'

Пропуснати поради активно изключение (exceptions.csv): {0} правила - вижте waived-rules.csv.
Профилът не изтича заедно с изключението: експортирайте отново след датата Expires, за да се прилага правилото.
'@
    ExportReady = 'Intune експортът е готов в: {0} (OMA-URI: {1}, Remediation скриптове: {2} правила)'
    WaivedNote  = 'Пропуснати поради активно изключение: {0} правила (waived-rules.csv). Експортирайте отново след изтичането им.'
}
