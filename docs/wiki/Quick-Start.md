# Quick Start

[English](#quick-start-en) · [Български](#бърз-старт-бг)

## Quick Start (EN)

You do not need to know Group Policy or the registry. The tool detects your Windows version and, by default, **only checks** your settings.

**Before you start:** download and extract the repository (for example to `C:\Hardening`) and open PowerShell in that folder. If scripts are blocked, run `Set-ExecutionPolicy Bypass -Scope Process` first (it affects only the current window).

### Step 1: Audit (changes nothing)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\Common\Invoke-Hardening.ps1 -Profile Recommended -ReportDir .\report
```

Open the HTML file in `.\report\` in your browser: it shows what is already compliant and what differs from the STIG, grouped by severity (`CAT1` = most critical).

### Step 2: Review, then apply (optional, as Administrator)

Open PowerShell **as Administrator** and run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\Common\Invoke-Hardening.ps1 -Profile Recommended -Review
```

You get one table of proposed changes with a `Risk` column (`Low` / `Medium` / `High`) and a `Y/N` prompt (default `N`). Answering `Y` applies exactly that list. Before changing anything the tool writes a backup and, on client Windows, creates a System Restore point.

Tips:
- Add `-WhatIf` to any `Apply` to see what would change without changing it.
- Save the list and apply it later: `-Review -SavePlan plan.json -NoPrompt`, then `-ApplyPlan plan.json`.

### Step 3: Roll back if something breaks

After `Apply` the tool prints the backup path and the **exact Rollback command**. Paste it into an Administrator PowerShell window. Details: [Troubleshooting and Rollback](Troubleshooting-and-Rollback).

### Which profile?

| Profile | Use it when |
|---|---|
| `Basic` | you want only the most critical (`CAT1`) checks: the safest start |
| `Recommended` | everyday machines: **best starting point** |
| `Maximum` | you have tested in a VM first: strictest, includes user rights and local accounts |

More in [Profiles and Risk Levels](Profiles-and-Risk-Levels).

> **Warning:** hardening can break access to old NAS devices, legacy SMB shares or old software (SMB signing, NTLMv2 only, lockout after 3 failed logons, 14-character passwords). Audit first and try `Apply` on a test machine.

---

## Бърз старт (БГ)

Не е нужно да познавате групови политики или регистъра. Инструментът сам разпознава версията на Windows и по подразбиране **само проверява** настройките.

**Преди да започнете:** изтеглете и разархивирайте хранилището (например в `C:\Hardening`) и отворете PowerShell в тази папка. Ако скриптовете са блокирани, изпълнете `Set-ExecutionPolicy Bypass -Scope Process` (важи само за текущия прозорец).

### Стъпка 1: Проверка (не променя нищо)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\Common\Invoke-Hardening.ps1 -Profile Recommended -ReportDir .\report -Language bg
```

Отворете HTML файла от `.\report\` в браузъра: виждате кое вече е наред и кое се различава от STIG, по категории (`CAT1` = най-критични).

### Стъпка 2: Преглед и прилагане (по желание, като администратор)

Отворете PowerShell **като администратор** и изпълнете:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Microsoft\Common\Invoke-Hardening.ps1 -Profile Recommended -Review -Language bg
```

Виждате една таблица с предложените промени и колона `Risk` (`Low` / `Medium` / `High`), последвана от въпрос `Y/N` (по подразбиране `N`). С `Y` се прилага точно този списък. Преди промяната се прави резервно копие, а на клиентски Windows и точка за възстановяване на системата.

Съвети:
- Добавете `-WhatIf` към всяко `Apply`, за да видите какво би се променило, без да се променя.
- Запазете списъка и го приложете по-късно: `-Review -SavePlan plan.json -NoPrompt`, после `-ApplyPlan plan.json`.

### Стъпка 3: Връщане, ако нещо се счупи

След `Apply` инструментът показва пътя до резервното копие и **точната команда за Rollback**. Поставете я в PowerShell, отворен като администратор. Подробности: [Troubleshooting and Rollback](Troubleshooting-and-Rollback).

### Кой профил?

| Профил | Кога |
|---|---|
| `Basic` | само най-критичните (`CAT1`) проверки: най-безопасното начало |
| `Recommended` | за ежедневни компютри: **най-добрата отправна точка** |
| `Maximum` | след тест във виртуална машина: най-строг, включва права на потребители и локални акаунти |

> **Внимание:** закаляването може да спре достъпа до стари NAS устройства, стари SMB споделяния или стар софтуер (SMB подписване, само NTLMv2, заключване след 3 грешни пароли, пароли от 14 знака). Първо направете проверка и опитайте `Apply` на тестов компютър.
