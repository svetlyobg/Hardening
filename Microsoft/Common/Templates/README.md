# Report templates

> **БГ:** `report-template.docx` е шаблон в Word за доклад от оценка на уязвимостите (корица, съдържание, обхват, обобщение, слабости, диаграми). Направен е от ръчно писан доклад, като всички данни на клиента са заменени с полета `{{...}}`. Генераторът, който ще попълва полетата от резултатите на одита, още не е написан: засега шаблонът може да се попълва на ръка. Логото „YOUR LOGO“ в горния колонтитул се заменя с вашето.

`report-template.docx` is a Word template for a vulnerability assessment report: cover page, table of contents, scope, executive summary, strengths and weaknesses, charts by severity and the list of scan files. It was built from a hand-written report, with all client data replaced by `{{fields}}`.

The generator that fills it from audit results is not written yet. Until then, the template can be filled in by hand in Word.

## Fields

| Field | Where | Meaning |
|---|---|---|
| `{{ClientName}}` | cover, footer, text | the assessed organisation |
| `{{ReportTitle}}` | cover, footer, scope | e.g. `Vulnerability Assessment` |
| `{{ReportDate}}`, `{{ProjectName}}`, `{{Author}}`, `{{Version}}` | cover | document details |
| `{{AssessorName}}`, `{{AssessorTagline}}` | header, text | the company that performs the assessment |
| `{{AssessmentStart}}`, `{{AssessmentEnd}}` | overview, summary | assessment dates |
| `{{ComplianceScore}}` | executive summary | overall score, e.g. `32.38%` |
| `{{SecurityStrengths}}` | Security Strengths | free text |

## Repeated parts

A **table row** or **paragraph** that contains `{{Collection.Field}}` is repeated once for each item of that collection.

| Collection | Fields | Repeats |
|---|---|---|
| `ClientContact`, `AssessorContact` | `Name`, `Title`, `Phone`, `Email` | contact table rows |
| `Finding` | `Id`, `Title`, `Description`, `Recommendation` | rows of the High severity table |
| `LowRisk`, `MediumRisk`, `HighRisk` | `Title`, `Description` | paragraphs under Security Weaknesses |
| `Machine` | see below | scope table rows |

Several elements that repeat together sit between block markers: `{{#Machine}}` … `{{/Machine}}` and `{{#Report}}` … `{{/Report}}`. The marker paragraphs are removed in the output.

- `Machine` fields: `DisplayName`, `Role`, `HostName`, `OperatingSystem`, `OsVersion`, `Domain`, `Fqdn`, `Processor`, `ProcessorArchitecture`, `ProcessorSpeed`, `PhysicalMemory`, `Manufacturer`, `Model`, `SerialNumber`, `BiosVersion`, `Interfaces`, `IpAddress`, `MacAddress`.
- `Report` fields: `Name`, `Path` (scan result files given to the client).

## Charts

- **Figure 1** (inside the second `{{#Machine}}` block) is a pie chart of failed controls per machine by CAT I / II / III.
- **Figure 2** is the summary bar chart: Opened, Remediated, Not Reviewed/Applicable and Total by CAT I / II / III.

Both are native Word charts with all values set to 0. Edit them in Word with **Chart Design → Edit Data**.

## Notes

- The table of contents and the lists of tables and figures update with **References → Update Table**, or by pressing F9 after Ctrl+A.
- The report must not be committed once it is filled in: it holds client data. Keep filled reports in a git-ignored folder such as `Microsoft/reports/`.
