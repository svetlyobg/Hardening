<#
.SYNOPSIS
  Child-process launcher for the Hardening WPF GUI.
  Reads a JSON job file ({ Script, Parameters, ResultPath }) and invokes the target script
  with UTF-8 stdout/stderr encoding so both PowerShell 5.1 and 7 round-trip Bulgarian text cleanly.
#>
param(
    [Parameter(Mandatory)][string]$JobFile
)
$ErrorActionPreference = 'Stop'

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
try {
    [Console]::OutputEncoding = $utf8NoBom
    [Console]::InputEncoding = $utf8NoBom
} catch {
    # Non-console hosts may not expose a console handle
    $null = $_
}
$OutputEncoding = $utf8NoBom

function ConvertTo-GuiJobHashtable {
    param($Object)
    $ht = @{}
    if ($null -eq $Object) { return $ht }
    foreach ($prop in $Object.PSObject.Properties) {
        $val = $prop.Value
        if ($null -eq $val) { continue }
        if ($val -is [bool]) {
            if ($val) { $ht[$prop.Name] = $true }
            continue
        }
        if ($val -is [System.Collections.IEnumerable] -and -not ($val -is [string])) {
            $arr = @($val | ForEach-Object { if ($null -ne $_) { "$_" } })
            if ($arr.Count -gt 0) {
                $ht[$prop.Name] = [string[]]$arr
            }
            continue
        }
        $ht[$prop.Name] = $val
    }
    return $ht
}

try {
    if (-not (Test-Path -LiteralPath $JobFile -PathType Leaf)) {
        throw "Job file not found: $JobFile"
    }
    $raw = [IO.File]::ReadAllText($JobFile, [System.Text.Encoding]::UTF8)
    $job = $raw | ConvertFrom-Json -ErrorAction Stop
    if ($null -eq $job -or [string]::IsNullOrWhiteSpace("$($job.Script)")) {
        throw 'Job file is missing the Script property.'
    }
    $scriptPath = "$($job.Script)"
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "Target script not found: $scriptPath"
    }

    $paramsObj = if ($job.PSObject.Properties.Name -contains 'Parameters') { $job.Parameters } else { $null }
    $splat = ConvertTo-GuiJobHashtable -Object $paramsObj

    if ($job.PSObject.Properties.Name -contains 'ResultPath' -and -not [string]::IsNullOrWhiteSpace("$($job.ResultPath)")) {
        $result = & $scriptPath @splat
        $resPath = "$($job.ResultPath)"
        $resDir = Split-Path -Parent $resPath
        if ($resDir -and -not (Test-Path -LiteralPath $resDir)) {
            New-Item -ItemType Directory -Force -Path $resDir | Out-Null
        }
        $json = $result | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($resPath, $json, $utf8NoBom)
    } else {
        & $scriptPath @splat
    }

    # The engines report failure by throwing (caught below), not by exit code. $LASTEXITCODE here
    # would only hold the last native tool they ran (auditpol, secedit, icacls...), so ignore it.
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    if ($_.ScriptStackTrace) {
        [Console]::Error.WriteLine($_.ScriptStackTrace)
    }
    exit 1
}
