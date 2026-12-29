<#
.SYNOPSIS
    Step 3. Saves the events of the simulation in a JSON file for the detection engine.
.EXAMPLE
    .\Export-Events.ps1 -Run .\run.json -Path .\events.json
#>
[CmdletBinding()]
param(
    [string]$Run = '.\run.json',
    [string]$Path = '.\events.json'
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.psm1') -Force

$steps = @((Get-Content -Raw -Encoding UTF8 $Run | ConvertFrom-Json).steps)
$from = ([datetime]$steps[0].start).ToLocalTime().AddSeconds(-1)
$until = ([datetime]$steps[-1].end).ToLocalTime().AddSeconds(5)
$wanted = [ordered]@{
    'Security'                                 = 1102, 4624, 4625, 4656, 4662, 4663, 4688, 4698, 4702, 4720, 4728, 4732, 4756, 4769
    'System'                                   = 104, 7045
    'Microsoft-Windows-PowerShell/Operational' = , 4104
    'Microsoft-Windows-Sysmon/Operational'     = 1, 3, 7, 8, 9, 10, 11, 12, 13, 19, 20, 21, 22
}
$events = foreach ($log in $wanted.Keys) {
    if (-not (Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue)) { Write-Step "No log named $log"; continue }
    $found = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $wanted[$log]; StartTime = $from; EndTime = $until } -ErrorAction SilentlyContinue)
    Write-Step "$($found.Count) events in $log"
    foreach ($e in $found) {
        $item = [ordered]@{
            Channel       = $log
            Provider_Name = $e.ProviderName
            EventID       = $e.Id
            TimeCreated   = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            Computer      = $e.MachineName
        }
        foreach ($d in @(([xml]$e.ToXml()).SelectNodes("//*[local-name()='EventData']/*[@Name]"))) { $item[$d.Name] = $d.InnerText }
        $item
    }
}
Write-Step "Saved in $(Save-Json @($events) $Path)"
