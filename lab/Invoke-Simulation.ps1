<#
.SYNOPSIS
    Step 2. Plays harmless versions of known attacks and writes down when each one ran.
.DESCRIPTION
    Each file in the simulations folder leaves the same traces as an attack, without the damage,
    and removes what it created. A period of ordinary work is played first, to look for false alarms.
.EXAMPLE
    .\Invoke-Simulation.ps1 -LabMachine
.EXAMPLE
    .\Invoke-Simulation.ps1 -LabMachine -Name brute_force, run_key
.PARAMETER IncludeLogClearing
    Also clears the real Security log of this machine, before anything else.
#>
[CmdletBinding()]
param(
    [switch]$LabMachine,
    [string[]]$Name = '*',
    [switch]$IncludeLogClearing,
    [string]$Path = '.\run.json',
    [ValidateRange(1, 60)][int]$Pause = 3
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.psm1') -Force
Assert-LabMachine -Confirmed:$LabMachine

$folder = Join-Path $PSScriptRoot 'simulations'
$files = @(Get-ChildItem $folder -Filter *.ps1 | Sort-Object Name | Where-Object { $n = $_.BaseName; $Name | Where-Object { $n -like $_ } })
if (-not $files) { throw "No simulation named $($Name -join ', ')." }
# The log is cleared first, so that nothing else is lost, then comes the ordinary work
$first = 'security_log_cleared', 'ordinary_work'
$files = @($first | ForEach-Object { $n = $_; $files | Where-Object BaseName -EQ $n }) + @($files | Where-Object BaseName -NotIn $first)
if (-not $IncludeLogClearing) { $files = @($files | Where-Object BaseName -NE 'security_log_cleared') }

$steps = foreach ($file in $files) {
    Write-Step $file.BaseName
    $step = [ordered]@{ id = $file.BaseName; start = Get-UtcNow; end = $null; error = $null }
    try { & $file.FullName | Out-Null } catch { $step.error = "$_"; Write-Warning "$($file.BaseName): $_" }
    Start-Sleep -Seconds $Pause
    $step.end = Get-UtcNow
    $step
}
$run = [ordered]@{
    system = (Get-CimInstance Win32_OperatingSystem).Caption
    build  = "$([Environment]::OSVersion.Version)"
    steps  = @($steps)
}
Write-Step "Saved in $(Save-Json $run $Path)"
if (@($steps | Where-Object { $_.error })) { exit 1 }
