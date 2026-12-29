<#
.SYNOPSIS
    Step 1. Turns on the logs that the rules read.
.DESCRIPTION
    Audit policy, command line in process events, PowerShell script logging, and Sysmon if its program is given.
.EXAMPLE
    .\Enable-Telemetry.ps1 -LabMachine -SysmonPath C:\Tools\Sysmon64.exe
#>
[CmdletBinding()]
param(
    [switch]$LabMachine,
    [string]$SysmonPath
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.psm1') -Force
Assert-LabMachine -Confirmed:$LabMachine

Write-Step 'Audit policy'
# These IDs are the same in every language of Windows
$audit = [ordered]@{
    'Logon'                    = '{0CCE9215-69AE-11D9-BED3-505054503030}'
    'Process creation'         = '{0CCE922B-69AE-11D9-BED3-505054503030}'
    'User accounts'            = '{0CCE9235-69AE-11D9-BED3-505054503030}'
    'Security groups'          = '{0CCE9237-69AE-11D9-BED3-505054503030}'
    'Kerberos service tickets' = '{0CCE9240-69AE-11D9-BED3-505054503030}'
    'Directory access'         = '{0CCE923B-69AE-11D9-BED3-505054503030}'
    'Scheduled tasks'          = '{0CCE9227-69AE-11D9-BED3-505054503030}'
    'Registry keys'            = '{0CCE921E-69AE-11D9-BED3-505054503030}'
    'Handles on processes'     = '{0CCE921F-69AE-11D9-BED3-505054503030}'
    'Database of passwords'    = '{0CCE9220-69AE-11D9-BED3-505054503030}'
}
foreach ($name in $audit.Keys) {
    & auditpol.exe /set /subcategory:$($audit[$name]) /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE) { throw "The audit of '$name' could not be turned on." }
}

Write-Step 'Command lines and PowerShell scripts'
$values = @(
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging')
)
foreach ($v in $values) {
    if (-not (Test-Path $v[0])) { New-Item -Path $v[0] -Force | Out-Null }
    New-ItemProperty -Path $v[0] -Name $v[1] -Value 1 -PropertyType DWord -Force | Out-Null
}

Write-Step 'Log size'
foreach ($log in 'Security', 'Microsoft-Windows-PowerShell/Operational') {
    & wevtutil.exe sl $log /ms:268435456
    if ($LASTEXITCODE) { throw "The size of the log '$log' could not be changed." }
}

if ($SysmonPath) {
    Write-Step 'Sysmon'
    $signature = Get-AuthenticodeSignature -FilePath $SysmonPath
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "$SysmonPath is not signed by Microsoft."
    }
    $config = Join-Path $PSScriptRoot 'sysmon.xml'
    $installed = Get-Service -Name ([IO.Path]::GetFileNameWithoutExtension($SysmonPath)) -ErrorAction SilentlyContinue
    $arguments = if ($installed) { @('-c', $config) } else { @('-accepteula', '-i', $config) }
    $p = Start-Process -FilePath $SysmonPath -ArgumentList $arguments -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode) { throw "Sysmon stopped with code $($p.ExitCode)." }
    & wevtutil.exe sl 'Microsoft-Windows-Sysmon/Operational' /ms:268435456
}
else {
    Write-Step 'Sysmon not given: the rules about the registry, DNS and memory access will see nothing.'
}
Write-Step 'Logs are ready'
