Set-StrictMode -Version Latest

function Assert-LabMachine {
    <# .SYNOPSIS Stops unless this is Windows PowerShell as administrator, on a machine the user said is a lab. #>
    param([switch]$Confirmed)
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Open PowerShell as administrator.' }
    if (-not $Confirmed) { throw 'Use a virtual machine made for tests, never a computer in service. Add -LabMachine to confirm.' }
}

function Write-Step {
    param([Parameter(Mandatory)][string]$Text)
    Write-Information "[$(Get-Date -Format HH:mm:ss)] $Text" -InformationAction Continue
}

function Get-UtcNow { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }

function Save-Json {
    param([Parameter(Mandatory)]$Value, [Parameter(Mandatory)][string]$Path)
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    [IO.File]::WriteAllText($full, (ConvertTo-Json -InputObject $Value -Depth 5), (New-Object Text.UTF8Encoding $false))
    $full
}

Export-ModuleMember -Function *
