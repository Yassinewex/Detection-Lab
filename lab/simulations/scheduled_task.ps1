# A task that would run PowerShell in 2030. Deleted at once.
& schtasks.exe /create /tn 'LabUpdater' /tr 'powershell.exe -NoProfile -Command Get-Date' /sc once /st 23:59 /sd 01/01/2030 /f
$code = $LASTEXITCODE
& schtasks.exe /delete /tn 'LabUpdater' /f
exit $code
