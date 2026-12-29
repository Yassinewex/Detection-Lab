# A value that would start a script at the next sign-in. Deleted at once.
$key = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
if (-not (Test-Path $key)) { New-Item $key -Force }
New-ItemProperty -Path $key -Name 'LabUpdater' -Value 'powershell.exe -NoProfile -File C:\Users\Public\lab.ps1' -Force
Remove-ItemProperty -Path $key -Name 'LabUpdater'
