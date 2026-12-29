# Ordinary work of a user and an administrator. No rule should react to it.
Get-Service | Where-Object Status -EQ 'Running' | Select-Object -First 5
Get-ChildItem $env:ProgramFiles
& ipconfig.exe /all
& powershell.exe -NoProfile -Command 'Get-Date'
& schtasks.exe /query /tn '\Microsoft\Windows\Defrag\ScheduledDefrag'
& netsh.exe advfirewall show currentprofile
& reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' /v ProductName
& vssadmin.exe list shadows
& certutil.exe -hashfile "$env:SystemRoot\System32\notepad.exe" SHA256
[Net.Dns]::GetHostName()
$text = Join-Path $env:TEMP 'notes.txt'
Set-Content $text 'Meeting on Monday'
& cmd.exe /c type $text
Remove-Item $text
exit 0
