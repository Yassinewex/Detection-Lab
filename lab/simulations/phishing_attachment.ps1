# What happens after someone opens a script received by email. The script only writes a sentence.
$folder = Join-Path $env:USERPROFILE 'Downloads'
if (-not (Test-Path $folder)) { New-Item $folder -ItemType Directory }
$file = Join-Path $folder 'invoice_2026.vbs'
Set-Content $file 'CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -Command Write-Output invoice", 0, True' -Encoding Ascii
try { & wscript.exe //B //Nologo $file | Out-Null } finally { Start-Sleep 2; Remove-Item $file }
exit 0
