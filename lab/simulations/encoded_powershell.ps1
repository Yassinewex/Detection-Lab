# The hidden command only writes a sentence
$command = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'Hello from the lab'"))
& powershell.exe -NoProfile -EncodedCommand $command
