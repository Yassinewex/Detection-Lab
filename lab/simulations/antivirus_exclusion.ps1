# Asks the antivirus to ignore a folder that does not exist, then puts the setting back
$folder = 'C:\LabFolderThatDoesNotExist'
& powershell.exe -NoProfile -Command "Add-MpPreference -ExclusionPath '$folder'; Remove-MpPreference -ExclusionPath '$folder'"
exit 0
