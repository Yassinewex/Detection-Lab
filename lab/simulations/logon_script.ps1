# A value that would start a script at the next sign-in. Deleted at once.
New-ItemProperty -Path 'HKCU:\Environment' -Name 'UserInitMprLogonScript' -Value 'C:\Users\Public\lab.cmd' -Force
Remove-ItemProperty -Path 'HKCU:\Environment' -Name 'UserInitMprLogonScript'
