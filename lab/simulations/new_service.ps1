# A service that would run a command. Never started, deleted at once.
New-Service -Name 'LabService' -BinaryPathName "$env:SystemRoot\System32\cmd.exe /c echo lab" -StartupType Manual
& sc.exe delete LabService
