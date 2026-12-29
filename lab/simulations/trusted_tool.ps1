# InstallUtil is asked to run a file that does not exist: nothing is run, but the command is recorded
$tool = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe'
& $tool /logfile= /LogToConsole=false /U C:\Users\Public\lab_missing.dll
