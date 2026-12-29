# Turns off one small part of the audit policy (removable storage), then puts it back
$part = '{0CCE9245-69AE-11D9-BED3-505054503030}'
$before = (& auditpol.exe /get /subcategory:$part /r | ConvertFrom-Csv).'Inclusion Setting'
& auditpol.exe /set /subcategory:$part /success:disable /failure:disable
if ($before -match 'Success') { & auditpol.exe /set /subcategory:$part /success:enable }
if ($before -match 'Failure') { & auditpol.exe /set /subcategory:$part /failure:enable }
