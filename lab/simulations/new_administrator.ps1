# A new account that becomes administrator. Disabled from the start, deleted at the end.
$bytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$secret = New-Object Security.SecureString
foreach ($c in "Aa1!$([Convert]::ToBase64String($bytes))".ToCharArray()) { $secret.AppendChar($c) }
New-LocalUser -Name 'labintruder' -Password $secret -Disabled
try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'labintruder' }
finally { Remove-LocalUser -Name 'labintruder' }
