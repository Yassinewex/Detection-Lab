# Someone clicks a link in a phishing email. The name ends with .example, which never exists on the internet.
& powershell.exe -NoProfile -Command "try { [Net.Dns]::GetHostAddresses('secure-login.northbank-verify.example') } catch { 'not found' }"
exit 0
