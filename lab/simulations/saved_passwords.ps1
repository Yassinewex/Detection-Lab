# Opens the vault and counts what it contains. No password is shown or kept.
try {
    $null = [Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType = WindowsRuntime]
    $vault = New-Object Windows.Security.Credentials.PasswordVault
    "Entries: $($vault.RetrieveAll().Count)"
} catch { "The vault is not available here: $($_.Exception.Message)" }
