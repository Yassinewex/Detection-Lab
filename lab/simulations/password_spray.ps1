# One wrong password for eight accounts, from one address
foreach ($user in 'alice', 'bilal', 'chaimae', 'driss', 'emma', 'farid', 'ghita', 'hugo') {
    & net.exe use \\127.0.0.1\IPC$ 'Winter2026' /user:$user
}
exit 0
