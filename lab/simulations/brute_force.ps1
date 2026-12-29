# Eight wrong passwords for one account
foreach ($n in 1..8) { & net.exe use \\127.0.0.1\IPC$ "wrong-$n" /user:labvictim }
exit 0
