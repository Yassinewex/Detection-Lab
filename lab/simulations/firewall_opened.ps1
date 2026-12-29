# Opens a port that nobody uses, then closes it
& netsh.exe advfirewall firewall add rule name="LabRule" dir=in action=allow protocol=TCP localport=59999
& netsh.exe advfirewall firewall delete rule name="LabRule"
