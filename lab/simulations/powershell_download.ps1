# PowerShell runs a script taken from a small web server on this computer. The script only gives the date.
$job = Start-Job {
    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add('http://127.0.0.1:8099/')
    $listener.Start()
    $request = $listener.GetContext()
    $body = [Text.Encoding]::UTF8.GetBytes('Get-Date')
    $request.Response.OutputStream.Write($body, 0, $body.Length)
    $request.Response.Close()
    $listener.Stop()
}
Start-Sleep -Seconds 4
& powershell.exe -NoProfile -Command "Invoke-Expression (New-Object Net.WebClient).DownloadString('http://127.0.0.1:8099/date.ps1')"
$job | Wait-Job -Timeout 5 | Out-Null
$job | Remove-Job -Force
exit 0
