# certutil asks for a file at an address of this computer where nothing answers
& certutil.exe -urlcache -split -f http://127.0.0.1:8098/file.txt "$env:TEMP\file.txt"
Remove-Item "$env:TEMP\file.txt" -ErrorAction SilentlyContinue
exit 0
