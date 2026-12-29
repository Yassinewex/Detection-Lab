# Clears a log created for this test. The real logs are not touched.
if (-not [Diagnostics.EventLog]::SourceExists('LabSource')) { New-EventLog -LogName 'LabLog' -Source 'LabSource' }
try {
    Write-EventLog -LogName 'LabLog' -Source 'LabSource' -EventId 1 -Message 'Something to clear'
    Clear-EventLog -LogName 'LabLog'
}
finally { Remove-EventLog -LogName 'LabLog' }
