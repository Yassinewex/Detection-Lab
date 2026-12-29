# A script that contains a false sign-in window. It is written in the log, but the window is never opened.
& powershell.exe -NoProfile -Command 'if ($env:LAB_NEVER) { $Host.UI.PromptForCredential("Windows", "Sign in again", "", "") }; "Not opened"'
