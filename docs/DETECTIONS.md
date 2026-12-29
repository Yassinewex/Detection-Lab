# What the rules detect

This page is written by `python -m detectionlab pages`, from the rules themselves.

## Getting in

### Document or script file starts a command line

Word, Excel, Outlook or a script file starts PowerShell or cmd. This is what a bad attachment does when someone opens it.

- **Level:** high · **ATT&CK:** [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) · **Rule:** [`rules/execution/document_or_script_starts_shell.yml`](../rules/execution/document_or_script_starts_shell.yml)
- **Can also be:** Sign-in scripts and old business macros
- **What to do:** Isolate the computer, find the email that brought the file and delete it from the other mailboxes.
- **Tested with:** Bad attachment opened (live); VBS file that starts Empire (recorded); Help file that starts a command (recorded)

## Running code

### PowerShell with a hidden (encoded) command

PowerShell starts with a command written in Base64, so that nobody can read it at first sight.

- **Level:** medium · **ATT&CK:** [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1027.010](https://attack.mitre.org/techniques/T1027/010/) · **Rule:** [`rules/execution/encoded_powershell.yml`](../rules/execution/encoded_powershell.yml)
- **Can also be:** Deployment and management tools
- **What to do:** Decode the Base64 text (UTF-16) to read the command, then look at the program that started it.
- **Tested with:** PowerShell with a hidden command (live); Empire through ShellWindows (recorded)

### PowerShell downloads code and runs it

A script takes code from the network and runs it directly in memory, without saving a file.

- **Level:** high · **ATT&CK:** [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1105](https://attack.mitre.org/techniques/T1105/) · **Rule:** [`rules/execution/powershell_download.yml`](../rules/execution/powershell_download.yml)
- **Can also be:** Installers such as Chocolatey
- **What to do:** Get the code from the same address in a safe place, or from event 4104, and look for what it did next.
- **Tested with:** PowerShell runs code from the network (live)

### Program started through WMI

The WMI service starts a program. Attackers use it to run commands on another computer.

- **Level:** medium · **ATT&CK:** [T1047](https://attack.mitre.org/techniques/T1047/) · **Rule:** [`rules/execution/remote_wmi_command.yml`](../rules/execution/remote_wmi_command.yml)
- **Can also be:** Inventory and management tools such as SCCM
- **What to do:** Look for a network sign-in (event 4624, type 3) just before, to find the computer it came from.
- **Tested with:** Remote command through WMI (recorded); Remote MSBuild through WMI (recorded); Remote command with SharpWMI (recorded); Remote command through WinRM automation (recorded)

### New service with a program copied into the Windows folder

A new service runs a single program placed directly in the Windows or System32 folder. PsExec and similar tools copy their program there.

- **Level:** medium · **ATT&CK:** [T1543.003](https://attack.mitre.org/techniques/T1543/003/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/) · **Rule:** [`rules/persistence/service_in_windows_folder.yml`](../rules/persistence/service_in_windows_folder.yml)
- **Can also be:** Sysmon and other administration tools
- **What to do:** Ask who installed it. If nobody did, keep the program for analysis, delete the service and look for the computer it came from.
- **Tested with:** Service created on another computer with SharpSC (recorded)

### New service that runs a command

A new Windows service starts a command line instead of a normal program. PsExec-like tools do this to run commands on other computers.

- **Level:** high · **ATT&CK:** [T1543.003](https://attack.mitre.org/techniques/T1543/003/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/) · **Rule:** [`rules/persistence/service_runs_command.yml`](../rules/persistence/service_runs_command.yml)
- **Can also be:** Some installers
- **What to do:** Stop and delete the service. If it came from another computer, that computer is compromised too.
- **Tested with:** Service that runs a command (live); Remote service in the style of PsExec (recorded); Remote service with smbexec (recorded)

## Staying in

### Account added to the administrators

An account became a member of the local Administrators group or of Domain Admins.

- **Level:** high · **ATT&CK:** [T1098.007](https://attack.mitre.org/techniques/T1098/007/) · **Rule:** [`rules/persistence/added_to_administrators.yml`](../rules/persistence/added_to_administrators.yml)
- **Can also be:** A planned change of rights
- **What to do:** Remove the account from the group if the change was not planned, then look at what it did.
- **Tested with:** New account that becomes administrator (live)

### Script added to the user's sign-in

A registry value starts a script each time the user signs in. Almost nobody uses this value today.

- **Level:** high · **ATT&CK:** [T1037.001](https://attack.mitre.org/techniques/T1037/001/) · **Rule:** [`rules/persistence/logon_script.yml`](../rules/persistence/logon_script.yml)
- **Can also be:** Very old sign-in scripts
- **What to do:** Read the script, then delete the value.
- **Tested with:** Script added to the user's sign-in (live); Script added to the sign-in (recorded)

### New local account

A user account was created on this computer.

- **Level:** medium · **ATT&CK:** [T1136.001](https://attack.mitre.org/techniques/T1136/001/) · **Rule:** [`rules/persistence/new_local_account.yml`](../rules/persistence/new_local_account.yml)
- **Can also be:** An administrator who creates an account
- **What to do:** Ask the administrator named in the event. Disable the account if nobody knows it.
- **Tested with:** New account that becomes administrator (live); Hidden account created through WMI (recorded)

### Program started at each sign-in (Run key)

A registry value was added to start a script, or a file from a user folder, at each sign-in.

- **Level:** medium · **ATT&CK:** [T1547.001](https://attack.mitre.org/techniques/T1547/001/) · **Rule:** [`rules/persistence/run_key.yml`](../rules/persistence/run_key.yml)
- **Can also be:** Some applications installed for one user
- **What to do:** Delete the value and keep the file it starts for analysis.
- **Tested with:** Script started at each sign-in (live); Run key written by Empire (recorded); Run key written without administrator rights (recorded)

### Scheduled task written with a command

A task that runs a command line was created or changed, on this computer or from another one. It also sees tasks made without schtasks.exe.

- **Level:** medium · **ATT&CK:** [T1053.005](https://attack.mitre.org/techniques/T1053/005/) · **Rule:** [`rules/persistence/scheduled_task_changed.yml`](../rules/persistence/scheduled_task_changed.yml)
- **Can also be:** Software updates and administration scripts
- **What to do:** Read the action of the task. Compare an existing Windows task with the same task on a healthy computer.
- **Tested with:** Scheduled task that runs PowerShell (live); Scheduled task changed on a remote computer (recorded)

### Scheduled task that runs a script

A task was created to run a script or a file from a folder where any user can write.

- **Level:** medium · **ATT&CK:** [T1053.005](https://attack.mitre.org/techniques/T1053/005/) · **Rule:** [`rules/persistence/scheduled_task_script.yml`](../rules/persistence/scheduled_task_script.yml)
- **Can also be:** Software updates and administration scripts
- **What to do:** Read the action of the task, delete it, and keep the file it runs for analysis.
- **Tested with:** Scheduled task that runs PowerShell (live); Scheduled task created by Empire (recorded); Scheduled task on a remote computer (recorded); Scheduled task created and started by Empire (recorded)

### Existing service told to run something else

The command of an existing Windows service was replaced. The service keeps its trusted name but starts another program.

- **Level:** high · **ATT&CK:** [T1543.003](https://attack.mitre.org/techniques/T1543/003/) · **Rule:** [`rules/persistence/service_changed.yml`](../rules/persistence/service_changed.yml)
- **Can also be:** Repair or update of a program by its installer
- **What to do:** Put the original command of the service back and look at the program it was told to start.
- **Tested with:** Fax service changed (recorded)

### Hidden task in WMI

WMI was told to start something each time a given event happens. It is a discreet way to stay on a computer.

- **Level:** high · **ATT&CK:** [T1546.003](https://attack.mitre.org/techniques/T1546/003/) · **Rule:** [`rules/persistence/wmi_subscription.yml`](../rules/persistence/wmi_subscription.yml)
- **Can also be:** Some hardware monitoring tools
- **What to do:** List the filters and consumers in root\\subscription, then delete the ones nobody knows.
- **Tested with:** Script hidden in WMI from another computer (recorded); Script hidden in WMI by Empire (recorded)

## Getting more rights

### Administrator prompt bypassed

A registry key read by a trusted Windows program was changed, so that it starts something else with administrator rights and no prompt.

- **Level:** high · **ATT&CK:** [T1548.002](https://attack.mitre.org/techniques/T1548/002/) · **Rule:** [`rules/privilege_escalation/uac_bypass_registry.yml`](../rules/privilege_escalation/uac_bypass_registry.yml)
- **Can also be:** None expected
- **What to do:** Delete the key and look at the program named in its value.
- **Tested with:** Administrator prompt bypassed with fodhelper (recorded)

## Hiding

### Code injected into another program

A program starts a thread inside another one, to hide behind a trusted name.

- **Level:** high · **ATT&CK:** [T1055](https://attack.mitre.org/techniques/T1055/) · **Rule:** [`rules/stealth/code_injected.yml`](../rules/stealth/code_injected.yml)
- **Can also be:** Debuggers and screen readers
- **What to do:** Keep a copy of the memory of the target program, then isolate the computer.
- **Tested with:** DLL injected with mavinject (recorded); DLL injected by Empire (recorded); Program injected by Empire (recorded); Code injected with wuauclt (recorded); Code injected by PurpleSharp (recorded)

### Trusted Windows tool runs an unknown file

InstallUtil, CMSTP, the control panel, MSBuild or Register-CimProvider is used to run a file. The program is signed by Microsoft, so simple filters let it pass.

- **Level:** high · **ATT&CK:** [T1218.002](https://attack.mitre.org/techniques/T1218/002/), [T1218.003](https://attack.mitre.org/techniques/T1218/003/), [T1218.004](https://attack.mitre.org/techniques/T1218/004/), [T1127.001](https://attack.mitre.org/techniques/T1127/001/) · **Rule:** [`rules/stealth/trusted_tool_runs_file.yml`](../rules/stealth/trusted_tool_runs_file.yml)
- **Can also be:** Developers who build in their own folder; Installation of a VPN profile
- **What to do:** Keep the file named in the command line for analysis, and find who put it there.
- **Tested with:** InstallUtil runs an unknown file (live); InstallUtil runs Covenant (recorded); CMSTP passes the administrator prompt (recorded); Control panel runs a file (recorded); Register-CimProvider loads a DLL (recorded)

### Windows tool used to run outside code

A program that comes with Windows (mshta, regsvr32, wmic) is given a web address or a script. It is trusted, so it passes simple filters.

- **Level:** high · **ATT&CK:** [T1218.005](https://attack.mitre.org/techniques/T1218/005/), [T1218.010](https://attack.mitre.org/techniques/T1218/010/), [T1220](https://attack.mitre.org/techniques/T1220/) · **Rule:** [`rules/stealth/windows_tool_runs_remote_code.yml`](../rules/stealth/windows_tool_runs_remote_code.yml)
- **Can also be:** Very old internal applications
- **What to do:** Read the address in the command line, block it, and look at what the tool started.
- **Tested with:** mshta runs VBScript (recorded); mshta runs JavaScript (recorded); regsvr32 runs a remote script (recorded); wmic runs a remote style sheet (recorded); mshta runs an application (recorded)

## Switching off the defences

### Recording of events reduced

A command turns off a part of the audit policy, or moves or turns off an event log.

- **Level:** high · **ATT&CK:** [T1685.001](https://attack.mitre.org/techniques/T1685/001/) · **Rule:** [`rules/defense_impairment/audit_policy_reduced.yml`](../rules/defense_impairment/audit_policy_reduced.yml)
- **Can also be:** A planned change of the audit policy
- **What to do:** Put the audit policy back, then look at what the account did since the change.
- **Tested with:** Part of the audit policy turned off (live); Audit policy changed with auditpol (recorded); Security log moved with wevtutil (recorded)

### Folder hidden from the antivirus

A command tells Microsoft Defender to ignore a folder or a program, or turns its protection off.

- **Level:** high · **ATT&CK:** [T1685](https://attack.mitre.org/techniques/T1685/) · **Rule:** [`rules/defense_impairment/defender_exclusion.yml`](../rules/defense_impairment/defender_exclusion.yml)
- **Can also be:** Installation of a database or a backup tool
- **What to do:** Remove the exclusion and scan the folder.
- **Tested with:** Folder hidden from the antivirus (live)

### Event log cleared

Someone erased a Windows event log, often to hide what they did.

- **Level:** high · **ATT&CK:** [T1685.005](https://attack.mitre.org/techniques/T1685/005/) · **Rule:** [`rules/defense_impairment/event_log_cleared.yml`](../rules/defense_impairment/event_log_cleared.yml)
- **Can also be:** A maintenance script
- **What to do:** Use the copy of the events kept in the SIEM. Find who was signed in at that time.
- **Tested with:** Security log cleared (live)

### Firewall opened from the command line

A command turned the Windows firewall off or opened a port.

- **Level:** medium · **ATT&CK:** [T1686.003](https://attack.mitre.org/techniques/T1686/003/) · **Rule:** [`rules/defense_impairment/firewall_opened.yml`](../rules/defense_impairment/firewall_opened.yml)
- **Can also be:** Installation of a server application
- **What to do:** Close the port and find the program that was waiting for connections on it.
- **Tested with:** Port opened in the firewall (live); Firewall opened with netsh (recorded)

### Event logging turned off

The event log service was disabled, or a registry value that stops the recording was written.

- **Level:** high · **ATT&CK:** [T1685.001](https://attack.mitre.org/techniques/T1685/001/) · **Rule:** [`rules/defense_impairment/logging_disabled.yml`](../rules/defense_impairment/logging_disabled.yml)
- **Can also be:** None expected
- **What to do:** Turn logging on again. Consider that everything after this moment is missing from the logs.
- **Tested with:** Event log service disabled (recorded); Logging stopped with the MiniNt key (recorded); Command line logging turned off (recorded); Event log service disabled from cmd (recorded); Command line logging turned off by Meterpreter (recorded); Event log service disabled from PowerShell (recorded)

### Event logging stopped with the MiniNt key

This registry key makes Windows believe that it runs from an installation disk. The Security log then stops, without any message.

- **Level:** high · **ATT&CK:** [T1685.001](https://attack.mitre.org/techniques/T1685/001/) · **Rule:** [`rules/defense_impairment/logging_stopped_minint.yml`](../rules/defense_impairment/logging_stopped_minint.yml)
- **Can also be:** None expected
- **What to do:** Delete the key and restart. Consider that everything after this moment is missing from the logs.
- **Tested with:** Logging stopped with MiniNt from PowerShell (recorded); Logging stopped with MiniNt from cmd (recorded); Logging stopped with MiniNt, current control set (recorded); Logging stopped with MiniNt from reg (recorded); Logging stopped with MiniNt from reg, current control set (recorded)

### Event log cleared (other than Security)

Someone erased an event log such as System, Application or PowerShell.

- **Level:** medium · **ATT&CK:** [T1685.005](https://attack.mitre.org/techniques/T1685/005/) · **Rule:** [`rules/defense_impairment/other_log_cleared.yml`](../rules/defense_impairment/other_log_cleared.yml)
- **Can also be:** A maintenance script
- **What to do:** Use the copy of the events kept in the SIEM. Find who was signed in at that time.
- **Tested with:** Event log cleared (live)

## Stealing passwords

### Password guessing on one account

Many wrong passwords for the same account in a few minutes.

- **Level:** medium · **ATT&CK:** [T1110.001](https://attack.mitre.org/techniques/T1110/001/) · **Rule:** [`rules/credential_access/brute_force.yml`](../rules/credential_access/brute_force.yml)
- **Can also be:** A service that still uses an old password
- **What to do:** Check where the attempts come from and whether one of them worked (event 4624). Block the address and change the password if it did.
- **Tested with:** Eight wrong passwords for one account (live)

### Password data copied from the domain controller (DCSync)

An account that is not a domain controller asks to copy the passwords of the domain.

- **Level:** critical · **ATT&CK:** [T1003.006](https://attack.mitre.org/techniques/T1003/006/) · **Rule:** [`rules/credential_access/dcsync.yml`](../rules/credential_access/dcsync.yml)
- **Can also be:** A tool that synchronizes the directory with the cloud
- **What to do:** Treat the domain as compromised. Disable the account, isolate its computer and reset krbtgt twice.
- **Tested with:** DCSync with Empire (recorded); DCSync with Covenant (recorded)

### Script asks for the user's password

A PowerShell script opens a sign-in window. The user believes that Windows asks for the password.

- **Level:** medium · **ATT&CK:** [T1056.002](https://attack.mitre.org/techniques/T1056/002/) · **Rule:** [`rules/credential_access/fake_password_prompt.yml`](../rules/credential_access/fake_password_prompt.yml)
- **Can also be:** Administration scripts that ask for an account
- **What to do:** Ask the user if a window appeared. If they answered it, change their password.
- **Tested with:** Script with a false sign-in window (live)

### Service ticket requested with weak encryption

An account asks for a Kerberos ticket encrypted with RC4 for a service account. The ticket can be attacked offline to find the password.

- **Level:** medium · **ATT&CK:** [T1558.003](https://attack.mitre.org/techniques/T1558/003/) · **Rule:** [`rules/credential_access/kerberoasting.yml`](../rules/credential_access/kerberoasting.yml)
- **Can also be:** Old software that only knows RC4
- **What to do:** Ask the user of the account. Give the service account a long random password and allow AES only.
- **Tested with:** PurpleSharp playbook against a domain (recorded)

### Kerberos traffic from an unusual program

A program talks to the Kerberos service directly. Normally only Windows itself (lsass.exe) does it. Tools that steal or forge tickets do it too.

- **Level:** high · **ATT&CK:** [T1558](https://attack.mitre.org/techniques/T1558/), [T1550.003](https://attack.mitre.org/techniques/T1550/003/) · **Rule:** [`rules/credential_access/kerberos_from_unusual_program.yml`](../rules/credential_access/kerberos_from_unusual_program.yml)
- **Can also be:** Java applications and some browsers that sign in to a domain
- **What to do:** Find where the program comes from. Sign the account out everywhere and change its password.
- **Tested with:** Rubeus asks for a ticket (recorded); Rubeus asks for a ticket in a new session (recorded)

### LSASS opened by an unknown program (Security log)

A program outside the usual folders opens LSASS, the process that keeps passwords in memory. This works without Sysmon.

- **Level:** high · **ATT&CK:** [T1003.001](https://attack.mitre.org/techniques/T1003/001/) · **Rule:** [`rules/credential_access/lsass_handle.yml`](../rules/credential_access/lsass_handle.yml)
- **Can also be:** Antivirus or monitoring agents installed in an unusual folder
- **What to do:** Isolate the computer. Change the passwords of every account that was signed in on it.
- **Tested with:** Mimikatz injects itself into LSASS (recorded)

### Memory of LSASS read by another program

A program opens LSASS, the process that keeps passwords in memory, with the right to read it.

- **Level:** high · **ATT&CK:** [T1003.001](https://attack.mitre.org/techniques/T1003/001/) · **Rule:** [`rules/credential_access/lsass_memory_access.yml`](../rules/credential_access/lsass_memory_access.yml)
- **Can also be:** Antivirus or monitoring agents installed in an unusual folder
- **What to do:** Isolate the computer. Change the passwords of every account that was signed in on it.
- **Tested with:** Mimikatz reads passwords in memory (recorded); LSASS memory saved with comsvcs (recorded); LSASS memory saved with Task Manager (recorded); Sign-in with a stolen password hash (recorded); Mimikatz dumps the accounts (recorded); LSASS copied with Dumpert (recorded)

### Password protection of the network weakened

A registry value now allows old NTLM answers, which are easy to break. An attacker can then get a password without touching LSASS.

- **Level:** high · **ATT&CK:** [T1003](https://attack.mitre.org/techniques/T1003/) · **Rule:** [`rules/credential_access/ntlm_weakened.yml`](../rules/credential_access/ntlm_weakened.yml)
- **Can also be:** Compatibility with a very old device
- **What to do:** Put the value back (5 for LmCompatibilityLevel) and change the passwords of the accounts signed in at that time.
- **Tested with:** NTLM weakened to steal a password (recorded)

### Password database copied

A command copies the file or registry keys where Windows stores password hashes (SAM, SECURITY, NTDS.dit).

- **Level:** high · **ATT&CK:** [T1003.002](https://attack.mitre.org/techniques/T1003/002/), [T1003.003](https://attack.mitre.org/techniques/T1003/003/) · **Rule:** [`rules/credential_access/password_database_copy.yml`](../rules/credential_access/password_database_copy.yml)
- **Can also be:** A planned backup of a domain controller
- **What to do:** Find where the copy went and delete it. Consider every password stored on this computer as known.
- **Tested with:** SAM saved with reg (recorded); SAM copied with esentutl (recorded); Domain database copied with ntdsutil (recorded); Domain database copied from a shadow copy (recorded); Saved secrets copied with PsExec (recorded)

### Unusual program opens the password vault

PowerShell or an unknown program loads the library that reads the passwords saved by Windows. Mimikatz and Seatbelt do it.

- **Level:** medium · **ATT&CK:** [T1555.004](https://attack.mitre.org/techniques/T1555/004/) · **Rule:** [`rules/credential_access/password_library_loaded.yml`](../rules/credential_access/password_library_loaded.yml)
- **Can also be:** Password managers and browsers installed for one user
- **What to do:** Find where the program comes from. If nobody knows it, change every password saved on this computer.
- **Tested with:** Mimikatz reads Kerberos keys (recorded); Seatbelt collects information (recorded); Browser passwords read from the vault (recorded)

### Same address tries many accounts

One address fails to sign in with several different accounts. It tries one common password on everybody, to stay under the lockout limit.

- **Level:** high · **ATT&CK:** [T1110.003](https://attack.mitre.org/techniques/T1110/003/) · **Rule:** [`rules/credential_access/password_spray.yml`](../rules/credential_access/password_spray.yml)
- **Can also be:** A shared terminal server or proxy
- **What to do:** Block the address. Look for a successful sign-in from it and reset the accounts concerned.
- **Tested with:** One wrong password on eight accounts (live)

### PowerShell opens a password window

PowerShell loads the window that asks for a name and a password. A false request looks exactly like a real one.

- **Level:** medium · **ATT&CK:** [T1056.002](https://attack.mitre.org/techniques/T1056/002/) · **Rule:** [`rules/credential_access/password_window_loaded.yml`](../rules/credential_access/password_window_loaded.yml)
- **Can also be:** An administrator who uses Get-Credential
- **What to do:** Ask the user if a window appeared. If they answered it, change their password.
- **Tested with:** Script that asks for the password (recorded)

### Disk read directly by PowerShell

PowerShell reads the disk without going through files. This copies files that Windows keeps locked, such as the password database of a domain.

- **Level:** high · **ATT&CK:** [T1003.003](https://attack.mitre.org/techniques/T1003/003/), [T1006](https://attack.mitre.org/techniques/T1006/) · **Rule:** [`rules/credential_access/raw_disk_read.yml`](../rules/credential_access/raw_disk_read.yml)
- **Can also be:** Disk repair scripts
- **What to do:** Consider every password of the domain as known if this is a domain controller.
- **Tested with:** Domain passwords copied from the disk with NinjaCopy (recorded)

### Password database read in the registry

A program opens the SAM key, where Windows keeps the passwords of local accounts, or the key that decrypts it. Mimikatz and similar tools read it directly, without making a file.

- **Level:** high · **ATT&CK:** [T1003.002](https://attack.mitre.org/techniques/T1003/002/) · **Rule:** [`rules/credential_access/sam_registry_read.yml`](../rules/credential_access/sam_registry_read.yml)
- **Can also be:** Backup software
- **What to do:** Isolate the computer. Change the passwords of its local accounts.
- **Tested with:** Mimikatz reads the local accounts (recorded); PowerDump reads the local accounts (recorded)

### Saved passwords read by a script

A PowerShell script opens the Windows vault, where browsers and applications keep passwords.

- **Level:** high · **ATT&CK:** [T1555.004](https://attack.mitre.org/techniques/T1555/004/) · **Rule:** [`rules/credential_access/saved_passwords_read.yml`](../rules/credential_access/saved_passwords_read.yml)
- **Can also be:** None expected
- **What to do:** Change every password that was saved on this computer.
- **Tested with:** Saved passwords read by a script (live)

## Looking around

### Several discovery commands in a row

Different commands about the user, the computer and the network, within two minutes. It is often the first thing an intruder does.

- **Level:** medium · **ATT&CK:** [T1033](https://attack.mitre.org/techniques/T1033/), [T1082](https://attack.mitre.org/techniques/T1082/), [T1016](https://attack.mitre.org/techniques/T1016/) · **Rule:** [`rules/discovery/discovery_commands.yml`](../rules/discovery/discovery_commands.yml)
- **Can also be:** A support technician who looks for a problem
- **What to do:** Ask the user. If they did not type the commands, look at what started them.
- **Tested with:** Discovery commands in a row (live); List of administrators with net (recorded, **missed**)

## Moving to other computers

### Excel or Word started by another program (DCOM)

Office was started by the DCOM service instead of a person. This is a way to run a macro on another computer.

- **Level:** medium · **ATT&CK:** [T1021.003](https://attack.mitre.org/techniques/T1021/003/) · **Rule:** [`rules/lateral_movement/office_started_remotely.yml`](../rules/lateral_movement/office_started_remotely.yml)
- **Can also be:** Business software that creates Excel files
- **What to do:** Look for a network sign-in (event 4624, type 3) just before, and for what Office started next.
- **Tested with:** Remote macro through Excel (recorded); Remote library through Excel (recorded)

### PowerShell session opened from another computer

A PowerShell session was opened from the network (WinRM), or a command runs inside one.

- **Level:** medium · **ATT&CK:** [T1021.006](https://attack.mitre.org/techniques/T1021/006/) · **Rule:** [`rules/lateral_movement/remote_powershell.yml`](../rules/lateral_movement/remote_powershell.yml)
- **Can also be:** Remote administration by the IT team
- **What to do:** Check that the source computer and the account belong to the IT team.
- **Tested with:** Remote PowerShell session (recorded); Empire through remote PowerShell (recorded); Covenant through remote PowerShell (recorded)

## Talking to the outside

### File downloaded with a Windows tool

certutil or bitsadmin downloads a file. They are made for certificates and updates, not for this.

- **Level:** high · **ATT&CK:** [T1105](https://attack.mitre.org/techniques/T1105/), [T1197](https://attack.mitre.org/techniques/T1197/) · **Rule:** [`rules/command_and_control/download_with_windows_tool.yml`](../rules/command_and_control/download_with_windows_tool.yml)
- **Can also be:** Old administration scripts
- **What to do:** Get the address and the file name from the command line. Block the address and check the file.
- **Tested with:** File downloaded with certutil (live); Script downloaded with bitsadmin (recorded)

## Doing damage

### Windows backups deleted

A command deletes the shadow copies or the recovery options of Windows. Ransomware does it just before it encrypts the files.

- **Level:** critical · **ATT&CK:** [T1490](https://attack.mitre.org/techniques/T1490/) · **Rule:** [`rules/impact/backups_deleted.yml`](../rules/impact/backups_deleted.yml)
- **Can also be:** A backup tool that removes its old copies
- **What to do:** Disconnect the computer from the network now. Do not turn it off.
- **Tested with:** Windows backups deleted (live)
