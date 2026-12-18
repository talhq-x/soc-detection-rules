# Encoded PowerShell Command Execution

- Rule: [proc_creation_win_powershell_encoded_command.yml](../rules/windows/execution/proc_creation_win_powershell_encoded_command.yml)
- Log sample: [powershell_encoded_command.json](../log-samples/windows/powershell_encoded_command.json)
- MITRE ATT&CK: T1059.001
- Severity: Medium

## How the attack works

Attackers pass Base64-encoded commands to PowerShell (-enc, -EncodedCommand) so basic monitoring cannot read the payload directly. A common case is a phishing email with a macro-enabled Office file (.docm or .xlsm). Once macros are enabled, Word or Excel launches powershell.exe with a hidden window (-W Hidden) to run recon commands or pull down malware.

## What to check

1. Take the Base64 string after -enc and decode it as UTF-16LE (for example in CyberChef). Check if it downloads a file, tries to access credentials, disables defenses, or runs recon commands like whoami or ipconfig.
2. Check ParentImage to see what started PowerShell. If it came from WINWORD.EXE, EXCEL.EXE, OUTLOOK.EXE, wscript.exe, or a browser, treat it as high suspicion.
3. Check the User and IntegrityLevel fields to see if this is a normal user or an admin, and whether it ran with elevated privileges.
4. Look at logs right after the event for outbound network connections (Sysmon Event ID 3), new files written to disk (Sysmon Event ID 11), or child processes.

## False positives

- Scheduled IT admin scripts pushed via SCCM, Intune, or RMM tools.
- Legitimate installers or update agents that wrap commands in Base64.

If the parent process is a known IT management tool and the decoded script is approved, document it and close as a false positive.

## If it is a true positive

- Isolate the workstation from the network via EDR.
- Save the source file (e.g. Invoice_2026.docm), the decoded command, and related Sysmon/Security logs.
- Reset the user's password and revoke active sessions if phishing or credential access is suspected.
- Block any malicious IPs, domains, or hashes found in the decoded command.