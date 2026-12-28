# Suspicious File Download via Certutil

- Rule: [proc_creation_win_lolbin_certutil_download.yml](../rules/windows/command_and_control/proc_creation_win_lolbin_certutil_download.yml)
- Log sample: [certutil_file_download.json](../log-samples/windows/certutil_file_download.json)
- MITRE ATT&CK: T1105
- Severity: High

## How the attack works

Certutil.exe is a built-in Windows tool meant for managing certificates, but attackers frequently abuse it as a LOLBin to download malware from remote servers. By passing flags like -urlcache -split -f or -verifyctl along with a remote URL, an attacker can pull an executable or script onto the host without bringing a custom downloader, often saving it under user-writable folders like C:\Users\Public or C:\ProgramData with a harmless-looking name such as update.exe.

## What to check

1. Extract the remote URL or IP address from CommandLine (for example 198.51.100.45) and check its reputation in threat intelligence sources such as VirusTotal or AbuseIPDB.
2. Check the destination file path and filename (e.g. C:\Users\Public\update.exe). Downloads saved to C:\Users\Public, Temp, or ProgramData with generic names like update.exe or svchost.exe are strong indicators of malicious activity.
3. Check Sysmon Event ID 11 (FileCreate) and Event ID 1 (ProcessCreate) right after this alert to see if the downloaded file was written to disk and executed.
4. Review ParentImage and earlier logs for the same user (e.g. m.yilmaz) to determine how the attacker got command-line access in the first place.

## False positives

- Rare cases where a system administrator uses certutil to download a legitimate certificate or CRL file from an internal or trusted vendor URL.

If the URL belongs to a known trusted certificate authority and matches approved admin activity, document the verification and close as a false positive.

## If it is a true positive

- Isolate the affected workstation via EDR to prevent the downloaded payload from communicating with its C2 server or spreading.
- Collect the SHA256 hash of the downloaded file (if still on disk) and quarantine or remove it after preserving a copy for analysis.
- Block the remote IP, domain, URL, and file hash across firewall, proxy, and EDR tools.
- Check the host for persistence mechanisms and inspect whether the downloaded file already ran and spawned additional processes.