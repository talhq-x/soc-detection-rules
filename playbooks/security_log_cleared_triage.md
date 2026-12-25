# Windows Security Audit Log Cleared

- Rule: [win_security_audit_log_cleared.yml](../rules/windows/defense_evasion/win_security_audit_log_cleared.yml)
- Log sample: [security_log_cleared.json](../log-samples/windows/security_log_cleared.json)
- MITRE ATT&CK: T1070.001
- Severity: High

## How the attack works

After completing malicious actions on a Windows host, attackers often clear the Security Event Log to hide their tracks and slow down incident response. This is usually done with wevtutil.exe (for example wevtutil cl Security), PowerShell (Clear-EventLog), or Event Viewer. Even when the log is wiped, Windows writes Event ID 1102 at the top of the cleared Security log showing which account cleared it.

## What to check

1. Check SubjectUserName and TimeCreated. A service account (like svc_deploy) clearing logs or log clearing during off-hours (such as 03:00 AM) is a strong indicator of compromise.
2. Pivot to the central SIEM using SubjectLogonId (e.g. 0x1a4f8c) to retrieve logs collected from this host right before the clear event. Look for Event ID 4624 (logon source IP), 4688/Sysmon Event ID 1 (commands run), and 4720/4732 (account changes).
3. Check Sysmon Event ID 1 or process creation logs for commands like wevtutil cl, Clear-EventLog, or Remove-EventLog to confirm how the log was cleared.
4. Check if other Windows logs (System, Application, PowerShell, or Sysmon - Event ID 104 in System log) were also cleared around the same time.

## False positives

- Rare scheduled log archiving or maintenance performed by authorized system administrators.
- Planned red team exercises or security lab tests.

If no approved maintenance ticket or authorized security exercise exists, treat this alert as a true positive.

## If it is a true positive

- Isolate the affected host via EDR to prevent further attacker activity.
- Reset credentials and revoke active sessions for the SubjectUserName account (e.g. svc_deploy).
- Perform a full timeline reconstruction in the central SIEM covering at least 24 hours prior to Event ID 1102 to identify what the attacker was trying to hide.
- Check the host for persistence mechanisms (scheduled tasks, new services, new local admins) and signs of lateral movement to other servers.