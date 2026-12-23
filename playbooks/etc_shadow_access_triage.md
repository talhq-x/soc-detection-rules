# Access to /etc/shadow via Linux Command Line

- Rule: [lnx_auditd_etc_shadow_access.yml](../rules/linux/credential_access/lnx_auditd_etc_shadow_access.yml)
- Log sample: [etc_shadow_access.json](../log-samples/linux/etc_shadow_access.json)
- MITRE ATT&CK: T1003.008
- Severity: High

## How the attack works

On Linux systems, user password hashes are stored in /etc/shadow, which is only readable by root or members of the shadow group. Once an attacker gains root privileges on a server, they often read or copy /etc/shadow using utilities like cat, grep, or cp and combine it with /etc/passwd to crack local user passwords offline with tools such as John the Ripper or Hashcat.

## What to check

1. Check both uid and auid (original_user) in the auditd log. Even if the command ran as root (uid 0), auid reveals which user originally logged in before elevating privileges (for example devuser).
2. Review /var/log/auth.log or /var/log/secure around the same timestamp for sudo usage, su commands, or unusual SSH logins to see how the account got root access.
3. Check if /etc/passwd was also read or if a copy of /etc/shadow was written to /tmp or a user home directory for exfiltration.
4. Verify with the Linux systems team whether any authorized audit, backup, or maintenance task was scheduled on this host.

## False positives

- Authorized system administrators auditing password configurations during approved maintenance.
- Legitimate backup agents or configuration management tools accessing system files.

If the activity matches an approved admin task and came from a known administrator account, document the verification and close as a false positive.

## If it is a true positive

- Isolate the affected Linux server or restrict network access to stop data exfiltration and lateral movement.
- Lock or disable the compromised account (e.g. devuser) and review all active SSH sessions and SSH authorized_keys files.
- Force password resets for local Linux accounts whose hashes may have been exposed, especially privileged users.
- Inspect the server for persistence mechanisms such as new cron jobs (/etc/crontab), unauthorized systemd services, or newly added users in /etc/passwd.