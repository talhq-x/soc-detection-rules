# Linux Cron Job Creation or Modification

- Rule: [lnx_auditd_cron_persistence.yml](../rules/linux/persistence/lnx_auditd_cron_persistence.yml)
- Log sample: [cron_job_persistence.json](../log-samples/linux/cron_job_persistence.json)
- MITRE ATT&CK: T1053.003
- Severity: Medium

## How the attack works

On Linux servers, cron runs scheduled commands automatically in the background. Attackers abuse cron folders like /etc/cron.d/, /etc/crontab, or /var/spool/cron/ to maintain persistence so their reverse shell or malware keeps running even after a reboot. They often name the new file something harmless-looking like sys_update to blend in with normal system tasks.

## What to check

1. Open and read the created or modified cron file (for example /etc/cron.d/sys_update). Look for suspicious commands such as curl, wget, bash -i, /dev/tcp, Base64 decoding, or scripts pointing to /tmp or /dev/shm.
2. Check timestamp, auid (original_user), and uid. A cron file created at 02:41 AM by a compromised webadmin account via bash rather than a package manager is a strong red flag.
3. Check /var/log/auth.log or /var/log/secure around the same time to see how the account logged in and obtained root access.
4. Confirm with the Linux operations team whether any maintenance, deployment, or backup job was scheduled on this server.

## False positives

- Legitimate system updates or software installations (apt, yum, dnf) dropping standard cron jobs into /etc/cron.d/.
- Authorized system administrators adding approved backup or log rotation tasks.

If the cron job content is verified as legitimate and matches an approved change or package install, document it and close as a false positive.

## If it is a true positive

- Isolate the affected Linux server or block outbound connections to any attacker IP or domain found inside the cron file.
- Preserve a copy of the malicious cron file and any script it calls (e.g. inside /tmp) for investigation, then remove them.
- Disable or reset credentials for the compromised account (e.g. webadmin) and audit SSH authorized_keys and active sessions.
- Check for additional persistence such as systemd services, modified .bashrc files, or unauthorized local users in /etc/passwd.