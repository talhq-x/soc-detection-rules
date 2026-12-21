# User Added to Local Administrators Group

- Rule: [win_security_local_admin_group_addition.yml](../rules/windows/persistence/win_security_local_admin_group_addition.yml)
- Log sample: [local_admin_group_addition.json](../log-samples/windows/local_admin_group_addition.json)
- MITRE ATT&CK: T1098
- Severity: High

## How the attack works

Once an attacker gains privileged access on a Windows host (for example through a compromised service account or admin credentials), they often add another account to the built-in local Administrators group. This gives them full control over the machine and serves as a backup persistence method in case the original compromised account is detected or its password is changed. On Windows, this action generates Security Event ID 4732 targeting group SID S-1-5-32-544.

## What to check

1. Check SubjectUserName to see who made the change. A service account (like svc_backup) or a non-IT user adding someone to Administrators is a major red flag.
2. Check MemberName and MemberSid to see which account was added. Look up whether it is an existing employee account, an IT admin, or a newly created suspicious account (check for Event ID 4720 right before 4732).
3. Check whether there is an approved IT change ticket or helpdesk request covering this server or workstation.
4. Review logon events (Event ID 4624) and process creation logs (Sysmon Event ID 1, such as net.exe or PowerShell Add-LocalGroupMember) around the same time to see how the attacker ran the command.

## False positives

- Approved IT administrators granting temporary local admin access for maintenance or troubleshooting.
- Helpdesk provisioning a new workstation or installing software that requires local admin rights.

If the change matches an approved ticket and was performed by an authorized IT admin, document the ticket number and close as a false positive.

## If it is a true positive

- Remove the unauthorized account from the local Administrators group immediately and disable it if it is a rogue account.
- Reset the password and revoke active sessions for the SubjectUserName account that performed the change (e.g. svc_backup).
- Isolate the affected host via EDR if active attacker activity is still ongoing.
- Check the host for other persistence mechanisms such as new scheduled tasks (Event ID 4698), new services, or additional accounts.