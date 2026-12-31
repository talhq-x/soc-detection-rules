# soc-detection-rules

Personal repository where I build and document Sigma detection rules, sample event logs, and SOC triage notes mapped to MITRE ATT&CK.

## Structure

- `rules/` - Sigma detection rules (`.yml`) grouped by OS and ATT&CK tactic.
- `log-samples/` - Sample Windows and Linux event logs related to each rule.
- `playbooks/` - Short investigation notes, common false positives, and response steps for each alert.

## Workflow

For each attack technique I study, I include three parts:

1. **Log Sample:** What the activity looks like in Windows Security, Sysmon, or Linux logs.
2. **Detection Rule:** A Sigma rule written to catch the behavior.
3. **Triage Notes:** How to check if the alert is a true positive or a false positive.

## Rules

| Rule | Platform | MITRE ATT&CK | Level | Playbook |
| :--- | :--- | :--- | :--- | :--- |
| [Encoded PowerShell Command Execution](rules/windows/execution/proc_creation_win_powershell_encoded_command.yml) | Windows | T1059.001 | Medium | [Triage](playbooks/encoded_powershell_triage.md) |
| [User Added to Local Administrators Group](rules/windows/persistence/win_security_local_admin_group_addition.yml) | Windows | T1098 | High | [Triage](playbooks/local_admin_group_addition_triage.md) |
| [Access to /etc/shadow via Linux Command Line](rules/linux/credential_access/lnx_auditd_etc_shadow_access.yml) | Linux | T1003.008 | High | [Triage](playbooks/etc_shadow_access_triage.md) |
| [Windows Security Audit Log Cleared](rules/windows/defense_evasion/win_security_audit_log_cleared.yml) | Windows | T1070.001 | High | [Triage](playbooks/security_log_cleared_triage.md) |
| [Suspicious File Download via Certutil](rules/windows/command_and_control/proc_creation_win_lolbin_certutil_download.yml) | Windows | T1105 | High | [Triage](playbooks/certutil_file_download_triage.md) |
| [Linux Cron Job Creation or Modification](rules/linux/persistence/lnx_auditd_cron_persistence.yml) | Linux | T1053.003 | Medium | [Triage](playbooks/cron_job_persistence_triage.md) |

## Note

All rules and log samples here are for defensive learning and lab testing only.

## License

MIT License. See [LICENSE](LICENSE).