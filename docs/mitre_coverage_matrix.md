# MITRE ATT&CK Coverage Matrix

| Technique ID | Technique Name | Tactic | Severity | Log Source & Event ID | Sigma Rule | What it catches | False-Positive Tuning Notes |
|---|---|---|---|---|---|---|---|
| `T1059.001` | PowerShell | Execution | High | Sysmon EID `1` | `proc_creation_win_powershell_encoded.yml` | PowerShell with `-e`, `-enc`, `-ec` or `-EncodedCommand` | Exclude signed SCCM/IT deployment scripts; allow-list known parent processes |
| `T1566.001` | Spearphishing Attachment | Initial Access | High | Sysmon EID `1` | `proc_creation_win_office_spawn_shell.yml` | Office apps launching cmd, PowerShell or script hosts | Review approved macro templates and hashes; pair with email investigation (PhishTrace) |
| `T1053.005` | Scheduled Task | Persistence | Medium | Sysmon EID `1` | `proc_creation_win_schtasks_create.yml` | `schtasks /create` | Exclude known vendor/browser updaters; raise priority for tasks pointing to user-writable paths |
| `T1547.001` | Registry Run Keys | Persistence | Medium | Sysmon EID `13` | `registry_set_win_run_key_persistence.yml` | Writes to Run/RunOnce outside Program Files | Allow-list signed enterprise app installs; review the Program Files trust periodically |
| `T1003.001` | LSASS Memory | Credential Access | Critical | Sysmon EID `10` | `process_access_win_lsass_credential_access.yml` | Dump-capable access masks on lsass.exe | Exclude verified EDR/AV service binaries; keep unknown sources critical |
| `T1110` | Brute Force | Credential Access | High | Security EID `4625` then `4624` | `win_security_failed_logon_bruteforce.yml` | 10+ failures per source IP in 5 minutes; the SPL search also requires a later success | Scope correlation with `bin _time span=10m`; exclude known scanners and service accounts |

Notes:
- The Sigma rule for T1110 counts failures only; the failure-then-success logic is in the Splunk search.
- Each scenario also has a matching Splunk search (`detections/splunk/`) and a worked example in [detection_walkthroughs.md](detection_walkthroughs.md).
