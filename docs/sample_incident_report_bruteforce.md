# Sample Incident Report: Brute Force Followed by Successful Logon

> **SIMULATED EXERCISE.** This report is written from the simulated events in
> `sample_logs/sysmon_attack_samples.json` to demonstrate report structure. It is not from a real incident.

| Field | Value |
|-------|-------|
| Incident ID | SIM-0001 |
| Detection | Windows Brute Force (T1110), Splunk search 06 |
| Severity | High |
| Status | Contained (simulated) |

## 1. Summary
Twelve failed logons for account `labuser` came from one internal IP (10.0.0.50), followed by a successful network
logon for the same account. This pattern indicates a likely password-guessing attack that succeeded.

## 2. Detection
Search 06 flagged 12 failures (Event ID 4625) and one success (Event ID 4624, logon type 3) from 10.0.0.50 in the
same 10-minute window. The Sigma correlation rule also fires on the failure burst alone (threshold: 10 in 5 minutes).

## 3. Timeline (simulated)
| Time | Event |
|------|-------|
| 10:02 to 10:06 | 12 failed logons (4625) for `labuser` from 10.0.0.50 |
| 10:07 | Successful logon (4624, type 3) for `labuser` from 10.0.0.50 |
| 10:09 | Alert raised; Tier-1 begins triage |

## 4. Analysis
The source IP is not the user's usual workstation. Failures were rapid and uniform, which is typical of automated
tools. A success immediately after failures means the password was likely guessed.

## 5. Actions (per playbook)
- Reset the `labuser` password and invalidate sessions
- Block 10.0.0.50 and investigate the host
- Review other logons from that source

## 6. Recommendations
Enable account lockout, require MFA for remote logons, and alert on failure-then-success across all accounts.
