# Tier-1 SOC Alert Triage Playbook

Standard workflow for triaging alerts from the 6 detections in this repository. Record every step in the ticket.
For worked examples on simulated logs, see [docs/detection_walkthroughs.md](../docs/detection_walkthroughs.md).

## 1. Initial Alert Validation
1. Record the **alert name**, **MITRE ATT&CK ID**, **timestamp (UTC)**, **host**, **user account** and, where relevant, **source IP**.
2. Open the raw event. Does the field that triggered the rule really contain what the rule expects?
3. Pull the **parent-child process tree** with `detections/splunk/timeline_process_tree.spl`, using the alert's
   `ProcessGuid` / `ParentProcessGuid`. Repeat with each child's GUID to walk down, or the parent's to walk up.
4. Verify whether the triggering binary is signed, expected in that folder path, and aligned with known IT maintenance windows.
5. Look at what else happened on the host about 15 minutes either side (new processes, logons, registry changes).

## 2. Enrichment and False-Positive Check
- **Encoded PowerShell (`T1059.001`):** Decode the Base64 safely in an isolated sandbox or offline decoder. **Never execute it.**
  Check the parent process and any outbound network requests.
- **Office Spawning Shell (`T1566.001`):** Cross-check the original email sender, headers and URLs (this ties directly into **PhishTrace** workflows).
- **Scheduled Task / Run Key (`T1053.005`, `T1547.001`):** Inspect the target executable path, hash, digital signature and persistence trigger time. Paths in Public, Temp or AppData are high risk.
- **LSASS Access (`T1003.001`):** Confirm whether `SourceImage` is a verified EDR/AV agent. Treat unknown binaries in `Temp`/`AppData`/`Public` as **high priority**.
- **Brute Force then Success (`T1110`):** Validate the source IP (`IpAddress`), check whether it is internal or external, and review actions after Event ID `4624`.
- Check file hashes, domains and IPs against reputation services (VirusTotal, AbuseIPDB). Use hash lookups instead of uploading sensitive files.

## 3. Severity Decision and Escalation

| Verdict | Criteria | Action |
|---------|----------|--------|
| **False Positive / Benign True Positive** | Approved admin script, vendor updater, test event, change ticket exists | Document the exact reason, close, and propose a **narrow** exclusion (never wildcard whole system folders) |
| **Suspicious** | Activity cannot be explained | Escalate to Tier-2 with the timeline |
| **True Positive** | Malicious indicators confirmed | Contain (below) and escalate immediately to Tier-2 / Incident Response with the timeline table |

### Containment checklist (with authorization)
- [ ] Isolate the endpoint (via EDR or the network team)
- [ ] Disable or reset the affected credentials and sessions
- [ ] Block the source IP, domain or hash at the firewall or proxy
- [ ] Preserve volatile data and logs (do not reboot)

## 4. Case Closure Summary Template
- **Alert & Technique:**
- **Host / User / Source IP:**
- **Timeline (`_time` -> Parent -> Child -> Action):**
- **Evidence (Event IDs, queries, screenshots):**
- **Verdict:** False Positive / Benign True Positive / True Positive (Escalated)
- **Actions Taken:**
- **Recommended Tuning or Action:**

A full report layout is in [docs/incident_report_template.md](../docs/incident_report_template.md).
