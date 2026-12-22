# Lab Setup (Lane B)

Goal: run each scenario against real Sysmon telemetry in Splunk, then tick the box in the README.
Use an **isolated host-only network**. Attack only machines you own.

## Machines (all free)
| VM | Purpose |
|----|---------|
| Windows 10/11 (Microsoft evaluation ISO) | Victim with Sysmon + Splunk Universal Forwarder |
| Ubuntu or Windows host | Splunk Enterprise (free trial) |
| Kali Linux | Attacker (Hydra) |

## Steps
1. **Sysmon:** download Sysmon from Microsoft Sysinternals. Install with a community config, for example
   SwiftOnSecurity/sysmon-config or olafhartong/sysmon-modular:
   `sysmon64.exe -accepteula -i sysmonconfig.xml`
   Then confirm Event IDs 1, 10 and 13 appear in Event Viewer (Applications and Services Logs > Microsoft > Windows > Sysmon).
   Some configs filter EID 10 and 13 heavily; adjust if events are missing.
2. **Splunk:** create indexes `sysmon` and `wineventlog`; enable receiving on port 9997; install the
   Splunk Add-on for Sysmon and the Splunk Add-on for Microsoft Windows.
3. **Forwarder:** install the Universal Forwarder on the Windows VM and copy `lab/inputs.conf` to
   `%SPLUNK_HOME%\etc\system\local\`. Restart the forwarder.
4. **Verify ingestion:** run `index=sysmon | stats count by EventCode` and `index=wineventlog | stats count by EventCode`.
5. **Load detections:** paste the searches from `detections/splunk/` or import `savedsearches.conf`.
6. **Run attacks** from `lab/atomic_tests.md`, one scenario at a time. For each one:
   - save a screenshot of the raw event and the alert in `docs/screenshots/`
   - note whether it fired, how long it took, and any false positives
   - tune the rule if needed and re-run `python scripts/validate_rules.py`
7. **Update the README table** only for scenarios that really fired in your lab.

## Notes to keep while testing
Events ingested, scenarios tested live, detections that fired, false positives found and tuned, time to detect.
