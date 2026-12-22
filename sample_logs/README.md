# Sample Logs

`sysmon_attack_samples.json` (and the same events as `sysmon_attack_samples.jsonl`) hold **27 simulated events**:
attack events for all 6 scenarios plus benign events that must not alert.

> **Simulated data.** These events follow Sysmon and Windows Security field names but are not captured from a real
> system. I plan to add real lab captures later.

## Fields
| Field | Meaning |
|-------|---------|
| `id` | Sample id (`S` = attack, `B` = benign) |
| `scenario` | ATT&CK technique and name |
| `source_type` | `sysmon` or `wineventlog_security` |
| `EventID` / `EventCode` | Windows or Sysmon event id (same value; Sigma uses EventID, Splunk uses EventCode) |
| `UtcTime`, `host`, `User` | Time, machine, account |
| `ProcessGuid`, `ParentProcessGuid` | Process identity, used to rebuild process trees |
| `Image`, `CommandLine`, `ParentImage`, `TargetObject`, `SourceImage`, `TargetImage`, `GrantedAccess`, `IpAddress` | Event-specific fields |
| `expected` | Rules that must fire on this event (used by `scripts/validate_rules.py`) |
| `simulated` | Always `true` |

## Regenerate and validate
```bash
python scripts/make_samples.py
python scripts/validate_rules.py
```

## Try the searches on the sample data in Splunk (I have not run this yet)
1. Splunk Web > Settings > Add Data > Upload, choose `sysmon_attack_samples.jsonl`, source type `_json`, index `sysmon`.
2. In the searches in `detections/splunk/`, replace the `source="*Microsoft-Windows-Sysmon/Operational"` filter with
   `source="*sysmon_attack_samples*"` (and `source="WinEventLog:Security"` with the same for search 06).
3. The searches should return the `S` events and not the `B` events. Treat any difference as something to investigate, not proof either way.
