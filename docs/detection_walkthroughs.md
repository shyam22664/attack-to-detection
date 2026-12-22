# How We Find It: Detection Walkthroughs

For each attack: what the attacker does, what the log looks like, the rule that catches it, and how I would investigate it.

> **Simulated data.** Every event below comes from `sample_logs/sysmon_attack_samples.json`. They are simulated events, not captured from a real system.

## 1. Encoded PowerShell Execution (`T1059.001`, Execution, severity High)

**What the attacker does:** Attackers hide commands by Base64-encoding them and passing them to PowerShell with -enc, -e or -EncodedCommand.

**What to look for:** Sysmon Event ID 1 where Image is powershell.exe or pwsh.exe and CommandLine has an encoded-command switch.

**Simulated log event `S01`: Encoded PowerShell launched from explorer**

```json
{
  "scenario": "T1059.001 Encoded PowerShell",
  "source_type": "sysmon",
  "EventID": 1,
  "EventCode": 1,
  "UtcTime": "2026-12-21 10:00:07.123",
  "host": "LAB-WIN10-01",
  "User": "LAB\\labuser",
  "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "CommandLine": "powershell.exe -nop -w hidden -enc VwByAGkAdABlAC0ASABvAHMAdAAgAHMAaQBtAHUAbABhAHQAZQBkAC0AdABlAHMAdAA=",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "ProcessGuid": "{2115481D-5381-55A4-9FBE-59E853D00658}",
  "ParentProcessGuid": "{81134A52-8453-5B0F-BA95-FF8D4A273958}",
  "simulated": true
}
```

**Simulated log event `S01-child`: Child process of S01 (used to demonstrate walking the process tree)**

```json
{
  "scenario": "T1059.001 Encoded PowerShell",
  "source_type": "sysmon",
  "EventID": 1,
  "EventCode": 1,
  "UtcTime": "2026-12-21 10:00:14.246",
  "host": "LAB-WIN10-01",
  "User": "LAB\\labuser",
  "Image": "C:\\Windows\\System32\\whoami.exe",
  "CommandLine": "whoami.exe /all",
  "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "ParentProcessGuid": "{2115481D-5381-55A4-9FBE-59E853D00658}",
  "ProcessGuid": "{9D32E5DB-B14F-5259-B15E-5477D9BC52A2}",
  "simulated": true
}
```

**Detection rules:** Sigma `detections/sigma/proc_creation_win_powershell_encoded.yml` | Splunk `detections/splunk/01_encoded_powershell.spl`

**Splunk search:**

```spl
# T1059.001 - Encoded PowerShell (Sysmon EID 1)
# Assumes Sysmon logs in index=sysmon with field extractions from the Splunk Add-on for Sysmon
index=sysmon source="*Microsoft-Windows-Sysmon/Operational" EventCode=1
    (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
    (CommandLine="* -e *" OR CommandLine="* -enc*" OR CommandLine="* -EncodedCommand*" OR CommandLine="* -ec *")
| table _time host User ParentImage Image CommandLine ProcessGuid ParentProcessGuid
```

**How to investigate:** Decode the Base64 (UTF-16LE) in an offline decoder and never execute it. Check the parent process, then use `timeline_process_tree.spl` with the ProcessGuid to see what PowerShell launched (here, `whoami.exe`).

**Verdict guide:** Approved admin or SCCM script: Benign True Positive, add a narrow exclusion. Payload downloads or runs unknown code: True Positive, isolate the host and escalate.

## 2. Office Application Spawning Shell (`T1566.001`, Initial Access, severity High)

**What the attacker does:** A malicious attachment or macro makes Word, Excel, PowerPoint or Outlook start cmd, PowerShell or a script host.

**What to look for:** Sysmon Event ID 1 where ParentImage is an Office program and Image is a shell or script host.

**Simulated log event `S02`: Word spawning cmd.exe**

```json
{
  "scenario": "T1566.001 Office Spawning Shell",
  "source_type": "sysmon",
  "EventID": 1,
  "EventCode": 1,
  "UtcTime": "2026-12-21 10:00:35.615",
  "host": "LAB-WIN10-01",
  "User": "LAB\\labuser",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "CommandLine": "cmd.exe /c whoami",
  "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
  "ProcessGuid": "{F477DEBE-9B10-5ACA-9266-4B5F14CFBCBF}",
  "ParentProcessGuid": "{C04ECDB9-7355-5E46-9F48-0285195CE42A}",
  "simulated": true
}
```

**Detection rules:** Sigma `detections/sigma/proc_creation_win_office_spawn_shell.yml` | Splunk `detections/splunk/02_office_spawn_shell.spl`

**Splunk search:**

```spl
# T1566.001 - Office application spawning a shell (Sysmon EID 1)
index=sysmon source="*Microsoft-Windows-Sysmon/Operational" EventCode=1
    (ParentImage="*\\winword.exe" OR ParentImage="*\\excel.exe" OR ParentImage="*\\powerpnt.exe" OR ParentImage="*\\outlook.exe")
    (Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\pwsh.exe" OR Image="*\\wscript.exe" OR Image="*\\cscript.exe" OR Image="*\\mshta.exe")
| table _time host User ParentImage ParentCommandLine Image CommandLine ProcessGuid ParentProcessGuid
```

**How to investigate:** Find the document and the email that delivered it: check sender, headers and URLs (this is where PhishTrace helps). Check what the shell did next.

**Verdict guide:** Approved macro template: Benign True Positive. Unknown document or external sender: True Positive, isolate and escalate.

## 3. Scheduled Task Persistence (`T1053.005`, Persistence, severity Medium)

**What the attacker does:** Attackers create a scheduled task so their program runs again after a reboot or on a timer.

**What to look for:** Sysmon Event ID 1 where Image is schtasks.exe and CommandLine contains /create.

**Simulated log event `S03`: Scheduled task created for persistence**

```json
{
  "scenario": "T1053.005 Scheduled Task",
  "source_type": "sysmon",
  "EventID": 1,
  "EventCode": 1,
  "UtcTime": "2026-12-21 10:00:42.738",
  "host": "LAB-WIN10-01",
  "User": "LAB\\labuser",
  "Image": "C:\\Windows\\System32\\schtasks.exe",
  "CommandLine": "schtasks.exe /create /tn Updater /tr C:\\Users\\Public\\a.exe /sc minute /mo 5",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "ProcessGuid": "{06661963-2CA1-5A98-B142-941CCDDB2745}",
  "ParentProcessGuid": "{B084B8CB-0411-5965-A2D4-5F5296790947}",
  "simulated": true
}
```

**Detection rules:** Sigma `detections/sigma/proc_creation_win_schtasks_create.yml` | Splunk `detections/splunk/03_scheduled_task_persistence.spl`

**Splunk search:**

```spl
# T1053.005 - Scheduled task creation (Sysmon EID 1)
index=sysmon source="*Microsoft-Windows-Sysmon/Operational" EventCode=1
    Image="*\\schtasks.exe" CommandLine="*/create*"
| table _time host User ParentImage Image CommandLine ProcessGuid
```

**How to investigate:** Inspect the task's target path, hash, signature and trigger time. Targets in Public, Temp or AppData are high risk.

**Verdict guide:** Vendor or browser updater: Benign True Positive. Unsigned binary in a user-writable folder: True Positive.

## 4. Registry Run Key Persistence (`T1547.001`, Persistence, severity Medium)

**What the attacker does:** Attackers add a value under a Run or RunOnce key so their program starts at every logon.

**What to look for:** Sysmon Event ID 13 where TargetObject is under CurrentVersion\Run or RunOnce and Image is not in Program Files.

**Simulated log event `S04`: Run key written by a binary in the Public folder**

```json
{
  "scenario": "T1547.001 Run Key",
  "source_type": "sysmon",
  "EventID": 13,
  "EventCode": 13,
  "UtcTime": "2026-12-21 10:00:49.861",
  "host": "LAB-WIN10-01",
  "User": "LAB\\labuser",
  "Image": "C:\\Users\\Public\\a.exe",
  "EventType": "SetValue",
  "TargetObject": "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
  "Details": "C:\\Users\\Public\\a.exe",
  "simulated": true
}
```

**Simulated log event `B03`: BENIGN: installed app writes its own Run key**

```json
{
  "scenario": "T1547.001 Run Key",
  "source_type": "sysmon",
  "EventID": 13,
  "EventCode": 13,
  "UtcTime": "2026-12-21 10:01:25.476",
  "host": "LAB-WIN10-01",
  "User": "LAB\\labuser",
  "Image": "C:\\Program Files\\Slack\\slack.exe",
  "EventType": "SetValue",
  "TargetObject": "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Slack",
  "Details": "C:\\Program Files\\Slack\\slack.exe --startup",
  "simulated": true
}
```

**Detection rules:** Sigma `detections/sigma/registry_set_win_run_key_persistence.yml` | Splunk `detections/splunk/04_registry_run_key.spl`

**Splunk search:**

```spl
# T1547.001 - Run key persistence (Sysmon EID 13)
index=sysmon source="*Microsoft-Windows-Sysmon/Operational" EventCode=13
    (TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\*" OR TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\*")
    NOT (Image="C:\\Program Files\\*" OR Image="C:\\Program Files (x86)\\*")
| table _time host User Image TargetObject Details
```

**How to investigate:** Read `Details` (the program being started), check its path, hash and signature, and who wrote the value. Compare with the benign event B03 below, which the rule filters out.

**Verdict guide:** Signed enterprise installer: Benign True Positive. Unknown binary from a user folder: True Positive.

## 5. LSASS Memory Access (`T1003.001`, Credential Access, severity Critical)

**What the attacker does:** Credential dumping tools open the LSASS process to read passwords and hashes from memory.

**What to look for:** Sysmon Event ID 10 where TargetImage is lsass.exe, GrantedAccess is a dump-capable mask, and SourceImage is not a known security tool.

**Simulated log event `S05`: Unknown process opens LSASS with access mask 0x1010**

```json
{
  "scenario": "T1003.001 LSASS Access",
  "source_type": "sysmon",
  "EventID": 10,
  "EventCode": 10,
  "UtcTime": "2026-12-21 10:00:56.984",
  "host": "LAB-WIN10-01",
  "User": "LAB\\labuser",
  "SourceImage": "C:\\Users\\Public\\x.exe",
  "TargetImage": "C:\\Windows\\System32\\lsass.exe",
  "GrantedAccess": "0x1010",
  "simulated": true
}
```

**Simulated log event `B04`: BENIGN: Defender scanning LSASS**

```json
{
  "scenario": "T1003.001 LSASS Access",
  "source_type": "sysmon",
  "EventID": 10,
  "EventCode": 10,
  "UtcTime": "2026-12-21 10:01:32.599",
  "host": "LAB-WIN10-01",
  "User": "LAB\\labuser",
  "SourceImage": "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe",
  "TargetImage": "C:\\Windows\\System32\\lsass.exe",
  "GrantedAccess": "0x1410",
  "simulated": true
}
```

**Detection rules:** Sigma `detections/sigma/process_access_win_lsass_credential_access.yml` | Splunk `detections/splunk/05_lsass_access.spl`

**Splunk search:**

```spl
# T1003.001 - LSASS access (Sysmon EID 10)
index=sysmon source="*Microsoft-Windows-Sysmon/Operational" EventCode=10
    TargetImage="*\\lsass.exe"
    GrantedAccess IN ("0x1010","0x1410","0x1438","0x143a","0x1fffff","0x1f3fff")
    NOT SourceImage IN ("*\\wmiprvse.exe","*\\MsMpEng.exe")
| table _time host SourceImage TargetImage GrantedAccess SourceProcessGUID
```

**How to investigate:** Check whether SourceImage is a verified EDR or AV agent. Unknown binaries in Temp, Public or AppData are high priority.

**Verdict guide:** Verified security agent: Benign True Positive, add it to the filter. Unknown source: True Positive, isolate the host, reset exposed credentials and escalate immediately.

## 6. Brute Force Followed by Success (`T1110`, Credential Access, severity High)

**What the attacker does:** Attackers try many passwords against an account; a success after many failures suggests the password was guessed.

**What to look for:** Windows Security Event ID 4625 repeated from one source IP, followed by 4624 for the same account (the Splunk search checks this order).

**Simulated log event `S06-01`: Failed logon (simulated brute force)**

```json
{
  "scenario": "T1110 Brute Force",
  "source_type": "wineventlog_security",
  "EventID": 4625,
  "EventCode": 4625,
  "UtcTime": "2026-12-21 10:01:52.722",
  "host": "LAB-WIN10-01",
  "TargetUserName": "labuser",
  "Account_Name": "labuser",
  "IpAddress": "10.0.0.50",
  "Source_Network_Address": "10.0.0.50",
  "LogonType": 3,
  "Logon_Type": 3,
  "simulated": true
}
```

**Simulated log event `S06-13`: Successful logon after the failures**

```json
{
  "scenario": "T1110 Brute Force",
  "source_type": "wineventlog_security",
  "EventID": 4624,
  "EventCode": 4624,
  "UtcTime": "2026-12-21 10:05:49.198",
  "host": "LAB-WIN10-01",
  "TargetUserName": "labuser",
  "Account_Name": "labuser",
  "IpAddress": "10.0.0.50",
  "Source_Network_Address": "10.0.0.50",
  "LogonType": 3,
  "Logon_Type": 3,
  "simulated": true
}
```

**Detection rules:** Sigma `detections/sigma/win_security_failed_logon_bruteforce.yml` | Splunk `detections/splunk/06_bruteforce_then_success.spl`

**Splunk search:**

```spl
# T1110 - Many failed logons followed by a success from the same source (Security 4625 -> 4624)
# Field names (Source_Network_Address, Logon_Type) depend on your Windows TA version; adjust if needed.
index=wineventlog source="WinEventLog:Security" (EventCode=4625 OR EventCode=4624)
| eval status=if(EventCode=4625,"fail","success")
| where status="fail" OR (status="success" AND (Logon_Type=3 OR Logon_Type=10))
| bin _time span=10m
| stats count(eval(status="fail")) AS failures
        count(eval(status="success")) AS successes
        min(eval(if(status="fail",_time,null()))) AS first_fail
        max(eval(if(status="success",_time,null()))) AS last_success
        BY _time Source_Network_Address
| where failures>=10 AND successes>=1 AND last_success>=first_fail
| convert ctime(first_fail) ctime(last_success)
```

**How to investigate:** Check whether the source IP is internal or external, what the account did after the 4624 logon, and whether other accounts were also attacked.

**Verdict guide:** Known scanner or stale service credential: Benign True Positive. Success after a failure burst from an unknown source: True Positive, reset the account and block the source.
