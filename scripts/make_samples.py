"""Makes the simulated sample logs (sample_logs/*.json and *.jsonl).

These events are simulated, not captured from a real system. `expected` lists the rules that should fire on
each event, and validate_rules.py checks that.
"""
import base64, json, pathlib, uuid
from datetime import datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parent.parent
NS = uuid.UUID("12345678-1234-5678-1234-567812345678")
HOST = "LAB-WIN10-01"
clock = [datetime(2026, 12, 21, 10, 0, 0)]

def b64(s): return base64.b64encode(s.encode("utf-16-le")).decode()
def guid(key): return "{" + str(uuid.uuid5(NS, key)).upper() + "}"
def ts(step=7):
    clock[0] += timedelta(seconds=step, milliseconds=123)
    return clock[0].strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD = r"C:\Windows\System32\cmd.exe"
EXPL = r"C:\Windows\explorer.exe"
events = []

def sysmon(id, scenario, desc, eid, expected, **f):
    e = dict(id=id, scenario=scenario, source_type="sysmon", EventID=eid, EventCode=eid, UtcTime=ts(),
             host=HOST, User=r"LAB\labuser", desc=desc, **f)
    if eid == 1:
        e["ProcessGuid"] = guid(id)
        e["ParentProcessGuid"] = f.get("ParentProcessGuid") or guid("parent:" + f["ParentImage"])
    e["expected"] = expected
    events.append(e)
    return e

def sec(id, scenario, desc, eid, expected, step=20, **f):
    events.append(dict(id=id, scenario=scenario, source_type="wineventlog_security", EventID=eid, EventCode=eid,
                       UtcTime=ts(step), host=HOST, desc=desc, **f, expected=expected))

T1 = "T1059.001 Encoded PowerShell"
s01 = sysmon("S01", T1, "Encoded PowerShell launched from explorer", 1, ["proc_creation_win_powershell_encoded"],
             Image=PS, CommandLine=f"powershell.exe -nop -w hidden -enc {b64('Write-Host simulated-test')}", ParentImage=EXPL)
sysmon("S01-child", T1, "Child process of S01 (used to demonstrate walking the process tree)", 1, [],
       Image=r"C:\Windows\System32\whoami.exe", CommandLine="whoami.exe /all", ParentImage=PS,
       ParentProcessGuid=s01["ProcessGuid"])
sysmon("S07", T1, "Encoded PowerShell using -EncodedCommand", 1, ["proc_creation_win_powershell_encoded"],
       Image=PS, CommandLine=f"powershell.exe -NoProfile -EncodedCommand {b64('Get-Process')}", ParentImage=CMD)
sysmon("S08", T1, "Encoded PowerShell using the short -e abbreviation", 1, ["proc_creation_win_powershell_encoded"],
       Image=PS, CommandLine=f"powershell.exe -e {b64('Get-Date')}", ParentImage=EXPL)
sysmon("S02", "T1566.001 Office Spawning Shell", "Word spawning cmd.exe", 1, ["proc_creation_win_office_spawn_shell"],
       Image=CMD, CommandLine="cmd.exe /c whoami", ParentImage=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE")
sysmon("S03", "T1053.005 Scheduled Task", "Scheduled task created for persistence", 1, ["proc_creation_win_schtasks_create"],
       Image=r"C:\Windows\System32\schtasks.exe",
       CommandLine=r"schtasks.exe /create /tn Updater /tr C:\Users\Public\a.exe /sc minute /mo 5", ParentImage=CMD)
sysmon("S04", "T1547.001 Run Key", "Run key written by a binary in the Public folder", 13, ["registry_set_win_run_key_persistence"],
       Image=r"C:\Users\Public\a.exe", EventType="SetValue",
       TargetObject=r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Updater", Details=r"C:\Users\Public\a.exe")
sysmon("S05", "T1003.001 LSASS Access", "Unknown process opens LSASS with access mask 0x1010", 10, ["process_access_win_lsass_credential_access"],
       SourceImage=r"C:\Users\Public\x.exe", TargetImage=r"C:\Windows\System32\lsass.exe", GrantedAccess="0x1010")
# Benign events (must not alert)
sysmon("B01", T1, "BENIGN: PowerShell running a normal script", 1, [], Image=PS,
       CommandLine=r"powershell.exe -File C:\Scripts\backup.ps1", ParentImage=EXPL)
sysmon("B06", T1, "BENIGN: -ExecutionPolicy must not match the -e check", 1, [], Image=PS,
       CommandLine=r"powershell.exe -ExecutionPolicy Bypass -File C:\Scripts\inventory.ps1", ParentImage=EXPL)
sysmon("B02", "T1566.001 Office Spawning Shell", "BENIGN: Explorer opening cmd.exe", 1, [], Image=CMD,
       CommandLine="cmd.exe", ParentImage=EXPL)
sysmon("B03", "T1547.001 Run Key", "BENIGN: installed app writes its own Run key", 13, [],
       Image=r"C:\Program Files\Slack\slack.exe", EventType="SetValue",
       TargetObject=r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Run\Slack",
       Details=r"C:\Program Files\Slack\slack.exe --startup")
sysmon("B04", "T1003.001 LSASS Access", "BENIGN: Defender scanning LSASS", 10, [],
       SourceImage=r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
       TargetImage=r"C:\Windows\System32\lsass.exe", GrantedAccess="0x1410")
# Brute force: 12 failures then a success from one IP; plus an unrelated single typo
BF = "T1110 Brute Force"
for i in range(12):
    sec(f"S06-{i+1:02d}", BF, "Failed logon (simulated brute force)", 4625, ["failed_logon"],
        TargetUserName="labuser", Account_Name="labuser", IpAddress="10.0.0.50", Source_Network_Address="10.0.0.50", LogonType=3, Logon_Type=3)
# Expected is [] on purpose: a single 4624 is a normal logon. It only matters after the failures, and that
# failure-then-success check is done by the stateful Splunk search (06), not by a single-event Sigma match.
sec("S06-13", BF, "Successful logon after the failures", 4624, [], step=15,
    TargetUserName="labuser", Account_Name="labuser", IpAddress="10.0.0.50", Source_Network_Address="10.0.0.50", LogonType=3, Logon_Type=3)
sec("B05", BF, "BENIGN: single typo from a normal workstation", 4625, ["failed_logon"], step=60,
    TargetUserName="alice", Account_Name="alice", IpAddress="10.0.0.20", Source_Network_Address="10.0.0.20", LogonType=2, Logon_Type=2)

for e in events: e["simulated"] = True
(ROOT / "sample_logs").mkdir(exist_ok=True)
(ROOT / "sample_logs" / "sysmon_attack_samples.json").write_text(json.dumps(events, indent=2))
(ROOT / "sample_logs" / "sysmon_attack_samples.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n")
print(f"wrote {len(events)} simulated events (JSON + JSONL)")
