# Lab Attack Simulations

Run only in your isolated lab, on VMs you own. Windows Defender may block some tests; use a snapshot and
disable real-time protection only inside the lab VM if needed.

| # | Scenario | How to simulate | Expected detection |
|---|----------|-----------------|--------------------|
| 1 | Encoded PowerShell | `powershell -enc <base64 of a harmless command such as Get-Date>` or Atomic Red Team `Invoke-AtomicTest T1059.001` | 01 SPL / Sigma encoded PowerShell |
| 2 | Office spawning shell | Open a lab-made document with a harmless macro that runs `cmd /c whoami`, or use `Invoke-AtomicTest T1566.001` | 02 |
| 3 | Scheduled task | `schtasks /create /tn LabTask /tr notepad.exe /sc minute /mo 5` (delete it afterwards) or `Invoke-AtomicTest T1053.005` | 03 |
| 4 | Run key | `reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /d notepad.exe` (remove afterwards) or `Invoke-AtomicTest T1547.001` | 04 |
| 5 | LSASS access | `Invoke-AtomicTest T1003.001` (use a snapshot; this is the most likely test to be blocked by Defender) | 05 |
| 6 | Brute force | From Kali: `hydra -l labuser -P small_wordlist.txt smb://<windows-lab-ip>`, then log in with the correct password | 06 |

Atomic Red Team: https://github.com/redcanaryco/atomic-red-team (install the Invoke-AtomicRedTeam module inside the lab VM).
After each test, run `Invoke-AtomicTest <id> -Cleanup` where available.
