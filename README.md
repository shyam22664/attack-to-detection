# Attack-to-Detection

![validate-detections](https://github.com/shyam22664/attack-to-detection/actions/workflows/validate.yml/badge.svg)

A SOC detection project by P. Venkata Sai Shyam. I picked six common attacks on Windows machines, wrote detection
rules for them in Sigma and Splunk SPL, and made sample logs to test the rules against. There is also a walkthrough
of how each attack is found and a Tier-1 triage playbook.

> The sample logs are **simulated**. I have not captured them from a real attack yet, and I have not run the searches
> in a live Splunk lab. See "What is tested" below.

## How it works

```mermaid
flowchart LR
    A[Attack on a<br/>Windows machine] --> B[Sysmon / Windows<br/>write log events]
    B --> C[Detection rule<br/>matches the pattern]
    C --> D[Alert]
    D --> E[Analyst triages<br/>with the playbook]
```

1. An attack runs on a Windows machine, for example a hidden PowerShell command.
2. Windows and Sysmon record events about it.
3. A detection rule looks for the pattern that attack leaves in those events.
4. If it matches, an alert is raised and an analyst decides whether it is real, using the playbook.

This repo has the rules, the sample logs, the walkthroughs and the playbook. More detail is in
[docs/architecture.md](docs/architecture.md).

## The six detections

| # | Detection | MITRE ID | Tactic | Event ID | Severity |
|---|-----------|----------|--------|----------|----------|
| 1 | Encoded PowerShell execution | `T1059.001` | Execution | Sysmon `1` | High |
| 2 | Office application spawning a shell | `T1566.001` | Initial Access | Sysmon `1` | High |
| 3 | Scheduled task persistence | `T1053.005` | Persistence | Sysmon `1` | Medium |
| 4 | Registry Run key persistence | `T1547.001` | Persistence | Sysmon `13` | Medium |
| 5 | LSASS memory access | `T1003.001` | Credential Access | Sysmon `10` | Critical |
| 6 | Brute force followed by a successful logon | `T1110` | Credential Access | Security `4625`, `4624` | High |

False-positive notes for each one are in [docs/mitre_coverage_matrix.md](docs/mitre_coverage_matrix.md).

## Where to look

- Rules: [detections/sigma](detections/sigma) and [detections/splunk](detections/splunk)
- Logs: [sample_logs](sample_logs/README.md)
- How each attack is found, with the log event and the search: [docs/detection_walkthroughs.md](docs/detection_walkthroughs.md)
- Triage steps: [playbooks/tier1_triage_playbook.md](playbooks/tier1_triage_playbook.md)
- Example report: [docs/sample_incident_report_bruteforce.md](docs/sample_incident_report_bruteforce.md)
- Lab plan for testing on real logs: [docs/lab_setup.md](docs/lab_setup.md) and [lab/atomic_tests.md](lab/atomic_tests.md)

```text
attack-to-detection/
├── detections/
│   ├── sigma/               # 6 Sigma rules
│   ├── splunk/              # 6 SPL searches, all_detections.spl, timeline_process_tree.spl, savedsearches.conf
│   └── generated/splunk/    # SPL generated from the Sigma rules with pySigma
├── sample_logs/             # simulated events (JSON and JSONL)
├── playbooks/               # Tier-1 triage playbook
├── lab/                     # forwarder config and attack simulation notes
├── scripts/                 # validate_rules.py, convert_rules.py, make_samples.py, build_artifacts.py
└── docs/                    # walkthroughs, ATT&CK matrix, lab setup, report template and sample
```

## What is tested

Done (and run automatically by GitHub Actions on every push):
- Sigma rules are valid YAML with IDs, required fields and ATT&CK tags
- Each rule fires on the attack events and stays quiet on the benign events in the 27 simulated events
- The sample log fields are correct and every file mentioned in the docs exists
- The Sigma rules convert to Splunk SPL with pySigma

Not done yet:
- Running the SPL searches in a real Splunk
- Testing the rules against real attack logs from a lab

Lab checklist (I will tick these only after testing them for real):

| Scenario | Fired in lab |
|----------|--------------|
| 1. Encoded PowerShell | [ ] |
| 2. Office spawning shell | [ ] |
| 3. Scheduled task | [ ] |
| 4. Run key | [ ] |
| 5. LSASS access | [ ] |
| 6. Brute force | [ ] |

## Run the checks yourself

```bash
pip install -r requirements.txt
python scripts/validate_rules.py     # tests the rules against the sample logs
python scripts/convert_rules.py      # Sigma to Splunk SPL with pySigma
python scripts/build_artifacts.py    # rebuilds saved searches, all_detections.spl and the walkthroughs
```

## Author

P. Venkata Sai Shyam, B.Tech CSE (Cybersecurity), 2026
[Portfolio](https://shyamportfolio-jet.vercel.app/) | [LinkedIn](https://www.linkedin.com/in/sai-shyam-a89a9b255) | [GitHub](https://github.com/shyam22664)

Only use these rules and simulations on systems you own or are allowed to monitor.
