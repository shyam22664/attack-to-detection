# How the project fits together

```mermaid
flowchart LR
    A[Windows machine<br/>Sysmon + Security logs] --> B[Splunk]
    B --> C[Detection rules<br/>SPL searches]
    C --> D[Alert]
    D --> E[Analyst follows<br/>triage playbook]
    E --> F{Real attack?}
    F -->|Yes| G[Contain and escalate]
    F -->|No| H[Tune the rule]
    H --> C
```

The Sigma rules are the main copy of each detection. The Splunk searches are my tuned versions of them, and
`scripts/convert_rules.py` also generates SPL straight from the Sigma files so I can compare.

Everything under `sample_logs/` is simulated, and the checks in `scripts/validate_rules.py` run against that data.
GitHub Actions runs the same checks on every push.

## Why I set it up this way
- Sigma is vendor neutral, so the same rule can be converted for other SIEMs.
- Each rule is tested on benign events too, because a detection that fires on normal activity is not useful.
- The simulated tests show the logic works. A live lab (see `docs/lab_setup.md`) is what would show it works on real logs.

## Known limitations
- The validator is a small matcher, not a full Sigma engine. The pySigma conversion in CI is the stricter check.
- `powershell -e` is matched with a trailing space, so unusual spacing or quoting could slip past it.
- The Run key rule trusts `C:\Program Files\`. An attacker who can write from there would bypass it.
- The LSASS access masks are a common set, not a complete one. In production this should be paired with EDR data.
- The brute-force threshold (10 failures in 5 minutes) would need tuning for a real network.
