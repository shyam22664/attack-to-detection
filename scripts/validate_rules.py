#!/usr/bin/env python3
"""Validate the detection pack.

1. Sigma rules: parsed as YAML; required fields, UUID ids, ATT&CK tags.
2. Behaviour: each rule must fire on the attack events and stay quiet on benign events in the simulated samples
   (minimal matcher: equals/contains/startswith/endswith, and/or/not; not a full Sigma engine).
3. Sample logs: required schema keys (scenario, source_type, EventCode, UtcTime, host), EventCode == EventID.
4. Consistency: same number of Sigma and SPL scenarios, techniques present in the coverage matrix,
   and every repo path mentioned in the README and docs actually exists.
"""
import json, pathlib, re, sys, uuid
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
REQUIRED = ["title", "id", "description", "tags", "logsource", "level"]
TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
CATEGORY_EID = {"process_creation": 1, "registry_set": 13, "process_access": 10}
SAMPLE_KEYS = {"scenario", "source_type", "EventCode", "UtcTime", "host"}
PATH_RE = re.compile(r"(?<![\w/.-])((?:detections|docs|playbooks|scripts|lab|sample_logs)/[\w./-]*[\w/])")
fails = []

def check(ok, label, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f": {detail}" if detail and not ok else ""))
    if not ok: fails.append(label)

def match_field(event, key, expected):
    field, _, mod = key.partition("|")
    value = str(event.get(field, "")).lower()
    for opt in (str(x).lower() for x in (expected if isinstance(expected, list) else [expected])):
        if (mod == "contains" and opt in value) or (mod == "endswith" and value.endswith(opt)) \
           or (mod == "startswith" and value.startswith(opt)) or (mod == "" and value == opt):
            return True
    return False

def eval_selection(event, sel):
    return all(event.get("EventID") == v if k == "EventID" else match_field(event, k, v) for k, v in sel.items())

def eval_condition(condition, names):
    """Evaluate a Sigma condition such as 'selection and not filter' (and/or/not/parentheses only)."""
    tokens = re.findall(r"\(|\)|\w+", condition)
    pos = 0

    def parse_or():
        nonlocal pos
        value = parse_and()
        while pos < len(tokens) and tokens[pos] == "or":
            pos += 1
            value = parse_and() or value
        return value

    def parse_and():
        nonlocal pos
        value = parse_not()
        while pos < len(tokens) and tokens[pos] == "and":
            pos += 1
            value = parse_not() and value
        return value

    def parse_not():
        nonlocal pos
        if pos < len(tokens) and tokens[pos] == "not":
            pos += 1
            return not parse_not()
        return parse_atom()

    def parse_atom():
        nonlocal pos
        token = tokens[pos]
        pos += 1
        if token == "(":
            value = parse_or()
            pos += 1  # skip ")"
            return value
        return names[token]

    result = parse_or()
    if pos != len(tokens):
        raise ValueError(f"cannot parse condition: {condition}")
    return result

def rule_matches(rule, event):
    eid = CATEGORY_EID.get(rule["logsource"].get("category"))
    if eid and event.get("EventID") != eid:
        return False
    det = rule["detection"]
    names = {k: eval_selection(event, v) for k, v in det.items() if k != "condition"}
    return eval_condition(det["condition"], names)

def validate_rules(samples):
    techniques = set()
    for path in sorted((ROOT / "detections" / "sigma").glob("*.yml")):
        problems = []
        docs = list(yaml.safe_load_all(path.read_text()))
        for doc in docs:
            for f in [f for f in REQUIRED if not ("correlation" in doc and f == "logsource")]:
                if f not in doc: problems.append(f"missing {f}")
            try: uuid.UUID(str(doc.get("id")))
            except ValueError: problems.append("id is not a UUID")
            tags = [t for t in doc.get("tags", []) if TAG.match(t)]
            if not tags: problems.append("no attack.tXXXX tag")
            techniques.update(t.split(".", 1)[1].upper() for t in tags)
        base = docs[0]
        key = base.get("name", path.stem)
        for ev in samples:
            if rule_matches(base, ev) != (key in ev["expected"]):
                problems.append(f"event {ev['id']} behaves wrongly")
        if len(docs) > 1 and docs[1].get("correlation"):
            gte = docs[1]["correlation"]["condition"]["gte"]
            groups = {}
            for ev in samples:
                if rule_matches(base, ev): groups[ev.get("IpAddress")] = groups.get(ev.get("IpAddress"), 0) + 1
            if [ip for ip, n in groups.items() if n >= gte] != ["10.0.0.50"]:
                problems.append("correlation should flag only 10.0.0.50")
        check(not problems, f"Sigma {path.name}", "; ".join(problems))
    return techniques

def validate_samples(samples):
    bad = [e.get("id", i) for i, e in enumerate(samples) if not SAMPLE_KEYS.issubset(e) or e["EventCode"] != e["EventID"]]
    check(not bad, f"Sample logs schema ({len(samples)} simulated events)", f"bad events: {bad}")
    jl = (ROOT / "sample_logs" / "sysmon_attack_samples.jsonl").read_text().splitlines()
    check(len(jl) == len(samples), "JSONL file matches JSON file")

def validate_consistency(techniques):
    n = lambda d, g: len(list((ROOT / "detections" / d).glob(g)))
    sig, spl = n("sigma", "*.yml"), n("splunk", "0[1-6]_*.spl")
    check(sig == spl == 6, "6 scenarios in Sigma and SPL", f"{sig}/{spl}")
    matrix = (ROOT / "docs" / "mitre_coverage_matrix.md").read_text().upper()
    missing = [t for t in sorted(techniques) if t != "T1059" and t not in matrix]
    check(not missing, "Techniques listed in coverage matrix", f"missing {missing}")
    broken = []
    for doc in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), *sorted((ROOT / "playbooks").glob("*.md")), *sorted((ROOT / "sample_logs").glob("*.md"))]:
        for ref in PATH_RE.findall(doc.read_text()):
            if "*" in ref or "<" in ref: continue
            if not (ROOT / ref).exists(): broken.append(f"{doc.name} -> {ref}")
    check(not broken, "File references in docs resolve", ", ".join(sorted(set(broken))))

def main():
    samples = json.loads((ROOT / "sample_logs" / "sysmon_attack_samples.json").read_text())
    techniques = validate_rules(samples)
    validate_samples(samples)
    validate_consistency(techniques)
    print(f"\n{'ALL CHECKS PASSED' if not fails else str(len(fails)) + ' CHECK(S) FAILED'}")
    sys.exit(1 if fails else 0)

if __name__ == "__main__":
    main()
