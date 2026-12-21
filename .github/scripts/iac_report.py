import json
import os
import re

CONTROLS = [
    ("I-01", 'IAM policy grants "*" on "*"', ["AWS-0057"]),
    ("I-02", "SSH or RDP open to the internet", ["AWS-0107", "AWS-0105"]),
    ("I-03", "Pod breaks Pod Security Standards Baseline",
     ["KSV-0017", "KSV-0103", "KSV-0009", "KSV-0010", "KSV-0008", "KSV-0023", "KSV-0022"]),
    ("I-04", "cluster-admin binding or wildcard RBAC", ["KSV-0111", "KSV-0044"]),
]
ADMIN_PORTS = (22, 3389)
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}
LEVELS = {"enforce": "error", "warning": "warning", "monitor": None}
WILDCARD_ACTION = re.compile(r'(?i)\bactions?"?\s*[=:]\s*\[?\s*"\*"')
WILDCARD_RESOURCE = re.compile(r'(?i)\bresources?"?\s*[=:]\s*\[?\s*"\*"')


def norm(check_id):
    plain = re.sub(r"^AVD-", "", check_id or "").replace("-", "")
    match = re.match(r"([A-Z]+)0*(\d+)$", plain)
    return f"{match.group(1)}{match.group(2)}" if match else plain


def env_json(name):
    value = os.environ.get(name, "")
    return json.loads(value) if value else None


def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().split("\n")
    except OSError:
        return []


def enclosing_blocks(lines, line):
    stack, blocks = [], []
    for number, text in enumerate(lines, 1):
        for char in text:
            if char == "{":
                stack.append(number)
            elif char == "}" and stack:
                start = stack.pop()
                if start <= line <= number:
                    blocks.append((start, number))
    return sorted(blocks, key=lambda block: block[1] - block[0])


def block_texts(finding):
    lines = read_lines(finding["file"])
    if not finding["file"].endswith(".tf"):
        return ["\n".join(lines)] if lines else []
    return ["\n".join(lines[start - 1:end]) for start, end in enclosing_blocks(lines, finding["start"])]


def grants_all(finding):
    return any(WILDCARD_ACTION.search(text) and WILDCARD_RESOURCE.search(text) for text in block_texts(finding))


def open_ports(finding):
    texts = block_texts(finding)
    if not texts:
        return "ports unknown"
    fields = dict(re.findall(r'(?m)^\s*(from_port|to_port|protocol)\s*=\s*"?(-?\w+)"?', texts[0]))
    if fields.get("protocol") in ("-1", "all") or "from_port" not in fields:
        return "all ports"
    low, high = int(fields["from_port"]), int(fields.get("to_port", fields["from_port"]))
    hits = [str(port) for port in ADMIN_PORTS if low <= port <= high]
    return "port " + ", ".join(hits) if hits else None


def in_control(control, finding):
    if control == "I-01":
        return grants_all(finding)
    if control == "I-02":
        finding["ports"] = open_ports(finding)
        return finding["ports"] is not None
    return True


def load_scan():
    step = os.environ.get("IAC_STEP", "success")
    if step != "success":
        return None, None, f"scan job {step}"
    try:
        results, scanned = env_json("IAC_RESULTS"), env_json("IAC_SCANNED")
    except ValueError as error:
        return None, None, f"scan output unreadable ({error})"
    if results is None:
        return None, None, "scan output missing"
    return results, scanned or [], None


def split_by_control(results):
    by_control = {control: [] for control, _, _ in CONTROLS}
    other = []
    for finding in results:
        control = next((c for c, _, ids in CONTROLS if norm(finding["id"]) in {norm(i) for i in ids}), None)
        if control and in_control(control, finding):
            by_control[control].append(dict(finding, control=control))
        else:
            other.append(finding)
    return by_control, other


def code_lines(finding):
    if finding.get("code"):
        return [f"{row['n']} | {row['text'].rstrip()}" for row in finding["code"]]
    lines = read_lines(finding["file"])
    start, end = finding["start"], min(finding["end"] or finding["start"], finding["start"] + 11)
    return [f"{n} | {lines[n - 1].rstrip()}" for n in range(start, end + 1) if 0 < n <= len(lines)]


def control_section(control, name, result, findings):
    out = ["", f"### {control} {name}: {result}"]
    if result == "PASS":
        out.append("No findings.")
    if result == "ERROR":
        out.append("No result: see the Trivy IaC Scan job log.")
    for finding in findings:
        out += [
            f"#### `{finding['file']}:{finding['start']}`",
            f"- Rule: {finding['id']}, {finding['title']}",
        ]
        if finding.get("resource"):
            out.append(f"- Resource: `{finding['resource']}`")
        out.append(f"- Trivy: {finding['message']}" + (f" ({finding['ports']})" if finding.get("ports") else ""))
        code = code_lines(finding)
        if code:
            out += ["```" + ("hcl" if finding["file"].endswith(".tf") else "yaml"), *code, "```"]
    return out


def annotations(mode, findings):
    level = LEVELS[mode]
    if not level:
        return []
    return [f"::{level} file={f['file']},line={f['start']},title=#205 {f['control']}: {f['id']}::{f['message']}"
            for f in findings]


def main():
    mode = os.environ.get("GATE_MODE", "enforce")
    if mode not in MODES:
        mode = "enforce"

    results, scanned, error = load_scan()
    errors = [f"Trivy IaC scan ({error})"] if error else []
    by_control, other = split_by_control(results or [])
    findings = [f for control, _, _ in CONTROLS for f in by_control[control]]

    def result_of(control):
        return "ERROR" if error else "FAIL" if by_control[control] else "PASS"

    gate = "FAILED" if error or findings else "PASSED"
    if errors:
        why = "scan result missing: " + "; ".join(errors)
    elif findings:
        why = f"{len(findings)} finding(s) in this change"
    else:
        why = "no finding in this change"

    lines = [
        f"## #205 IaC gate: {gate}",
        f"Mode: **{MODES[mode]}**",
        f"**Why:** {why}.",
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-205`.",
        "",
        "| Control | Rule | Result | Findings |",
        "|---|---|---|---|",
    ]
    for control, name, _ in CONTROLS:
        lines.append(f"| {control} | {name} | **{result_of(control)}** | {len(by_control[control])} |")
    lines.append(f"| **Total** | | **{gate}** | **{len(findings)}** |")
    for control, name, _ in CONTROLS:
        lines += control_section(control, name, result_of(control), by_control[control])
    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    evidence = {
        "gate": gate,
        "mode": mode,
        "errors": errors,
        "findings": findings,
        "iac_files_scanned": scanned or [],
        "other_trivy_findings": other,
    }
    with open("iac.json", "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2)

    for line in annotations(mode, findings):
        print(line)
    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
