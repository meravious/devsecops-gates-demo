import json
import os
import re

CONTROLS = [
    ("C-01", "OS command injection (CWE-78)", "78"),
    ("C-02", "Path traversal (CWE-22)", "22"),
    ("C-03", "SQL injection (CWE-89)", "89"),
    ("C-04", "Cross-site scripting (CWE-79)", "79"),
]
GATE_CWES = {cwe for _, _, cwe in CONTROLS}
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}
CODE_LINES = 3


def cwes_of(result):
    tags = result.get("extra", {}).get("metadata", {}).get("cwe") or []
    if isinstance(tags, str):
        tags = [tags]
    found = set()
    for tag in tags:
        match = re.match(r"CWE-(\d+):", tag)
        if match:
            found.add(match.group(1))
    return found


def controls_of(location):
    return [control for control, _, cwe in CONTROLS if cwe in location["cwes"]]


def rules_of(location):
    return ", ".join(sorted(location["rules"]))


def source_lines(path, start, end):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().split("\n")
    except OSError:
        return []
    last = min(end, start + CODE_LINES - 1)
    code = []
    for number in range(start, last + 1):
        if 0 < number <= len(lines):
            code.append(f"{number} | {lines[number - 1].rstrip()[:200]}")
    return code


def nosemgrep_marks(changed_list):
    try:
        with open(changed_list, encoding="utf-8") as fh:
            changed = fh.read().split()
    except OSError:
        return []
    marks = []
    for path in changed:
        if not path.endswith((".py", ".js", ".ts")) or path.startswith(".github/"):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for number, line in enumerate(fh, 1):
                    if re.search(r"(#|//)\s*nosemgrep", line):
                        marks.append(f"{path}:{number}")
        except OSError:
            pass
    return marks


def load_results():
    if os.environ.get("SCAN_STEP", "success") != "success":
        raise RuntimeError(f"scan step {os.environ.get('SCAN_STEP')}")
    with open("semgrep.json", encoding="utf-8") as fh:
        return json.load(fh)


def group_by_location(results):
    locations = {}
    for result in results:
        hit = cwes_of(result) & GATE_CWES
        if not hit:
            continue
        key = (result["path"], result["start"]["line"])
        location = locations.setdefault(key, {"cwes": set(), "rules": set(), "end": 0})
        location["cwes"] |= hit
        location["rules"].add(result["check_id"].split(".")[-1])
        location["end"] = max(location["end"], result.get("end", {}).get("line", 0))
    return dict(sorted(locations.items()))


def control_result(error, count):
    if error:
        return "ERROR"
    return "FAIL" if count else "PASS"


def build_report(mode, gate, why, error, locations, marks, scan_errors):
    lines = [
        f"## #303 SAST gate (Semgrep): {gate}",
        f"Mode: **{MODES[mode]}**",
        f"**Why:** {why}.",
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-303`",
        "",
        "| Control | Rule | Result | Findings |",
        "|---|---|---|---|",
    ]
    for control, name, cwe in CONTROLS:
        count = sum(1 for location in locations.values() if cwe in location["cwes"])
        lines.append(f"| {control} | {name} | **{control_result(error, count)}** | {count} |")
    lines.append(f"| **Total** | | **{gate}** | **{len(locations)}** |")

    for control, name, cwe in CONTROLS:
        selected = [(key, loc) for key, loc in locations.items() if cwe in loc["cwes"]]
        if not selected:
            continue
        lines += ["", f"### {control} {name}: FAIL"]
        for (path, line), location in selected:
            lines += [f"#### `{path}:{line}`", f"- Rule: {rules_of(location)}"]
            code = source_lines(path, line, location["end"])
            if code:
                lines += ["```", *code, "```"]

    if marks:
        listed = ", ".join(f"`{mark}`" for mark in marks)
        lines += ["", f"Skipped by `nosemgrep` (needs a reviewer): {listed}"]
    if scan_errors:
        lines += ["", f"Semgrep scan errors: {scan_errors} (do not block, see the Semgrep Scan log)"]
    return lines


def build_evidence(mode, gate, error, locations, marks, scan_errors):
    findings = []
    for (path, line), location in locations.items():
        findings.append({
            "controls": controls_of(location),
            "cwe": [f"CWE-{cwe}" for cwe in sorted(location["cwes"])],
            "file": path,
            "line": line,
            "rules": sorted(location["rules"]),
            "code": source_lines(path, line, location["end"]),
        })
    return {
        "gate": gate,
        "mode": MODES[mode],
        "error": error,
        "total": len(findings),
        "findings": findings,
        "skipped_by_nosemgrep": marks,
        "scan_errors": scan_errors,
    }


def main():
    mode = os.environ.get("GATE_MODE", "enforce")
    if mode not in MODES:
        mode = "enforce"

    error = None
    try:
        data = load_results()
    except Exception as exc:
        error, data = str(exc), {"results": [], "errors": []}

    locations = group_by_location(data.get("results", []))
    marks = nosemgrep_marks(os.environ.get("CHANGED", ""))
    scan_errors = len(data.get("errors", []))

    gate = "FAILED" if error or locations else "PASSED"
    if error:
        why = f"Semgrep result missing ({error})"
    elif locations:
        why = f"Semgrep found {len(locations)} C-01 to C-04 finding location(s) on lines this change adds"
    else:
        why = "Semgrep found no C-01 to C-04 finding on lines this change adds"

    report = build_report(mode, gate, why, error, locations, marks, scan_errors)
    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(report) + "\n")

    evidence = build_evidence(mode, gate, error, locations, marks, scan_errors)
    with open("findings.json", "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2)

    level = {"enforce": "error", "warning": "warning"}.get(mode)
    if level:
        for (path, line), location in locations.items():
            controls = ", ".join(controls_of(location))
            print(f"::{level} file={path},line={line},title=#303 {controls}::Semgrep {rules_of(location)}")

    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
