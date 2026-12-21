import json
import os
import re
import subprocess

CONTROLS = [
    ("C-01", "OS command injection (CWE-78)", "78"),
    ("C-02", "Path traversal (CWE-22)", "22"),
    ("C-03", "SQL injection (CWE-89)", "89"),
    ("C-04", "Cross-site scripting (CWE-79)", "79"),
]
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}


def cwes(result):
    tags = result.get("extra", {}).get("metadata", {}).get("cwe") or []
    tags = [tags] if isinstance(tags, str) else tags
    return {m.group(1) for t in tags if (m := re.match(r"CWE-(\d+):", t))}


def source_lines(path, start, end):
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
    except OSError:
        return []
    return [f"{n} | {lines[n - 1].rstrip()[:200]}" for n in range(start, min(end, start + 2) + 1) if 0 < n <= len(lines)]


def commit_of(path, number):
    """The commit that added this line (git blame; the gate job checks out full history)."""
    try:
        out = subprocess.run(["git", "blame", "--porcelain", "-L", f"{number},{number}", "HEAD", "--", path],
                             capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    sha = out.split(" ", 1)[0] if out else ""
    return sha if re.fullmatch(r"[0-9a-f]{40}", sha) else None


def suppressed(changed_list):
    marks = []
    try:
        files = [f for f in open(changed_list, encoding="utf-8").read().split()
                 if f.endswith((".py", ".js", ".ts")) and not f.startswith(".github/")]   # Semgrep skips .github/
    except OSError:
        return marks
    for path in files:
        try:
            for n, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
                if re.search(r"(#|//)\s*nosemgrep", line):
                    marks.append(f"{path}:{n}")
        except OSError:
            pass
    return marks


def main():
    mode = os.environ.get("GATE_MODE", "enforce")
    mode = mode if mode in MODES else "enforce"
    error = None
    try:
        if os.environ.get("SCAN_STEP", "success") != "success":
            raise RuntimeError(f"scan step {os.environ.get('SCAN_STEP')}")
        data = json.load(open("semgrep.json", encoding="utf-8"))
    except Exception as exc:
        error, data = str(exc), {"results": [], "errors": []}

    gate_cwes = {cwe for _, _, cwe in CONTROLS}
    locations = {}
    for r in data.get("results", []):
        hit = cwes(r) & gate_cwes
        if hit:
            loc = locations.setdefault((r["path"], r["start"]["line"]), {"cwes": set(), "rules": set(), "end": 0})
            loc["cwes"] |= hit
            loc["rules"].add(r["check_id"].split(".")[-1])
            loc["end"] = max(loc["end"], r.get("end", {}).get("line", 0))

    for (path, line), loc in locations.items():
        loc["commit"] = commit_of(path, line)

    gate = "FAILED" if error or locations else "PASSED"
    if error:
        why = f"Semgrep result missing ({error})"
    elif locations:
        why = f"Semgrep found {len(locations)} C-01 to C-04 finding location(s) on lines this change adds"
    else:
        why = "Semgrep found no C-01 to C-04 finding on lines this change adds"

    out = [
        f"## #303 SAST gate (Semgrep): {gate}",
        f"Mode: **{MODES[mode]}**",
        f"**Why:** {why}.",
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-303`",
        "",
        "| Control | Rule | Result | Findings |",
        "|---|---|---|---|",
    ]
    for control, name, cwe in CONTROLS:
        n = sum(1 for loc in locations.values() if cwe in loc["cwes"])
        out.append(f"| {control} | {name} | **{'ERROR' if error else 'FAIL' if n else 'PASS'}** | {n} |")
    out.append(f"| **Total** | | **{gate}** | **{len(locations)}** |")

    for control, name, cwe in CONTROLS:
        selected = [(k, loc) for k, loc in sorted(locations.items()) if cwe in loc["cwes"]]
        if not selected:
            continue
        out += ["", f"### {control} {name}: FAIL"]
        for (path, line), loc in selected:
            out += [f"#### `{path}:{line}`", f"- Rule: {', '.join(sorted(loc['rules']))}"]
            if loc["commit"]:
                out.append(f"- Commit: `{loc['commit'][:7]}`")
            code = source_lines(path, line, loc["end"])
            if code:
                out += ["```", *code, "```"]
    marks = suppressed(os.environ.get("CHANGED", ""))
    if marks:
        out += ["", f"Skipped by `nosemgrep` (needs a reviewer): {', '.join(f'`{m}`' for m in marks)}"]
    if data.get("errors"):
        out += ["", f"Semgrep scan errors: {len(data['errors'])} (do not block, see the Semgrep Scan log)"]

    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    findings = [{
        "controls": [c for c, _, cwe in CONTROLS if cwe in loc["cwes"]],
        "cwe": [f"CWE-{c}" for c in sorted(loc["cwes"])],
        "file": path, "line": line, "commit": loc["commit"], "rules": sorted(loc["rules"]),
        "code": source_lines(path, line, loc["end"]),
    } for (path, line), loc in sorted(locations.items())]
    with open("findings.json", "w", encoding="utf-8") as fh:
        json.dump({"gate": gate, "mode": MODES[mode], "error": error, "total": len(findings),
                   "findings": findings, "skipped_by_nosemgrep": marks,
                   "scan_errors": len(data.get("errors", []))}, fh, indent=2)
    level = {"enforce": "error", "warning": "warning"}.get(mode)
    if level:
        for (path, line), loc in sorted(locations.items()):
            controls = ", ".join(c for c, _, cwe in CONTROLS if cwe in loc["cwes"])
            print(f"::{level} file={path},line={line},title=#303 {controls}::Semgrep {', '.join(sorted(loc['rules']))}")
    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
