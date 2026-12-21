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
HOTSPOT_CWES = {"command-injection": "78", "path-traversal-injection": "22", "sql-injection": "89", "xss": "79"}
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}
FOLDER = "sonar/"


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True).stdout


def base_commit():
    if os.environ.get("EVENT") == "pull_request":
        base = git("rev-parse", "HEAD^1").strip()
    else:
        base = os.environ.get("BEFORE", "")
    if base and git("cat-file", "-t", base).strip() == "commit":
        return base
    return git("merge-base", "origin/main", "HEAD").strip()   # manual run or new branch: the branch's own changes


def added_lines(base):
    added, path = set(), None
    for line in git("diff", "-U0", "--no-color", base, "HEAD").splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("@@") and path:
            start, count = re.search(r"\+(\d+)(?:,(\d+))?", line).groups()
            added.update((path, n) for n in range(int(start), int(start) + int(count or 1)))
    return added


def load_json(name, key):
    with open(FOLDER + name, encoding="utf-8") as fh:
        return json.load(fh)[key]


def sonar_findings():
    rule_cwes = {}
    with open(FOLDER + "rule-cwe.txt", encoding="utf-8") as fh:
        for line in fh:
            key, cwe = line.split()
            rule_cwes.setdefault(key, set()).add(cwe)
    found = []
    for issue in load_json("issues.json", "issues"):
        found.append({"rule": issue["rule"], "path": issue["component"].split(":", 1)[1],
                      "line": issue.get("line", 0), "cwes": set(rule_cwes.get(issue["rule"], ()))})
    for hotspot in load_json("hotspots.json", "hotspots"):
        cwes = set(rule_cwes.get(hotspot["ruleKey"], ()))
        if hotspot.get("securityCategory") in HOTSPOT_CWES:
            cwes.add(HOTSPOT_CWES[hotspot["securityCategory"]])
        found.append({"rule": hotspot["ruleKey"], "path": hotspot["component"].split(":", 1)[1],
                      "line": hotspot.get("line", 0), "cwes": cwes})
    return found


def main():
    mode = os.environ.get("GATE_MODE", "enforce")
    if mode not in MODES:
        mode = "enforce"
    error = None
    try:
        if os.environ.get("SCAN_STEP", "success") != "success":
            raise RuntimeError(f"scan step {os.environ.get('SCAN_STEP')}")
        findings = sonar_findings()
    except Exception as exc:
        error, findings = str(exc), []

    base = base_commit()
    if base:
        added = added_lines(base)
        findings = [f for f in findings if (f["path"], f["line"]) in added]
    elif not error:
        error = "no base commit to compare with"
    gate_cwes = {cwe for _, _, cwe in CONTROLS}
    hits = sorted((f for f in findings if f["cwes"] & gate_cwes), key=lambda f: (f["path"], f["line"]))
    other = sorted((f for f in findings if not f["cwes"] & gate_cwes), key=lambda f: (f["path"], f["line"]))

    gate = "FAILED" if error or hits else "PASSED"
    where = "on lines this change adds"
    if error:
        why = f"SonarQube result could not be checked ({error})"
    elif hits:
        why = f"SonarQube found {len(hits)} C-01 to C-04 finding(s) {where}"
    else:
        why = f"SonarQube found no C-01 to C-04 finding {where}"

    lines = [
        f"## #303 SAST gate (SonarQube Community): {gate}",
        f"Mode: **{MODES[mode]}**",
        f"**Why:** {why}.",
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-303`",
        "",
        "| Control | Rule | Result | Findings |",
        "|---|---|---|---|",
    ]
    for control, name, cwe in CONTROLS:
        n = sum(1 for f in hits if cwe in f["cwes"])
        result = "ERROR" if error else "FAIL" if n else "PASS"
        lines.append(f"| {control} | {name} | **{result}** | {n} |")
    lines.append(f"| **Total** | | **{gate}** | **{len(hits)}** |")

    if hits:
        lines += ["", "### Findings"]
        for f in hits:
            controls = ", ".join(c for c, _, cwe in CONTROLS if cwe in f["cwes"])
            lines.append(f"- {controls} · `{f['path']}:{f['line']}` · {f['rule']}")
    if other:
        lines += ["", "### Other findings (do not block)"]
        lines += [f"- `{f['path']}:{f['line']}` · {f['rule']}" for f in other]

    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    level = {"enforce": "error", "warning": "warning"}.get(mode)
    if level:
        for f in hits:
            controls = ", ".join(c for c, _, cwe in CONTROLS if cwe in f["cwes"])
            print(f"::{level} file={f['path']},line={f['line']},title=#303 {controls} ({f['rule']})::"
                  f"SonarQube {f['rule']} found a {controls} weakness here.")
    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
