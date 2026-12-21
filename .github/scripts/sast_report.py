import glob
import json
import os
import re
import subprocess

CONTROLS = [
    ("C-01", "OS command injection", "78"),
    ("C-02", "Path traversal", "22"),
    ("C-03", "SQL injection", "89"),
    ("C-04", "Cross-site scripting", "79"),
]
GATE_CWES = {cwe for _, _, cwe in CONTROLS}
HOTSPOT_CWES = {
    "command-injection": "78",
    "path-traversal-injection": "22",
    "sql-injection": "89",
    "xss": "79",
}


MODES = {
    "enforce": "A failed control blocks the merge.",
    "warning": "The gate reports but does not block the merge.",
    "monitor": "Report only, in the evidence artifact; the gate does not block the merge.",
}


def mode_line():
    mode = os.environ.get("GATE_MODE", "enforce")
    note = MODES.get(mode, f"Unknown mode, so the gate enforces. {MODES['enforce']}")
    return f"Mode: **{mode}**. {note}"


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True).stdout


def base_commit():
    if os.environ.get("EVENT") == "pull_request":
        base = git("rev-parse", "HEAD^1").strip()
    else:
        base = os.environ.get("BEFORE", "")
    if base and git("cat-file", "-t", base).strip() == "commit":
        return base
    return ""


def added_lines(base):
    added, path = set(), None
    for line in git("diff", "-U0", "--no-color", base, "HEAD").splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else None
        elif line.startswith("@@") and path:
            start, count = re.search(r"\+(\d+)(?:,(\d+))?", line).groups()
            first = int(start)
            added.update((path, n) for n in range(first, first + int(count or 1)))
    return added


def finding(tool, rule, path, line, cwes, msg):
    return {"tool": tool, "rule": rule, "path": path, "line": line, "cwes": cwes, "msg": " ".join(msg.split())}


def codeql_findings():
    files = glob.glob("results/codeql-sarif/*.sarif")
    if not files:
        raise FileNotFoundError("no SARIF file")
    found = []
    for name in files:
        with open(name, encoding="utf-8") as fh:
            sarif = json.load(fh)
        for run in sarif["runs"]:
            tags = {}
            for component in [run["tool"]["driver"], *run["tool"].get("extensions", [])]:
                for rule in component.get("rules", []):
                    tags[rule["id"]] = rule.get("properties", {}).get("tags", [])
            for result in run.get("results", []):
                rule = result.get("ruleId") or result["rule"]["id"]
                cwes = {
                    str(int(tag.rsplit("-", 1)[1]))
                    for tag in tags.get(rule, [])
                    if tag.startswith("external/cwe/cwe-")
                }
                where = result["locations"][0]["physicalLocation"]
                found.append(finding(
                    "CodeQL", rule, where["artifactLocation"]["uri"],
                    where.get("region", {}).get("startLine", 0), cwes, result["message"]["text"],
                ))
    return found


def sonar_findings():
    folder = "results/sonar-results/"
    rule_cwes = {}
    with open(folder + "rule-cwe.txt", encoding="utf-8") as fh:
        for line in fh:
            key, cwe = line.split()
            rule_cwes.setdefault(key, set()).add(cwe)
    with open(folder + "issues.json", encoding="utf-8") as fh:
        issues = json.load(fh)["issues"]
    with open(folder + "hotspots.json", encoding="utf-8") as fh:
        hotspots = json.load(fh)["hotspots"]
    found = []
    for issue in issues:
        found.append(finding(
            "SonarQube", issue["rule"], issue["component"].split(":", 1)[1],
            issue.get("line", 0), set(rule_cwes.get(issue["rule"], ())), issue.get("message", ""),
        ))
    for hotspot in hotspots:
        cwes = set(rule_cwes.get(hotspot["ruleKey"], ()))
        if hotspot.get("securityCategory") in HOTSPOT_CWES:
            cwes.add(HOTSPOT_CWES[hotspot["securityCategory"]])
        found.append(finding(
            "SonarQube", hotspot["ruleKey"], hotspot["component"].split(":", 1)[1],
            hotspot.get("line", 0), cwes, hotspot.get("message", ""),
        ))
    return found


def source_line(path, number):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().split("\n")
    except OSError:
        return None
    return lines[number - 1] if 0 < number <= len(lines) else None


def label(item):
    cwes = ", ".join(f"CWE-{cwe}" for cwe in sorted(item["cwes"], key=int)) or "no CWE"
    return f"{item['tool']} {item['rule']} `{item['path']}:{item['line']}` {cwes}"


def main():
    tools = {"CodeQL": (codeql_findings, "CODEQL_JOB"), "SonarQube": (sonar_findings, "SONAR_JOB")}
    status, findings = {}, []
    for tool, (load, job) in tools.items():
        try:
            if os.environ.get(job) != "success":
                raise RuntimeError(f"scan job {os.environ.get(job)}")
            found = load()
            findings += found
            status[tool] = f"ok, {len(found)} findings in the tree"
        except Exception as error:
            status[tool] = f"ERROR ({error})"

    base = base_commit()
    if base:
        added = added_lines(base)
        new = [item for item in findings if (item["path"], item["line"]) in added]
        scope = f"findings on lines this change adds (since {base[:7]})"
    else:
        new = findings
        scope = "whole tree (no base commit)"
    hits = [item for item in new if item["cwes"] & GATE_CWES]
    other = [item for item in new if not item["cwes"] & GATE_CWES]
    errors = any(value.startswith("ERROR") for value in status.values())
    gate = "FAILED" if errors or hits else "PASSED"

    lines = [
        f"## #303 SAST gate: {gate}",
        mode_line(),
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifacts `evidence-303`, `codeql-sarif`, `sonar-results`",
        "",
        f"Scope: {scope}. " + " ".join(f"{tool}: {value}." for tool, value in status.items()),
        "",
        "| Control | Weakness | CodeQL | SonarQube | Result |",
        "|---|---|---|---|---|",
    ]
    totals = [0, 0]
    for control, name, cwe in CONTROLS:
        counts = [sum(1 for item in hits if cwe in item["cwes"] and item["tool"] == tool) for tool in tools]
        result = "ERROR" if errors else "FAIL" if sum(counts) else "PASS"
        lines.append(f"| {control} | {name} (CWE-{cwe}) | {counts[0]} | {counts[1]} | **{result}** |")
        totals = [t + c for t, c in zip(totals, counts)]
    lines.append(f"| **Total** | | **{totals[0]}** | **{totals[1]}** | **{gate}** |")

    for control, name, cwe in CONTROLS:
        selected = [item for item in hits if cwe in item["cwes"]]
        lines += ["", f"### {control} {name} (CWE-{cwe}): {len(selected)} new"]
        for item in selected:
            code = source_line(item["path"], item["line"])
            lines += [f"#### {label(item)}", item["msg"]]
            if code is not None:
                lines += ["```", f"{item['line']} | {code}", "```"]

    lines += ["", f"### Other new findings (do not block): {len(other)}"]
    lines += [f"- {label(item)}: {item['msg']}" for item in other]

    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
