import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request

HOST = "http://localhost:9000"
TOKEN = os.environ.get("SONAR_TOKEN", "")
AUTH = "Basic " + base64.b64encode(f"{TOKEN}:".encode()).decode()
ROOTS = {
    "head": os.environ["GITHUB_WORKSPACE"],
    "base": os.path.join(os.environ["RUNNER_TEMP"], "base"),
}

CONTROLS = [
    ("C-01", "OS command injection (CWE-78)", {"78"}),
    ("C-02", "Path traversal (CWE-22)", {"22"}),
    ("C-03", "SQL injection (CWE-89)", {"89"}),
    ("C-04", "Command injection (CWE-77, or CWE-78)", {"77", "78"}),
    ("C-05", "Cross-site scripting (CWE-79)", {"79"}),
]
GATE_CWES = {"78", "22", "89", "77", "79"}
CATEGORY_CWES = {
    "command-injection": {"78", "77"},
    "sql-injection": {"89"},
    "path-traversal-injection": {"22"},
    "xss": {"79"},
}


def api(path, **params):
    url = f"{HOST}{path}?{urllib.parse.urlencode(params)}"
    request = urllib.request.Request(url, headers={"Authorization": AUTH})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def source_lines(project, path):
    try:
        with open(os.path.join(ROOTS[project], path), encoding="utf-8", errors="replace") as fh:
            return fh.read().split("\n")
    except OSError:
        return []


def line_at(lines, number):
    if 0 < number <= len(lines):
        return lines[number - 1]
    return None


def rules_by_cwe():
    rules = {}
    for cwe in sorted(GATE_CWES):
        page = 1
        while True:
            result = api("/api/rules/search", cwe=cwe, f="name", ps=500, p=page)
            for rule in result["rules"]:
                rules.setdefault(rule["key"], set()).add(cwe)
            if page * 500 >= result.get("total", 0):
                break
            page += 1
    if not rules:
        raise RuntimeError("api/rules/search found no rule for CWE-78, 22, 89, 77 or 79")
    return rules


def security_issues(project):
    try:
        return api(
            "/api/issues/search",
            componentKeys=project,
            impactSoftwareQualities="SECURITY",
            ps=500,
        )["issues"]
    except urllib.error.HTTPError:
        return api(
            "/api/issues/search",
            componentKeys=project,
            types="VULNERABILITY",
            ps=500,
        )["issues"]


def findings(project, rules):
    found = []
    for issue in security_issues(project):
        found.append({
            "kind": "vulnerability" if issue.get("type") == "VULNERABILITY" else "issue",
            "rule": issue["rule"],
            "path": issue["component"].split(":", 1)[1],
            "line": issue.get("line") or 0,
            "msg": issue.get("message", ""),
            "category": "",
        })
    for hotspot in api("/api/hotspots/search", project=project, ps=500)["hotspots"]:
        found.append({
            "kind": "hotspot",
            "rule": hotspot["ruleKey"],
            "path": hotspot["component"].split(":", 1)[1],
            "line": hotspot.get("line") or 0,
            "msg": hotspot.get("message", ""),
            "category": hotspot.get("securityCategory", ""),
        })
    for finding in found:
        text = line_at(source_lines(project, finding["path"]), finding["line"])
        finding["text"] = (text or "").strip()
        cwes = rules.get(finding["rule"], set()) | CATEGORY_CWES.get(finding["category"], set())
        finding["cwe"] = sorted(cwes)
    return found


def matches(finding, cwes):
    return bool(cwes & set(finding["cwe"]))


def result(status, count):
    if status != "ok":
        return "ERROR"
    return "FAIL" if count else "PASS"


def cwe_label(finding):
    return ", ".join(f"CWE-{cwe}" for cwe in finding["cwe"]) or "no C-01 to C-05 CWE"


def summary_line(finding):
    rule = f"{finding['rule']} ({finding['kind']})"
    location = f"`{finding['path']}:{finding['line']}`"
    return f"{rule} {location} {cwe_label(finding)}: {finding['msg']}"


def build_report(status, gate, head, base, new, hits, other, rule_count):
    env = os.environ.get
    lines = [
        f"## #303 SAST gate (SonarQube Community): {gate}",
        f"Run: {env('RUN_URL', '')} · "
        "Evidence: artifact `evidence-303-sonar` (sonar-findings.json, this report)",
        "",
        f"Server: SonarQube {env('VERSION') or '?'} ({env('IMAGE') or '?'}). "
        f"Scope: {env('SCOPE') or '?'}. "
        "A finding already on main is not reported again unless this change adds it.",
    ]
    if status != "ok":
        lines.append(f"**Scan error:** {status}")

    lines += ["", "| Control | Rule | Result | Findings |", "|---|---|---|---|"]
    for control, name, cwes in CONTROLS:
        count = sum(1 for finding in hits if matches(finding, cwes))
        lines.append(f"| {control} | {name} | **{result(status, count)}** | {count} |")

    lines += [
        "",
        f"Security findings: {len(head)} on this commit, {len(base)} on the base, "
        f"{len(new)} new; {len(hits)} of the new ones carry a C-01 to C-05 CWE. "
        "A hotspot is code SonarQube asks a reviewer to check. "
        f"CWE lookup: {rule_count} rules on this server carry CWE-78, 22, 89, 77 or 79.",
    ]

    for control, name, cwes in CONTROLS:
        selected = [finding for finding in hits if matches(finding, cwes)]
        lines += ["", f"### {control} {name}: {result(status, len(selected))}"]
        if not selected:
            lines.append("No findings.")
        for finding in selected:
            code = line_at(source_lines("head", finding["path"]), finding["line"])
            if code is None:
                snippet = "(source not available)"
            else:
                snippet = f"{finding['line']} | {code}"
            lines += [
                f"#### {finding['rule']} ({finding['kind']}) · "
                f"`{finding['path']}:{finding['line']}` · {cwe_label(finding)}",
                finding["msg"],
                "```",
                snippet,
                "```",
            ]

    lines += ["", f"### Other new security findings (do not block): {len(other)}"]
    lines += [f"- {summary_line(finding)}" for finding in other]

    lines += ["", f"### All security findings on this commit: {len(head)}"]
    for finding in head:
        state = "new" if finding["new"] else "on main"
        lines.append(f"- {state}: {summary_line(finding)}")
    return lines


def main():
    status = "ok"
    rules, head, base = {}, [], []
    try:
        rules = rules_by_cwe()
        head = findings("head", rules)
        if os.path.isdir(ROOTS["base"]):
            base = findings("base", rules)
    except urllib.error.HTTPError as error:
        body = error.read().decode(errors="replace")[:200]
        status = f"ERROR (HTTP {error.code} on {error.url.split('?')[0]}: {body})"
    except Exception as error:
        status = f"ERROR ({type(error).__name__}: {error})"

    on_base = {(finding["rule"], finding["path"], finding["text"]) for finding in base}
    for finding in head:
        finding["new"] = (finding["rule"], finding["path"], finding["text"]) not in on_base
    head.sort(key=lambda finding: (not finding["new"], finding["path"], finding["line"]))

    new = [finding for finding in head if finding["new"]]
    hits = [finding for finding in new if matches(finding, GATE_CWES)]
    other = [finding for finding in new if not matches(finding, GATE_CWES)]
    gate = "FAILED" if status != "ok" or hits else "PASSED"

    report = build_report(status, gate, head, base, new, hits, other, len(rules))
    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(report) + "\n")

    evidence = {
        "status": status,
        "new": new,
        "head": head,
        "base": base,
        "cwe_rule_count": len(rules),
    }
    with open("sonar-findings.json", "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=1)

    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
        fh.write(f"gate={gate}\nfound={len(hits)}\n")


if __name__ == "__main__":
    main()
