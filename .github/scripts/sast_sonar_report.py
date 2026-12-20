import base64, json, os, urllib.error, urllib.parse, urllib.request

host = "http://localhost:9000"
auth = "Basic " + base64.b64encode((os.environ.get("SONAR_TOKEN", "") + ":").encode()).decode()
roots = {"head": os.environ["GITHUB_WORKSPACE"], "base": os.path.join(os.environ["RUNNER_TEMP"], "base")}

def get(path, **q):
    req = urllib.request.Request(host + path + "?" + urllib.parse.urlencode(q), headers={"Authorization": auth})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)

def source(key, path):
    try:
        with open(os.path.join(roots[key], path), encoding="utf-8", errors="replace") as fh:
            return fh.read().split("\n")
    except OSError:
        return []

def findings(key):
    try:
        issues = get("/api/issues/search", componentKeys=key, impactSoftwareQualities="SECURITY", ps=500)["issues"]
    except urllib.error.HTTPError:
        issues = get("/api/issues/search", componentKeys=key, types="VULNERABILITY", ps=500)["issues"]
    hotspots = get("/api/hotspots/search", project=key, ps=500)["hotspots"]
    out = [{"kind": "vulnerability" if i.get("type") == "VULNERABILITY" else "issue", "rule": i["rule"],
            "path": i["component"].split(":", 1)[1], "line": i.get("line") or 0, "msg": i.get("message", "")}
           for i in issues]
    out += [{"kind": "hotspot", "rule": h["ruleKey"], "path": h["component"].split(":", 1)[1],
             "line": h.get("line") or 0, "msg": h.get("message", ""), "cat": h.get("securityCategory", "")} for h in hotspots]
    for f in out:
        lines = source(key, f["path"])
        f["text"] = lines[f["line"] - 1].strip() if 0 < f["line"] <= len(lines) else ""
    return out

controls = [("C-01", "OS command injection (CWE-78)", {"78"}),
            ("C-02", "Path traversal (CWE-22)", {"22"}),
            ("C-03", "SQL injection (CWE-89)", {"89"}),
            ("C-04", "Command injection (CWE-77, or CWE-78)", {"77", "78"}),
            ("C-05", "Cross-site scripting (CWE-79)", {"79"})]
gate_cwe = {"78", "22", "89", "77", "79"}
category_cwe = {"command-injection": {"78", "77"}, "sql-injection": {"89"},
                "path-traversal-injection": {"22"}, "xss": {"79"}}

status, head, base, cwe_rules = "ok", [], [], {}
try:
    for c in sorted(gate_cwe):
        p = 1
        while True:
            r = get("/api/rules/search", cwe=c, f="name", ps=500, p=p)
            for x in r["rules"]:
                cwe_rules.setdefault(x["key"], set()).add(c)
            if p * 500 >= r.get("total", 0):
                break
            p += 1
    if not cwe_rules:
        raise RuntimeError("api/rules/search found no rule for CWE-78, 22, 89, 77 or 79")
    head = findings("head")
    if os.path.isdir(roots["base"]):
        base = findings("base")
except urllib.error.HTTPError as e:
    status = f"ERROR (HTTP {e.code} on {e.url.split('?')[0]}: {e.read().decode(errors='replace')[:200]})"
except Exception as e:
    status = f"ERROR ({type(e).__name__}: {e})"

for f in head + base:
    f["cwe"] = sorted(cwe_rules.get(f["rule"], set()) | category_cwe.get(f.get("cat", ""), set()))
seen = {(b["rule"], b["path"], b["text"]) for b in base}
for f in head:
    f["new"] = (f["rule"], f["path"], f["text"]) not in seen
head.sort(key=lambda f: (not f["new"], f["path"], f["line"]))
new = [f for f in head if f["new"]]
hits = [f for f in new if gate_cwe & set(f["cwe"])]
gate = "FAILED" if status != "ok" or hits else "PASSED"

def res(n):
    return "ERROR" if status != "ok" else ("FAIL" if n else "PASS")

def cwes(f):
    return ", ".join("CWE-" + c for c in f["cwe"]) or "no C-01 to C-05 CWE"

out = [f"## #303 SAST gate (SonarQube Community): {gate}",
       f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-303-sonar` (sonar-findings.json, this report)",
       "",
       f"Server: SonarQube {os.environ.get('VERSION') or '?'} ({os.environ.get('IMAGE') or '?'}). "
       f"Scope: {os.environ.get('SCOPE') or '?'}. A finding already on main is not reported again unless this change adds it."]
if status != "ok":
    out.append(f"**Scan error:** {status}")
out += ["", "| Control | Rule | Result | Findings |", "|---|---|---|---|"]
for c, name, s in controls:
    out.append(f"| {c} | {name} | **{res(sum(1 for f in hits if s & set(f['cwe'])))}** | {sum(1 for f in hits if s & set(f['cwe']))} |")
out += ["", f"Security findings: {len(head)} on this commit, {len(base)} on the base, {len(new)} new; "
            f"{len(hits)} of the new ones carry a C-01 to C-05 CWE. A hotspot is code SonarQube asks a reviewer to check. "
            f"CWE lookup: {len(cwe_rules)} rules on this server carry CWE-78, 22, 89, 77 or 79."]
for c, name, s in controls:
    sel = [f for f in hits if s & set(f["cwe"])]
    out += ["", f"### {c} {name}: {res(len(sel))}"]
    if not sel:
        out.append("No findings.")
    for f in sel:
        lines = source("head", f["path"])
        code = f"{f['line']} | {lines[f['line'] - 1]}" if 0 < f["line"] <= len(lines) else "(source not available)"
        out += [f"#### {f['rule']} ({f['kind']}) · `{f['path']}:{f['line']}` · {cwes(f)}", f["msg"], "```", code, "```"]
other = [f for f in new if not gate_cwe & set(f["cwe"])]
out += ["", f"### Other new security findings (do not block): {len(other)}"]
out += [f"- {f['rule']} ({f['kind']}) `{f['path']}:{f['line']}` {cwes(f)}: {f['msg']}" for f in other]
out += ["", f"### All security findings on this commit: {len(head)}"]
out += [f"- {'new' if f['new'] else 'on main'}: {f['rule']} ({f['kind']}) `{f['path']}:{f['line']}` {cwes(f)}: {f['msg']}" for f in head]

with open("report.md", "w", encoding="utf-8") as fh:
    fh.write("\n".join(out) + "\n")
with open("sonar-findings.json", "w", encoding="utf-8") as fh:
    json.dump({"status": status, "new": new, "head": head, "base": base, "cwe_rule_count": len(cwe_rules)}, fh, indent=1)
with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
    fh.write(f"gate={gate}\nfound={len(hits)}\n")
