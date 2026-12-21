import json
import os
import re

CONTROLS = [
    ("C-01", "Cloud credential (AWS, Azure)"),
    ("C-02", "Source code credentials (write): GitHub PAT, npm token"),
    ("C-03", "Private key"),
]
GITLEAKS_RULES = {
    "aws-access-token": "C-01",
    "azure-ad-client-secret": "C-01",
    "github-pat": "C-02",
    "npm-access-token": "C-02",
    "private-key": "C-03",
}
TRUFFLEHOG_DETECTORS = [("aws", "C-01"), ("azure", "C-01"), ("github", "C-02"), ("npm", "C-02"), ("privatekey", "C-03")]
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}


def gitleaks_hits(path):
    with open(path, encoding="utf-8") as fh:
        sarif = json.load(fh)
    hits = []
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            where = result["locations"][0]["physicalLocation"]
            rule = result["ruleId"]
            hits.append({
                "tool": "Gitleaks", "rule": rule, "control": GITLEAKS_RULES.get(rule, "other"),
                "file": where["artifactLocation"]["uri"].removeprefix("/").removeprefix("repo/"),
                "line": where.get("region", {}).get("startLine", 0),
                "commit": result.get("partialFingerprints", {}).get("commitSha", ""),
            })
    return hits


def trufflehog_hits(path):
    hits = []
    with open(path, encoding="utf-8") as fh:
        for row in fh:
            if not row.strip().startswith("{"):
                continue
            item = json.loads(row)
            git = item.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
            name = item.get("DetectorName", "")
            control = next((c for prefix, c in TRUFFLEHOG_DETECTORS if name.lower().startswith(prefix)), "other")
            hits.append({
                "tool": "TruffleHog", "rule": name, "control": control,
                "file": git.get("file", ""), "line": git.get("line", 0), "commit": git.get("commit", ""),
            })
    return hits


def merge(hits):
    findings = {}
    for hit in hits:
        key = (hit["control"], hit["file"], hit["line"])
        item = findings.setdefault(key, {
            "control": hit["control"], "file": hit["file"], "line": hit["line"], "tools": {}, "commits": set(),
        })
        item["tools"].setdefault(hit["tool"], set()).add(hit["rule"])
        if hit["commit"]:
            item["commits"].add(hit["commit"])
    return sorted(findings.values(), key=lambda f: (f["control"], f["file"], f["line"]))


def found_by(finding):
    tools = set(finding["tools"])
    return "Both" if len(tools) > 1 else f"{tools.pop()} only"


def masked_line(path, number):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().split("\n")
    except OSError:
        return None
    if not 0 < number <= len(lines):
        return None
    text = lines[number - 1][:200]
    if "-----BEGIN" in text or "-----END" in text:
        return text
    key = re.match(r"^([^=:]*[=:])", text)
    return f"{key.group(1)} <value masked>" if key else "<value masked>"


def main():
    mode = os.environ.get("GATE_MODE", "enforce")
    if mode not in MODES:
        mode = "enforce"
    sources = {
        "Gitleaks": (gitleaks_hits, "gitleaks.sarif", "GITLEAKS_STEP"),
        "TruffleHog": (trufflehog_hits, "trufflehog.json", "TRUFFLEHOG_STEP"),
    }
    hits, errors = [], []
    for tool, (load, path, job) in sources.items():
        try:
            if os.environ.get(job, "success") != "success":
                raise RuntimeError(f"scan step {os.environ.get(job)}")
            hits += load(path)
        except Exception as error:
            errors.append(f"{tool} ({error})")

    findings = merge(hits)
    gate = "FAILED" if errors or findings else "PASSED"
    if errors:
        why = "scan result missing: " + "; ".join(errors)
    elif findings:
        why = f"{len(findings)} secret(s) found in the scanned commits"
    else:
        why = "no secret found in the scanned commits"

    controls = list(CONTROLS)
    if any(f["control"] == "other" for f in findings):
        controls.append(("other", "Other secret rule"))
    lines = [
        f"## #301 Secrets gate: {gate}",
        f"Mode: **{MODES[mode]}**",
        f"**Why:** {why}.",
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-301`. Values are masked.",
        "",
        "| Control | Rule | Result | Findings | Both | Gitleaks only | TruffleHog only |",
        "|---|---|---|---|---|---|---|",
    ]
    columns = ["Both", "Gitleaks only", "TruffleHog only"]
    totals = [0, 0, 0, 0]
    for control, name in controls:
        selected = [f for f in findings if f["control"] == control]
        counts = [len(selected)] + [sum(1 for f in selected if found_by(f) == c) for c in columns]
        result = "ERROR" if errors else "FAIL" if selected else "PASS"
        lines.append(f"| {control} | {name} | **{result}** | " + " | ".join(map(str, counts)) + " |")
        totals = [t + c for t, c in zip(totals, counts)]
    lines.append(f"| **Total** | | **{gate}** | " + " | ".join(f"**{n}**" for n in totals) + " |")

    for control, name in controls:
        selected = [f for f in findings if f["control"] == control]
        if not selected:
            continue
        lines += ["", f"### {control} {name}: FAIL"]
        for f in selected:
            rules = "; ".join(f"{tool}: {', '.join(sorted(r))}" for tool, r in sorted(f["tools"].items()))
            lines.append(f"#### `{f['file']}:{f['line']}`")
            lines.append(f"- Found by: **{found_by(f)}** ({rules})")
            if f["commits"]:
                lines.append("- Commit: " + ", ".join(f"`{c[:7]}`" for c in sorted(f["commits"])))
            text = masked_line(f["file"], f["line"])
            if text is None:
                lines.append("- File is not in the current tree (only in history).")
            else:
                lines += ["```", f"{f['line']} | {text}", "```"]

    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    with open("secrets.json", "w", encoding="utf-8") as fh:
        json.dump({
            "gate": gate, "mode": mode, "errors": errors,
            "findings": [dict(f, found_by=found_by(f), tools={t: sorted(r) for t, r in f["tools"].items()},
                              commits=sorted(f["commits"])) for f in findings],
        }, fh, indent=2)
    level = {"enforce": "error", "warning": "warning"}.get(mode)
    if level:
        for f in findings:
            rules = "; ".join(f"{tool}: {', '.join(sorted(r))}" for tool, r in sorted(f["tools"].items()))
            print(f"::{level} file={f['file']},line={f['line']},title=#301 {f['control']} secret ({found_by(f)})::"
                  f"Found by: {found_by(f)} ({rules}). Remove it and rotate the credential.")
    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
