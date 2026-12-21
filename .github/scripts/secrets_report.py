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
TRUFFLEHOG_DETECTORS = [
    ("aws", "C-01"),
    ("azure", "C-01"),
    ("github", "C-02"),
    ("npm", "C-02"),
    ("privatekey", "C-03"),
]
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}
FOUND_BY = ["Both", "Gitleaks only", "TruffleHog only"]


def gitleaks_hits(path):
    with open(path, encoding="utf-8") as fh:
        sarif = json.load(fh)
    hits = []
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            where = result["locations"][0]["physicalLocation"]
            rule = result["ruleId"]
            hits.append({
                "tool": "Gitleaks",
                "rule": rule,
                "control": GITLEAKS_RULES.get(rule, "other"),
                "file": where["artifactLocation"]["uri"].removeprefix("/").removeprefix("repo/"),
                "line": where.get("region", {}).get("startLine", 0),
                "commit": result.get("partialFingerprints", {}).get("commitSha", ""),
            })
    return hits


def trufflehog_control(detector):
    for prefix, control in TRUFFLEHOG_DETECTORS:
        if detector.lower().startswith(prefix):
            return control
    return "other"


def trufflehog_hits(path):
    hits = []
    with open(path, encoding="utf-8") as fh:
        for row in fh:
            if not row.strip().startswith("{"):
                continue
            item = json.loads(row)
            git = item.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
            detector = item.get("DetectorName", "")
            hits.append({
                "tool": "TruffleHog",
                "rule": detector,
                "control": trufflehog_control(detector),
                "file": git.get("file", ""),
                "line": git.get("line", 0),
                "commit": git.get("commit", ""),
            })
    return hits


def merge(hits):
    findings = {}
    for hit in hits:
        key = (hit["control"], hit["file"], hit["line"])
        finding = findings.setdefault(key, {
            "control": hit["control"],
            "file": hit["file"],
            "line": hit["line"],
            "tools": {},
            "commits": set(),
        })
        finding["tools"].setdefault(hit["tool"], set()).add(hit["rule"])
        if hit["commit"]:
            finding["commits"].add(hit["commit"])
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


def load_hits():
    sources = [
        ("Gitleaks", gitleaks_hits, "gitleaks.sarif", "GITLEAKS_STEP"),
        ("TruffleHog", trufflehog_hits, "trufflehog.json", "TRUFFLEHOG_STEP"),
    ]
    hits, errors = [], []
    for tool, load, path, step in sources:
        try:
            if os.environ.get(step, "success") != "success":
                raise RuntimeError(f"scan step {os.environ.get(step)}")
            hits += load(path)
        except Exception as error:
            errors.append(f"{tool} ({error})")
    return hits, errors


def summary_table(controls, findings, errors, gate):
    lines = [
        "| Control | Rule | Result | Findings | Both | Gitleaks only | TruffleHog only |",
        "|---|---|---|---|---|---|---|",
    ]
    totals = [0, 0, 0, 0]
    for control, name in controls:
        selected = [f for f in findings if f["control"] == control]
        counts = [len(selected)] + [sum(1 for f in selected if found_by(f) == column) for column in FOUND_BY]
        result = "ERROR" if errors else "FAIL" if selected else "PASS"
        lines.append(f"| {control} | {name} | **{result}** | " + " | ".join(map(str, counts)) + " |")
        totals = [total + count for total, count in zip(totals, counts)]
    lines.append(f"| **Total** | | **{gate}** | " + " | ".join(f"**{n}**" for n in totals) + " |")
    return lines


def finding_sections(controls, findings):
    lines = []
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
    return lines


def evidence(mode, gate, errors, findings):
    items = []
    for f in findings:
        items.append(dict(
            f,
            found_by=found_by(f),
            tools={tool: sorted(rules) for tool, rules in f["tools"].items()},
            commits=sorted(f["commits"]),
        ))
    return {"gate": gate, "mode": mode, "errors": errors, "findings": items}


def main():
    mode = os.environ.get("GATE_MODE", "enforce")
    if mode not in MODES:
        mode = "enforce"

    hits, errors = load_hits()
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
    ]
    lines += summary_table(controls, findings, errors, gate)
    lines += finding_sections(controls, findings)
    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    with open("secrets.json", "w", encoding="utf-8") as fh:
        json.dump(evidence(mode, gate, errors, findings), fh, indent=2)

    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
