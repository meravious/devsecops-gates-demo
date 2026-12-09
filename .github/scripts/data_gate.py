#!/usr/bin/env python3
"""Data Gate: find personal and regulated data in the current files with Presidio, write SARIF and a summary.

Only the data types in .github/data-gate.json are scanned. Each finding is
  WARNING  Presidio's score reached the type's threshold (checksum, valid range or a matching word passed)
  INFO     a weaker match (at least min_score)
There is no BLOCK: personal data cannot be live-verified. The gate passes unless --fail-on-warning is given.
Matched values and email addresses are never written.
"""
import argparse
import hashlib
import importlib.metadata
import json
import re
import subprocess
import sys
from datetime import datetime, timezone

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MARKER = re.compile(r"(?:#|//)\s*expect-data:\s*(TP|FP|GAP)\s+([A-Z][A-Z0-9_]*)")
LEVEL = {"WARNING": "warning", "INFO": "note"}


def git(*args):
    """Output of a git command in the current directory ('' if it fails)."""
    r = subprocess.run(["git", "-c", "safe.directory=*", *args], capture_output=True, text=True, errors="replace")
    return r.stdout if r.returncode == 0 else ""


def read_repo():
    """Every tracked text file as {path: [lines]}."""
    repo = {}
    for path in filter(None, git("ls-files", "-z").split("\0")):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        if b"\0" not in data:
            repo[path] = data.decode("utf-8", "replace").splitlines()
    return repo


def blame(path, line):
    """Commit, author name and date of one line (never the email)."""
    out = git("blame", "--porcelain", "-L", "%d,%d" % (line, line), "--", path)
    if not out:
        return {"commit": None, "author": "?", "date": "?"}
    info = {"commit": out.split(" ", 1)[0], "author": "?", "date": "?"}
    for text in out.splitlines():
        if text.startswith("author "):
            info["author"] = text[7:]
        elif text.startswith("author-time "):
            info["date"] = datetime.fromtimestamp(int(text.split()[1]), timezone.utc).strftime("%Y-%m-%d")
    return info


def scan(cfg, repo):
    """Run Presidio on every line and keep the best score per data type and span."""
    nlp = NlpEngineProvider(nlp_configuration={"nlp_engine_name": "spacy", "models": [
        {"lang_code": cfg["language"], "model_name": cfg["spacy_model"]}]}).create_engine()
    engine = AnalyzerEngine(nlp_engine=nlp, supported_languages=[cfg["language"]])
    findings = []
    for path, lines in sorted(repo.items()):
        for n, text in enumerate(lines, 1):
            if not text.strip():
                continue
            best = {}
            for r in engine.analyze(text=text[:5000], language=cfg["language"], entities=sorted(cfg["entities"]),
                                    score_threshold=cfg["min_score"]):
                key = (r.entity_type, r.start, r.end)
                if key not in best or r.score > best[key].score:
                    best[key] = r
            for (entity, start, end), r in sorted(best.items(), key=lambda kv: kv[0][1]):
                rule, score = cfg["entities"][entity], round(float(r.score), 2)
                warning = score >= rule["warning_at"]
                findings.append({
                    "file": path, "line": n, "column": start + 1, "entity": entity, "score": score,
                    "threshold": rule["warning_at"], "tier": "WARNING" if warning else "INFO",
                    "why": rule["why"] if warning else "score %.2f below %.2f: %s not confirmed" % (
                        score, rule["warning_at"], rule["why"]),
                    "id": hashlib.sha256(text[start:end].encode()).hexdigest()[:12], "_value": text[start:end]})
    return findings


def check_cases(repo, findings, scanned):
    """Compare the findings with the 'expect-data: TP|FP|GAP <TYPE>' markers in the code."""
    cases = []
    for path, lines in sorted(repo.items()):
        if path.endswith(".md"):
            continue
        for n, text in enumerate(lines, 1):
            m = MARKER.search(text)
            if not m:
                continue
            line = n + 1 if re.match(r"\s*(#|//)", text) else n
            expected, entity = m.groups()
            here = [f for f in findings if f["file"] == path and f["line"] == line and f["entity"] == entity]
            tier = "WARNING" if any(f["tier"] == "WARNING" for f in here) else ("INFO" if here else None)
            ok = {"TP": tier == "WARNING", "FP": tier != "WARNING", "GAP": tier is None}[expected]
            report = "%s (score %.2f)" % (tier, max(f["score"] for f in here)) if here else "not reported"
            cases.append({"file": path, "line": line, "expected": expected, "entity": entity,
                          "scanned": entity in scanned, "report": report, "ok": ok})
    return cases


def summary(args, report):
    """Markdown for the run's Summary page: tier counts, then the WARNING rows."""
    c, cases = report["counts"], report["test_cases"]
    out = ["## Data Gate: %s" % report["gate"], "",
           "| Tier | Findings | Shown | Gate |", "|---|---|---|---|",
           "| WARNING | %d | below | %s |" % (c["WARNING"], "fails" if args.fail_on_warning else "passes"),
           "| INFO | %d | report only | passes |" % c["INFO"], "",
           "Test cases: %d/%d as expected. Report: `data-gate.sarif` in the `data-reports` artifact." % (
               sum(x["ok"] for x in cases), len(cases)), "",
           "| Data type | Location | Score | Why | Commit | Author | Date |", "|---|---|---|---|---|---|---|"]
    for f in report["findings"]:
        if f["tier"] == "WARNING":
            where = "`%s:%d`" % (f["file"], f["line"])
            if args.repo_url and args.sha:
                where = "[%s](%s/blob/%s/%s#L%d)" % (where, args.repo_url, args.sha, f["file"], f["line"])
            out.append("| %s | %s | %.2f | %s | %s | %s | %s |" % (
                f["entity"], where, f["score"], f["why"], (f["commit"] or "?")[:7], f["author"], f["date"]))
    return "\n".join(out)


def sarif(args, report, cfg):
    """The full report as SARIF 2.1.0: one result per finding, test cases in the run properties."""
    types = sorted(cfg["entities"])
    results = [{
        "ruleId": f["entity"], "ruleIndex": types.index(f["entity"]), "level": LEVEL[f["tier"]],
        "message": {"text": "%s · %s · score %.2f (WARNING at %.2f) · %s · added in %s by %s on %s" % (
            f["entity"], f["tier"], f["score"], f["threshold"], f["why"], (f["commit"] or "?")[:7], f["author"], f["date"])},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                            "region": {"startLine": f["line"], "startColumn": f["column"]}}}],
        "partialFingerprints": {"valueSha256Prefix/v1": f["id"]},
        "properties": {k: f[k] for k in ("tier", "score", "threshold", "commit", "author", "date")},
    } for f in report["findings"]]
    cases = report["test_cases"]
    run = {"tool": {"driver": {"name": "Data Gate", "semanticVersion": "2.0.0", "rules": [
               {"id": t, "name": t, "properties": cfg["entities"][t]} for t in types]}},
           "results": results,
           "properties": {"gate": report["gate"], "counts": report["counts"], "scope": report["scope"],
                          "testCases": {"asExpected": sum(c["ok"] for c in cases), "total": len(cases), "cases": cases}}}
    if args.repo_url:
        run["versionControlProvenance"] = [{"repositoryUri": args.repo_url, "revisionId": args.sha, "branch": args.ref}]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def main():
    """Scan, build the report, write it, and fail on WARNING when asked."""
    p = argparse.ArgumentParser(description="Data Gate")
    p.add_argument("--config", default=".github/data-gate.json")
    p.add_argument("--repo-url", default="")
    p.add_argument("--sha", default="")
    p.add_argument("--ref", default="")
    p.add_argument("--sarif", required=True)
    p.add_argument("--summary")
    p.add_argument("--fail-on-warning", action="store_true")
    args = p.parse_args()
    with open(args.config, encoding="utf-8") as fh:
        cfg = json.load(fh)

    repo = read_repo()
    findings = scan(cfg, repo)
    for f in findings:
        f.update(blame(f["file"], f["line"]))
    counts = {t: sum(f["tier"] == t for f in findings) for t in LEVEL}
    report = {"gate": "FAILED" if args.fail_on_warning and counts["WARNING"] else "PASSED", "counts": counts,
              "findings": findings, "test_cases": check_cases(repo, findings, cfg["entities"]),
              "scope": {"ref": args.ref, "sha": args.sha, "files": len(repo), "types": sorted(cfg["entities"]),
                        "presidio": importlib.metadata.version("presidio-analyzer")}}

    md = summary(args, report)
    data = json.dumps(sarif(args, report, cfg), indent=2)
    if any(f["_value"] in text for f in findings for text in (md, data)) or EMAIL.search(md + data):
        sys.exit("refusing to write: a matched value or an email address reached the output")
    with open(args.sarif, "w", encoding="utf-8") as fh:
        fh.write(data)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    else:
        print(md)

    cases = report["test_cases"]
    print("Data Gate %s: WARNING %d, INFO %d" % (report["gate"], counts["WARNING"], counts["INFO"]))
    print("Test cases: %d/%d as expected" % (sum(c["ok"] for c in cases), len(cases)))
    for c in cases:
        if not c["ok"]:
            print("  not as expected: %s:%d expected %s %s, report says %s" % (
                c["file"], c["line"], c["expected"], c["entity"], c["report"]))
    if report["gate"] == "FAILED":
        sys.exit("Data gate failed: %d finding(s) at WARNING" % counts["WARNING"])


if __name__ == "__main__":
    main()
