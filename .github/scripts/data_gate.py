#!/usr/bin/env python3
"""Data Gate: finds personal and regulated data in the code with Microsoft Presidio and writes the report.

Every line of every tracked file is analysed with Presidio, limited to the data types in .github/data-gate.json.
Each finding gets a tier from Presidio's score against that type's fixed threshold:
  WARNING  the type's check passed (checksum, valid number range, or a matching word on the line): Summary page
  INFO     a weaker match (score at least min_score, below the type's threshold): report only
There is no BLOCK tier: unlike a credential, personal data cannot be live-verified, so nothing proves a match is
real data rather than a realistic sample. The gate passes unless --fail-on-warning is given.
Fixed rules only (Presidio's pattern recognizers, checksums and context words; no AI, no network calls).

Also checks the result against the test-case markers in the code:
  "expect-data: TP <TYPE>"  must be reported as that type at WARNING
  "expect-data: FP <TYPE>"  must not reach WARNING as that type
  "expect-data: GAP <TYPE>" personal data the gate does not look for (must not be reported as that type)
A comment-only marker line applies to the next line.

Outputs: SARIF 2.1.0 with every finding (the report), and a Markdown summary with WARNING findings.
         Matched values and email addresses are never written: a value is named by the first 12 hex digits of
         its SHA-256, and the script refuses to write output containing either.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MARKER_RE = re.compile(r"(?:#|//)\s*expect-data:\s*(TP|FP|GAP)\s+([A-Z][A-Z0-9_]*)")
TIERS = ("WARNING", "INFO")
TIER_TEXT = {"WARNING": "the type's check passed (score at or above its threshold)",
             "INFO": "weaker match (below the type's threshold)"}
SARIF_LEVEL = {"WARNING": "warning", "INFO": "note"}
MAX_LINE = 5000


def short_id(value):
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()[:12]


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def git(root, *args):
    try:
        return subprocess.run(["git", "-c", "safe.directory=*", "-C", root] + list(args),
                              capture_output=True, check=True).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.CalledProcessError):
        return ""


def tracked_files(root):
    files = [f for f in git(root, "ls-files", "-z").split("\0") if f]
    if files:
        return sorted(files)
    found = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        found += [os.path.relpath(os.path.join(base, n), root).replace("\\", "/") for n in names]
    return sorted(found)


def read_lines(root, path):
    """Text lines of a file, or None for binary or unreadable files."""
    try:
        with open(os.path.join(root, path), "rb") as fh:
            data = fh.read(2_000_000)
    except OSError:
        return None
    if b"\0" in data:
        return None
    return data.decode("utf-8", "replace").splitlines()


def blame(root, path, line_no):
    """Commit, author name and date of one line (never the author's email)."""
    out = git(root, "blame", "--porcelain", "-L", "%d,%d" % (line_no, line_no), "--", path)
    if not out:
        return {}
    info = {"commit": out.split(" ", 1)[0]}
    for line in out.splitlines():
        if line.startswith("author "):
            info["author"] = line[len("author "):]
        elif line.startswith("author-time "):
            info["date"] = datetime.fromtimestamp(int(line.split()[1]), timezone.utc).strftime("%Y-%m-%d")
    if set(info["commit"]) == {"0"}:
        return {"commit": None, "author": "not committed", "date": "—"}
    return info


# ---------------------------------------------------------------- scan

def make_engine(cfg):
    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    nlp = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": cfg["language"], "model_name": cfg["spacy_model"]}]}).create_engine()
    return AnalyzerEngine(nlp_engine=nlp, supported_languages=[cfg["language"]])


def scan(root, cfg, engine, files):
    entities = sorted(cfg["entities"])
    findings, scanned = [], 0
    for path in files:
        lines = read_lines(root, path)
        if lines is None:
            continue
        scanned += 1
        for line_no, text in enumerate(lines, start=1):
            if not text.strip():
                continue
            results = engine.analyze(text=text[:MAX_LINE], language=cfg["language"], entities=entities,
                                     score_threshold=cfg["min_score"])
            best = {}
            for r in results:  # one finding per type and span: the highest score
                key = (r.entity_type, r.start, r.end)
                if key not in best or r.score > best[key].score:
                    best[key] = r
            for (entity, start, end), r in sorted(best.items(), key=lambda kv: kv[0][1]):
                rule = cfg["entities"][entity]
                score = round(float(r.score), 2)
                tier = "WARNING" if score >= rule["warning_at"] else "INFO"
                value = text[start:end]
                findings.append({
                    "file": path, "line": line_no, "column": start + 1, "entity": entity, "score": score,
                    "threshold": rule["warning_at"], "tier": tier,
                    "recognizer": (r.recognition_metadata or {}).get("recognizer_name", ""),
                    "why": rule["why"] if tier == "WARNING" else "score %.2f, below %.2f: %s not confirmed" % (
                        score, rule["warning_at"], rule["why"]),
                    "id": short_id(value), "_value": value})
    return findings, scanned


def check_cases(root, files, findings, entities):
    """Compare the findings with the 'expect-data: TP|FP|GAP <TYPE>' markers in the code."""
    at = {}
    for f in findings:
        at.setdefault((f["file"], f["line"]), []).append(f)
    cases = []
    for path in files:
        if path.endswith(".md"):
            continue
        for idx, text in enumerate(read_lines(root, path) or [], start=1):
            m = MARKER_RE.search(text)
            if not m:
                continue
            line_no = idx + 1 if re.match(r"\s*(#|//)", text) else idx  # a comment-only line marks the next line
            expected, entity = m.group(1), m.group(2)
            here = [f for f in at.get((path, line_no), []) if f["entity"] == entity]
            tier = "WARNING" if any(f["tier"] == "WARNING" for f in here) else ("INFO" if here else None)
            if expected == "TP":
                ok = tier == "WARNING"
            elif expected == "FP":
                ok = tier != "WARNING"
            else:
                ok = tier is None
            got = "%s %s (score %.2f)" % (tier, entity, max(f["score"] for f in here)) if here else "not reported"
            cases.append({"file": path, "line": line_no, "expected": expected, "entity": entity,
                          "scanned": entity in entities, "report": got, "ok": ok})
    return cases


# ---------------------------------------------------------------- outputs

def link(args, path, line_no):
    if args.repo_url and args.sha:
        return "[`%s:%d`](%s/blob/%s/%s#L%d)" % (path, line_no, args.repo_url, args.sha, path, line_no)
    return "`%s:%d`" % (path, line_no)


def commit_link(args, sha):
    if not sha:
        return "—"
    return "[%s](%s/commit/%s)" % (sha[:7], args.repo_url, sha) if args.repo_url else sha[:7]


def summary(args, report):
    sc, c = report["scope"], report["counts"]
    cases = report["test_cases"]
    gate_rule = "fails" if args.fail_on_warning else "passes"
    out = ["## Data Gate: %s" % report["gate"], "",
           "Scan of the current files of `%s` at `%s`: %d files, Presidio %s, %d data types (%s)." % (
               sc["ref"] or "HEAD", (sc["sha"] or "")[:7] or "HEAD", sc["files"], sc["presidio"],
               len(sc["entities"]), ", ".join(sc["entities"])), "",
           "| Tier | Findings | When | Shown | Gate |", "|---|---|---|---|---|",
           "| WARNING | %d | %s | below and in the report | %s |" % (c["WARNING"], TIER_TEXT["WARNING"], gate_rule),
           "| INFO | %d | %s | report only | passes |" % (c["INFO"], TIER_TEXT["INFO"]), "",
           "Test cases (DATA_CASES.md): %d/%d as expected. Report: `data-gate.sarif` in the `data-reports` artifact." % (
               sum(1 for x in cases if x["ok"]), len(cases)), "",
           "### WARNING (%d)" % c["WARNING"], ""]
    rows = [f for f in report["findings"] if f["tier"] == "WARNING"]
    if not rows:
        out += ["None.", ""]
    else:
        out += ["| Data type | Location | Score | Why | Commit | Author | Date |", "|---|---|---|---|---|---|---|"]
        for f in rows:
            b = f["introduced"]
            out.append("| %s | %s | %.2f | %s | %s | %s | %s |" % (
                f["entity"], link(args, f["file"], f["line"]), f["score"], cell(f["why"]),
                commit_link(args, b.get("commit")), cell(b.get("author", "—")), b.get("date", "—")))
        out.append("")
    return "\n".join(out)


def sarif(args, report, cfg):
    entities = report["scope"]["entities"]
    rules = [{"id": e, "name": e, "shortDescription": {"text": "Presidio data type " + e},
              "properties": {"warningAt": cfg["entities"][e]["warning_at"], "why": cfg["entities"][e]["why"]}}
             for e in entities]
    results = []
    for f in report["findings"]:
        b = f["introduced"]
        added = "added in %s by %s on %s" % ((b.get("commit") or "?")[:7], b.get("author", "?"), b.get("date", "?"))
        results.append({
            "ruleId": f["entity"], "ruleIndex": entities.index(f["entity"]), "level": SARIF_LEVEL[f["tier"]],
            "message": {"text": "%s · %s · score %.2f (WARNING at %.2f) · %s · %s" % (
                f["entity"], f["tier"], f["score"], f["threshold"], f["why"], added)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]},
                                                "region": {"startLine": f["line"], "startColumn": f["column"]}}}],
            "partialFingerprints": {"valueSha256Prefix/v1": f["id"]},
            "properties": {"tier": f["tier"], "score": f["score"], "threshold": f["threshold"],
                           "recognizer": f["recognizer"], "commit": b.get("commit"), "author": b.get("author"),
                           "date": b.get("date")}})
    cases = report["test_cases"]
    per_type = []
    for e in sorted({c["entity"] for c in cases}):
        row = {"entity": e, "scanned": e in entities}
        for kind in ("TP", "FP", "GAP"):
            mine = [c for c in cases if c["expected"] == kind and c["entity"] == e]
            row[kind] = "%d/%d" % (sum(1 for c in mine if c["ok"]), len(mine))
        per_type.append(row)
    driver = {"name": "Data Gate", "semanticVersion": "1.0.0", "rules": rules}
    run = {"tool": {"driver": driver}, "results": results,
           "properties": {"gate": report["gate"], "counts": report["counts"], "scope": report["scope"],
                          "tiers": TIER_TEXT,
                          "testCases": {"asExpected": sum(1 for c in cases if c["ok"]), "total": len(cases),
                                        "perType": per_type, "cases": cases}}}
    if args.repo_url:
        driver["informationUri"] = "%s/blob/%s/.github/scripts/data_gate.py" % (args.repo_url, args.sha or "HEAD")
        provenance = {"repositoryUri": args.repo_url}
        if args.sha:
            provenance["revisionId"] = args.sha
        if args.ref:
            provenance["branch"] = args.ref
        run["versionControlProvenance"] = [provenance]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def main():
    p = argparse.ArgumentParser(description="Data Gate")
    p.add_argument("--root", default=".")
    p.add_argument("--config", default=".github/data-gate.json")
    p.add_argument("--repo-url", default="", help="e.g. https://github.com/owner/repo, for links")
    p.add_argument("--sha", default="", help="commit being scanned, for links")
    p.add_argument("--ref", default="", help="branch being scanned")
    p.add_argument("--sarif", required=True, help="write the full report (SARIF 2.1.0) here")
    p.add_argument("--summary", help="append the WARNING summary (Markdown) to this file")
    p.add_argument("--fail-on-warning", action="store_true", help="exit 1 when any finding is WARNING")
    args = p.parse_args()
    if not os.path.isfile(args.config):
        sys.exit("missing config %s: failing closed" % args.config)
    with open(args.config, encoding="utf-8") as fh:
        cfg = json.load(fh)

    import importlib.metadata
    engine = make_engine(cfg)
    files = tracked_files(args.root)
    findings, scanned = scan(args.root, cfg, engine, files)
    for f in findings:
        f["introduced"] = blame(args.root, f["file"], f["line"])
    counts = {t: sum(1 for f in findings if f["tier"] == t) for t in TIERS}
    gate = "FAILED" if args.fail_on_warning and counts["WARNING"] else "PASSED"
    report = {
        "gate": gate, "counts": counts, "findings": findings,
        "test_cases": check_cases(args.root, files, findings, cfg["entities"]),
        "scope": {"ref": args.ref, "sha": args.sha, "files": scanned, "entities": sorted(cfg["entities"]),
                  "minScore": cfg["min_score"], "presidio": importlib.metadata.version("presidio-analyzer"),
                  "spacyModel": cfg["spacy_model"]}}

    md = summary(args, report)
    data = json.dumps(sarif(args, report, cfg), indent=2)
    values = [f["_value"] for f in findings]
    for text in (md, data):
        if any(v and v in text for v in values) or EMAIL_RE.search(text):
            sys.exit("refusing to write: a matched value or an email address reached the output")
    with open(args.sarif, "w", encoding="utf-8") as fh:
        fh.write(data)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    else:
        sys.stdout.write(md + "\n")

    cases = report["test_cases"]
    print("Data Gate %s: WARNING %d, INFO %d (%d files)" % (gate, counts["WARNING"], counts["INFO"], scanned))
    print("Test cases: %d/%d as expected" % (sum(1 for x in cases if x["ok"]), len(cases)))
    for x in cases:
        if not x["ok"]:
            print("  not as expected: %s:%d expected %s %s, report says %s" % (
                x["file"], x["line"], x["expected"], x["entity"], x["report"]))
    if gate == "FAILED":
        sys.exit("Data gate failed: %d finding(s) at WARNING" % counts["WARNING"])


if __name__ == "__main__":
    main()
