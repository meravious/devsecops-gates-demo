#!/usr/bin/env python3
"""Secrets Gate: merge Gitleaks and TruffleHog findings, tier each row, write SARIF and a summary.

Both scanners read the same commits: a pull request's commits, a push's commits, or all history on a manual run.
A row is one place (file and line) of one secret, in a file those commits changed.
Its tier comes from what flagged that line:
  BLOCK    TruffleHog live-verified the secret (the gate fails)
  WARNING  a Gitleaks rule and a TruffleHog detector both flagged the line
  INFO     one scanner only
Secret values and email addresses are never written. Python standard library only.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys

TYPES = {
    "aws-access-token": "AWS access key", "trufflehog:AWS": "AWS access key",
    "azure-ad-client-secret": "Azure AD client secret", "trufflehog:Azure": "Azure AD client secret",
    "github-pat": "GitHub token", "trufflehog:Github": "GitHub token",
    "npm-access-token": "npm token", "trufflehog:NpmToken": "npm token",
    "private-key": "Private key", "trufflehog:PrivateKey": "Private key",
    "jwt": "JSON Web Token", "trufflehog:JWT": "JSON Web Token",
}
TIERS = {"BLOCK": "live-verified by TruffleHog",
         "WARNING": "found by Gitleaks and TruffleHog, not verified",
         "INFO": "found by one scanner only, not verified"}
LEVEL = {"BLOCK": "error", "WARNING": "warning", "INFO": "note"}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
MARKER = re.compile(r"(?:#|//)\s*expect:\s*(TP|FP|GAP)\b(?:[ \t]+([a-z][a-z0-9-]*[a-z0-9]))?")
NAME = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[\"']?\]?\s*[:=]\s*[\"'`]{0,3}$")
GENERIC = {"value", "password", "passwd", "pwd", "secret", "key", "token", "api_key", "apikey"}
SKIP = (".gitleaks.toml", ".github/scripts/secret_gate.py")


def short_id(value):
    """First 12 hex digits of the value's SHA-256: names a secret without showing it."""
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()[:12]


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


def changed(base):
    """Files changed since the base commit (None: no base, every file counts)."""
    return set(filter(None, git("diff", "--name-only", "-z", base, "HEAD").split("\0"))) if base else None


def load(path):
    """Findings from a JSON array (Gitleaks) or JSON lines (TruffleHog)."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.startswith("{")]


def rel(path):
    """Repository-relative path from a scanner's file path."""
    return path.replace("\\", "/").removeprefix("./")


def author(text):
    """Author name only: emails are dropped."""
    return re.sub(r"<[^>]*>", "", EMAIL.sub("", text or "")).strip() or "?"


def line_of(lines, value, hint):
    """Line where the value is today: the scanner's line if it still holds it, else the first match."""
    first = value.splitlines()[0]
    if 0 < hint <= len(lines) and first in lines[hint - 1]:
        return hint
    return next((n for n, text in enumerate(lines, 1) if first in text), None)


def collect(args, repo):
    """Group every finding by secret value: lines flagged today, git history, verified or not."""
    secrets = {}

    def secret(value):
        return secrets.setdefault(short_id(value), {"values": [value], "flags": {}, "history": [],
                                                    "verified": False, "pair": None})

    for f in load(args.gitleaks):
        s, path = secret(f["Secret"]), rel(f["File"])
        line = line_of(repo.get(path, []), f["Secret"], f["StartLine"])
        if line:
            s["flags"].setdefault((path, line), set()).add(f["RuleID"])
        s["history"].append({"commit": f["Commit"], "author": author(f.get("Author")), "date": f["Date"][:10],
                             "file": path, "line": line or f["StartLine"], "rule": f["RuleID"]})
    for f in load(args.trufflehog):
        src, rule = f["SourceMetadata"]["Data"]["Git"], "trufflehog:" + f["DetectorName"]
        raw, raw2, path = f.get("Raw") or "", f.get("RawV2") or "", rel(src["file"])
        values = [raw, raw2[len(raw) + 1:]] if raw2.startswith(raw) and len(raw2) > len(raw) + 8 else [raw]
        for value in filter(None, values):
            s = secret(value)
            s["verified"] |= bool(f.get("Verified"))
            if value != values[0]:
                s["pair"] = short_id(values[0])
            line = line_of(repo.get(path, []), value, src.get("line") or 0)
            if line:
                s["flags"].setdefault((path, line), set()).add(rule)
            s["history"].append({"commit": src["commit"], "author": author(src.get("email")),
                                 "date": (src.get("timestamp") or "")[:10], "file": path,
                                 "line": line or src.get("line") or 0, "rule": rule})
    return secrets


def merge(secrets, keep, drop):
    """Fold secret `drop` into secret `keep`."""
    a, b = secrets[keep], secrets.pop(drop)
    for place, rules in b["flags"].items():
        a["flags"].setdefault(place, set()).update(rules)
    a["values"] += b["values"]
    a["history"] += b["history"]
    a["verified"] |= b["verified"]


def join(secrets):
    """One secret per credential: both halves of a key pair, and a value inside a longer one on the same line."""
    for key in list(secrets):
        pair = secrets.get(key, {}).get("pair")
        if pair in secrets and pair != key:
            merge(secrets, pair, key)
    for a in sorted(list(secrets), key=lambda k: len(secrets[k]["values"][0])):
        for b in list(secrets):
            if a in secrets and b in secrets and a != b and secrets[a]["values"][0] in secrets[b]["values"][0] \
                    and set(secrets[a]["flags"]) & set(secrets[b]["flags"]):
                merge(secrets, a, b)


def places(s, repo, scope):
    """Every current line holding the secret: the lines scanners flagged, plus copies they did not flag
    in the changed files."""
    found = {place: set(rules) for place, rules in s["flags"].items()}
    for value in s["values"]:
        if len(value) < 6 or "\n" in value:
            continue
        for path, lines in repo.items():
            if path.endswith(".md") or path in SKIP or (scope is not None and path not in scope):
                continue
            for n, text in enumerate(lines, 1):
                if value in text:
                    found.setdefault((path, n), set())
    return found


def name_at(text, values):
    """The variable or key a value is assigned to on this line, if any."""
    for value in values:
        col = text.find(value.splitlines()[0])
        m = NAME.search(text[:col]) if col > 0 else None
        if m:
            return m.group(1)
    return None


def used_by(path, line, name, repo, stored):
    """For Terraform, the block that holds the secret; elsewhere, the code lines that read its name
    (lines that hold a secret themselves do not count)."""
    if path.endswith(".tf"):
        block = next((repo[path][i] for i in range(line - 1, -1, -1) if re.match(r'\w+ "', repo[path][i])), "")
        return block.rstrip(" {") or "Terraform file"
    if not name or name.lower() in GENERIC:
        return "no variable name to follow"
    refs = ["%s:%d" % (p, n) for p, lines in repo.items() if not p.endswith(".md") and p not in SKIP
            for n, text in enumerate(lines, 1)
            if (p, n) not in stored and not re.match(r"\s*(#|//)", text)
            and re.search(r"(?<![\w])%s(?![\w])" % re.escape(name), text)]
    if not refs:
        return "nothing in the repo reads %s" % name
    return "%s read in %s" % (name, ", ".join(refs[:2]) + (" +%d more" % (len(refs) - 2) if len(refs) > 2 else ""))


def tier(rules, verified):
    """BLOCK if verified, WARNING if both scanners flagged it, otherwise INFO."""
    if verified:
        return "BLOCK"
    return "WARNING" if {r.startswith("trufflehog:") for r in rules} == {True, False} else "INFO"


def secret_type(rules):
    """Readable type from the rules that found the secret."""
    return next((TYPES[r] for r in sorted(rules) if r in TYPES), "Generic secret")


def report_rows(secrets, repo, scope):
    """One row per place of each secret, most severe first; secrets numbered S1, S2, ..."""
    entries = []
    found_by = {key: places(s, repo, scope) for key, s in secrets.items()}
    stored = {place for found in found_by.values() for place in found}
    for key, s in secrets.items():
        rules = set().union(*s["flags"].values(), {h["rule"] for h in s["history"]})
        found = found_by[key]
        rows = []
        for (path, line), flagged in sorted(found.items()):
            first = min([h for h in s["history"] if h["file"] == path] or s["history"] or [{}],
                        key=lambda h: (h.get("date", ""), h.get("commit", "")))
            rows.append({"file": path, "line": line, "current": True, "flagged": sorted(flagged),
                         "rules": sorted(flagged or rules), "tier": tier(flagged or rules, s["verified"]),
                         "commit": first.get("commit"), "author": first.get("author", "?"), "date": first.get("date", "?"),
                         "used_by": used_by(path, line, name_at(repo[path][line - 1], s["values"]), repo, stored)})
        if not rows and s["history"]:
            first = min(s["history"], key=lambda h: (h["date"], h["commit"]))
            rows.append({"file": first["file"], "line": first["line"], "current": False, "flagged": [],
                         "rules": sorted(rules), "tier": tier(rules, s["verified"]), "commit": first["commit"],
                         "author": first["author"], "date": first["date"],
                         "used_by": "removed from the code, still in git history"})
        if rows:
            order = min(list(TIERS).index(r["tier"]) for r in rows)
            entries.append((order, not rows[0]["current"], secret_type(rules), key, s, rows))
    out = []
    for n, (_, _, kind, key, s, rows) in enumerate(sorted(entries, key=lambda e: e[:4]), 1):
        for r in rows:
            r.update(ref="S%d" % n, type=kind, id=key, verified=s["verified"], _values=s["values"])
            out.append(r)
    return out


def check_cases(repo, rows, rule_ids, scope):
    """Compare the report with the 'expect: TP|FP <rule>' and 'expect: GAP' markers in the changed files."""
    at = {}
    for r in rows:
        if r["current"]:
            at.setdefault((r["file"], r["line"]), []).append(r)
    cases = []
    for path, lines in sorted(repo.items()):
        if path.endswith(".md") or path in SKIP or (scope is not None and path not in scope):
            continue
        for n, text in enumerate(lines, 1):
            m = MARKER.search(text)
            if not m:
                continue
            line = n + 1 if re.match(r"\s*(#|//)", text) else n
            here = at.get((path, line), [])
            flagged = sorted({x for r in here for x in r["flagged"] if x in rule_ids})
            worst = min((r["tier"] for r in here), key=list(TIERS).index, default=None)
            expected, rule = m.groups()
            if expected == "TP":
                ok = rule in flagged if rule else bool(flagged)
            elif expected == "FP":
                ok = worst in (None, "INFO")
            else:
                ok = not flagged
            report = "%s: %s" % (worst, ", ".join(flagged) or "TruffleHog only") if worst else "not reported"
            cases.append({"file": path, "line": line, "expected": expected, "rule": rule, "report": report, "ok": ok})
    return cases


def link(args, path, line):
    """Markdown link to a line at the scanned commit."""
    text = "`%s:%d`" % (path, line)
    return "[%s](%s/blob/%s/%s#L%d)" % (text, args.repo_url, args.sha, path, line) if args.repo_url and args.sha else text


def summary(args, report):
    """Markdown for the run's Summary page: tier counts, then the BLOCK and WARNING rows."""
    c = report["counts"]
    scope = report["scope"]
    commits = "commits %s..%s" % (scope["base"][:7], scope["sha"][:7]) if scope["base"] else "all history"
    out = ["## Secrets Gate: %s" % report["gate"], "", "Scanned: %s (%s commits)." % (commits, scope["commits"]), "",
           "| Tier | Rows | When | Shown | Gate |", "|---|---|---|---|---|"]
    for t, shown, gate in (("BLOCK", "below", "fails"), ("WARNING", "below", "passes"), ("INFO", "report only", "passes")):
        out.append("| %s | %d | %s | %s | %s |" % (t, c[t], TIERS[t], shown, gate))
    out += ["", "Report: `secrets-gate.sarif` in the `secrets-reports` artifact.", ""]
    for t in ("BLOCK", "WARNING"):
        rows = [r for r in report["rows"] if r["tier"] == t]
        out += ["### %s (%d)" % (t, len(rows)), ""]
        if not rows:
            out += ["None.", ""]
            continue
        out += ["| Secret | Rule ID | Location | Commit | Author | Date | Used by |", "|---|---|---|---|---|---|---|"]
        for r in rows:
            where = link(args, r["file"], r["line"]) if r["current"] else "`%s:%s` (history)" % (r["file"], r["line"])
            commit = (r["commit"] or "?")[:7]
            if args.repo_url and r["commit"]:
                commit = "[%s](%s/commit/%s)" % (commit, args.repo_url, r["commit"])
            out.append("| %s %s | %s | %s | %s | %s | %s | %s |" % (
                r["ref"], r["type"], ", ".join(r["rules"]), where, commit, r["author"], r["date"],
                r["used_by"].replace("|", "\\|")))
        out.append("")
    return "\n".join(out)


def sarif(args, report):
    """The full report as SARIF 2.1.0: one result per row, level by tier, test cases in the run properties."""
    rule_ids = sorted({x for r in report["rows"] for x in r["rules"]}, key=lambda x: (x.startswith("trufflehog:"), x))
    results = [{
        "ruleId": r["rules"][0], "ruleIndex": rule_ids.index(r["rules"][0]), "level": LEVEL[r["tier"]],
        "message": {"text": "%s %s · %s · %s · added in %s by %s on %s · used by: %s" % (
            r["ref"], r["type"], r["tier"], ", ".join(r["rules"]), (r["commit"] or "?")[:7], r["author"], r["date"],
            r["used_by"])},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["file"]},
                                            "region": {"startLine": max(1, int(r["line"] or 1))}}}],
        "partialFingerprints": {"secretSha256Prefix/v1": r["id"]},
        "properties": {k: r[k] for k in ("tier", "ref", "type", "verified", "rules", "commit", "author", "date",
                                         "used_by", "current")},
    } for r in report["rows"]]
    cases = report["test_cases"]
    per_rule = [{"rule": rule, **{kind: "%d/%d" % (
        sum(1 for c in cases if c["expected"] == kind and c["rule"] == rule and c["ok"]),
        sum(1 for c in cases if c["expected"] == kind and c["rule"] == rule)) for kind in ("TP", "FP")}}
        for rule in report["scope"]["rules"]]
    run = {"tool": {"driver": {"name": "Secrets Gate", "semanticVersion": "3.0.0",
                               "rules": [{"id": x, "name": x} for x in rule_ids]}},
           "results": results,
           "properties": {"gate": report["gate"], "counts": report["counts"], "scope": report["scope"], "tiers": TIERS,
                          "testCases": {"asExpected": sum(c["ok"] for c in cases), "total": len(cases),
                                        "perRule": per_rule, "cases": cases}}}
    if args.repo_url:
        run["versionControlProvenance"] = [{"repositoryUri": args.repo_url, "revisionId": args.sha, "branch": args.ref}]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def main():
    """Read the scanner reports, build the report, write it, and fail on BLOCK when asked."""
    p = argparse.ArgumentParser(description="Secrets Gate")
    p.add_argument("--gitleaks", required=True, help="Gitleaks JSON from a git scan of the commits")
    p.add_argument("--trufflehog", required=True, help="TruffleHog JSON lines from a git scan of the same commits")
    p.add_argument("--base", default="", help="last commit not scanned (empty: all history)")
    p.add_argument("--config", default=".gitleaks.toml")
    p.add_argument("--repo-url", default="")
    p.add_argument("--sha", default="")
    p.add_argument("--ref", default="")
    p.add_argument("--sarif", required=True)
    p.add_argument("--summary")
    p.add_argument("--fail-on-block", action="store_true")
    args = p.parse_args()

    repo, scope = read_repo(), changed(args.base)
    secrets = collect(args, repo)
    join(secrets)
    rows = report_rows(secrets, repo, scope)
    rule_ids = re.findall(r'(?m)^id\s*=\s*"([^"]+)"', "\n".join(repo.get(args.config, [])))
    counts = {t: sum(r["tier"] == t for r in rows) for t in TIERS}
    report = {"gate": "FAILED" if counts["BLOCK"] else "PASSED", "counts": counts, "rows": rows,
              "test_cases": check_cases(repo, rows, rule_ids, scope),
              "scope": {"ref": args.ref, "base": args.base, "sha": args.sha,
                        "commits": git("rev-list", "--count", args.base + "..HEAD" if args.base else "HEAD").strip(),
                        "rules": rule_ids}}

    md = summary(args, report)
    data = json.dumps(sarif(args, report), indent=2)
    values = [v for r in rows for v in r["_values"]]
    if any(v in text for v in values for text in (md, data)) or EMAIL.search(md + data):
        sys.exit("refusing to write: a secret value or an email address reached the output")
    with open(args.sarif, "w", encoding="utf-8") as fh:
        fh.write(data)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    else:
        print(md)

    cases = report["test_cases"]
    print("Secrets Gate %s: BLOCK %d, WARNING %d, INFO %d" % (report["gate"], counts["BLOCK"], counts["WARNING"], counts["INFO"]))
    print("Test cases: %d/%d as expected" % (sum(c["ok"] for c in cases), len(cases)))
    for c in cases:
        if not c["ok"]:
            print("  not as expected: %s:%d expected %s %s, report says %s" % (
                c["file"], c["line"], c["expected"], c["rule"] or "", c["report"]))
    if args.fail_on_block and counts["BLOCK"]:
        sys.exit("Secrets gate failed: %d row(s) live-verified by TruffleHog (BLOCK)" % counts["BLOCK"])


if __name__ == "__main__":
    main()
