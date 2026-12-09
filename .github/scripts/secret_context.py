#!/usr/bin/env python3
"""Secrets Gate: merges Gitleaks and TruffleHog findings, sorts them into tiers and writes the report.

Every finding gets one row (secret, rule ID, location, commit, author, date, used by) and a tier:
  BLOCK    TruffleHog live-verified the secret (with or without Gitleaks): the gate fails
  WARNING  Gitleaks and TruffleHog both found it, TruffleHog could not verify it
  INFO     only one scanner found it (Gitleaks alone, or TruffleHog alone without verification)
Values that match a catalog false_positive_rule are reported as suppressed, not tiered.
Fixed rules only (no AI); the only network calls are TruffleHog's own verification, in the workflow.

Also, per finding: where the secret sits in the product and what uses it (parsers for Python, JS, Terraform,
Kubernetes, Dockerfile), its type (catalog secret_types), and a check of the result against the test-case
markers in the code ("expect: TP <rule>", "expect: FP <rule>", "expect: GAP" = real secret no rule catches).

Inputs : Gitleaks JSON for the working tree and for git history, TruffleHog JSON lines from a git scan
         (all history, with verification), .github/secret-catalog.json. All unredacted: keep them out of artifacts.
Outputs: SARIF 2.1.0 with every finding (the report), and a Markdown summary with only BLOCK and WARNING.
         Secret values and email addresses are never written: a secret is named by the first 12 hex digits
         of its SHA-256, and the script refuses to write output containing either.

Python standard library only.
"""
import argparse
import ast
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from collections import Counter

EMAIL_RE = re.compile(r"<?[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}>?")
PATH_PREFIXES = ("/repo/", "/src/", "/pwd/", "./")
APP_CODE_EXT = (".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx")
CODE_EXT = APP_CODE_EXT + (".sh",)
KEY_EXT = (".pem", ".key", ".p12", ".pfx", ".jks", ".ppk")
SKIP_FILES = (".gitleaks.toml", ".github/secret-catalog.json", ".github/scripts/secret_context.py")
GENERIC_NAMES = {"value", "password", "passwd", "pwd", "secret", "key", "token", "api_key", "apikey"}
IDENT_BEFORE_VALUE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[\"']?\]?\s*[:=]\s*[\"'`]{0,3}$")
TIERS = ("BLOCK", "WARNING", "INFO")
TIER_TEXT = {
    "BLOCK": "live-verified by TruffleHog",
    "WARNING": "found by Gitleaks and TruffleHog, not verified",
    "INFO": "found by one scanner only, not verified",
    "FALSE_POSITIVE": "false positive",
}
SARIF_LEVEL = {"BLOCK": "error", "WARNING": "warning", "INFO": "note", "FALSE_POSITIVE": "note"}
IDENT_BEFORE_URL = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[\"']?\]?\s*[:=]\s*[\"']?[A-Za-z][A-Za-z0-9+.-]*://[^\"'\s]*$")
MARKER_RE = re.compile(r"(?:#|//)\s*expect:\s*(TP|FP|GAP)\b(?:[ \t]+([a-z][a-z0-9-]*[a-z0-9]))?")
# Settings a framework reads by itself, so no line of the app's own code references them.
FRAMEWORK_READS = {
    ("Flask app config", "SECRET_KEY"): "signs session cookies (read by Flask itself)",
    ("Flask app config", "JWT_SECRET_KEY"): "signs JWTs (read by Flask-JWT-Extended)",
}


def no_email(text):
    return EMAIL_RE.sub("", str(text)).strip()


def rel(path):
    path = str(path).replace("\\", "/")
    for prefix in PATH_PREFIXES:
        if path.startswith(prefix):
            return path[len(prefix):]
    return path.lstrip("/")


def short_id(value):
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()[:12]


def entropy(value):
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


# ---------------------------------------------------------------- inputs

def load_json(path, default):
    if not path or not os.path.isfile(path) or os.path.getsize(path) == 0:
        return default
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def load_json_lines(path):
    items = []
    if path and os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip().startswith("{"):
                    try:
                        items.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    return items


def git(root, *args):
    try:
        return subprocess.run(["git", "-C", root] + list(args), capture_output=True, check=True).stdout.decode("utf-8", "replace")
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


def read_text(root, path, cache={}):
    if path not in cache:
        try:
            with open(os.path.join(root, path), "rb") as fh:
                data = fh.read(2_000_000)
            cache[path] = None if b"\0" in data else data.decode("utf-8", "replace").splitlines()
        except OSError:
            cache[path] = None
    return cache[path]


def line_at(root, path, line_no):
    lines = read_text(root, path) or []
    return lines[line_no - 1] if 0 < line_no <= len(lines) else ""


# ---------------------------------------------------------------- where it sits in the product

def python_context(root, path, line_no):
    lines = read_text(root, path) or []
    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        return "module", path + "::module"
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.lineno <= line_no <= (node.end_lineno or node.lineno) and (best is None or node.lineno > best.lineno):
                best = node
    if best is None:
        if re.search(r"\.config\[", line_at(root, path, line_no)):
            return "Flask app config", path + "::module"
        return "module level", path + "::module"
    for deco in getattr(best, "decorator_list", []):
        if isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute) and deco.func.attr in ("route", "get", "post", "put", "patch", "delete"):
            route = deco.args[0].value if deco.args and isinstance(deco.args[0], ast.Constant) else "?"
            methods = ["GET"] if deco.func.attr == "route" else [deco.func.attr.upper()]
            for kw in deco.keywords:
                if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    methods = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)]
            return "route %s %s" % ("/".join(methods), route), path + "::" + best.name
    return ("class " if isinstance(best, ast.ClassDef) else "function ") + best.name, path + "::" + best.name


JS_ROUTE = re.compile(r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\(\s*['\"`]([^'\"`]+)")
JS_FUNC = re.compile(r"\bfunction\s+([A-Za-z0-9_$]+)\s*\(")


def js_context(root, path, line_no):
    depth, stack = 0, []
    for idx, text in enumerate((read_text(root, path) or [])[:line_no], start=1):
        stripped = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", "''", text)
        route, func = JS_ROUTE.search(text), JS_FUNC.search(text)
        if route:
            stack.append(("route %s %s" % (route.group(1).upper(), route.group(2)), depth))
        elif func:
            stack.append(("function " + func.group(1), depth))
        depth += stripped.count("{") - stripped.count("}")
        if idx < line_no:
            while stack and depth <= stack[-1][1]:
                stack.pop()
    if stack:
        return stack[-1][0], path + "::" + stack[-1][0]
    return "module level", path + "::module"


TF_BLOCK = re.compile(r'^(resource|data)\s+"([^"]+)"\s+"([^"]+)"|^(provider|module|variable|output)\s+"([^"]+)"|^(locals|terraform)\s*\{')


def tf_blocks(lines):
    for idx, text in enumerate(lines, start=1):
        m = TF_BLOCK.match(text)
        if m:
            yield idx, m


def terraform_context(root, path, line_no):
    lines = read_text(root, path) or []
    block = None
    for idx, m in tf_blocks(lines[:line_no]):
        block = (idx, m)
    if block is None:
        return "Terraform file", path + "::file", "Terraform source"
    start, m = block
    attr = re.match(r"\s*([A-Za-z0-9_]+)\s*=", lines[line_no - 1])
    attr_name = attr.group(1) if attr else None
    if not attr_name:
        for back in range(line_no - 1, start - 1, -1):
            h = re.match(r"\s*([A-Za-z0-9_]+)\s*=\s*<<-?\w+", lines[back - 1])
            if h:
                attr_name = h.group(1)
                break
    if m.group(4) == "provider":
        provider = m.group(5)
        directory = os.path.dirname(path)
        count = 0
        for f in sorted(os.listdir(os.path.join(root, directory) or ".")):
            if f.endswith(".tf"):
                for _, rm in tf_blocks(read_text(root, (directory + "/" + f) if directory else f) or []):
                    count += rm.group(1) == "resource" and rm.group(2).startswith(provider + "_")
        return ('provider "%s" for all %d %s_* resources in %s/' % (provider, count, provider, directory or "."),
                '%s::provider "%s"' % (path, provider), "Terraform source")
    if m.group(1):
        name = "%s.%s" % (m.group(2), m.group(3))
        stored = "Terraform state, EC2 user data" if attr_name == "user_data" else "Terraform state, the live resource"
        return "%s · %s" % (name, attr_name or "?"), "%s::%s" % (path, name), stored
    label = m.group(4) or m.group(6)
    return "%s · %s" % (label, attr_name or "?"), "%s::%s" % (path, label), "Terraform source"


def yaml_context(root, path, line_no):
    lines = read_text(root, path) or []
    start = next((i + 1 for i in range(line_no - 1, -1, -1) if lines[i].strip() == "---"), 0)
    end = next((i for i in range(line_no, len(lines)) if lines[i].strip() == "---"), len(lines))
    doc = lines[start:end]
    kind = next((re.match(r"kind:\s*(\S+)", l).group(1) for l in doc if re.match(r"kind:\s*\S+", l)), None)
    if not kind:
        return None
    name, in_meta = "?", False
    for l in doc:
        if re.match(r"metadata:\s*$", l):
            in_meta = True
            continue
        if in_meta and re.match(r"\S", l):
            in_meta = False
        n = in_meta and re.match(r"\s{2}name:\s*(\S+)", l)
        if n:
            name = n.group(1)
    names, indent = [], len(lines[line_no - 1]) - len(lines[line_no - 1].lstrip())
    for idx in range(line_no - 1, start - 1, -1):
        nm = re.match(r"(\s*)- name:\s*(\S+)", lines[idx])
        if nm and len(nm.group(1)) < indent:
            names.append(nm.group(2))
            indent = len(nm.group(1))
    parts = ["%s %s" % (kind, name)]
    if len(names) >= 2:
        parts += ["container " + names[1], "env " + names[0]]
    elif names:
        parts.append("container " + names[0])
    stored = "Kubernetes API (etcd), pod environment" if kind != "Secret" else "Kubernetes Secret (base64, not encrypted)"
    return " · ".join(parts), "%s::%s/%s" % (path, kind, name), stored, (names[0] if len(names) >= 2 else None)


def image_copies(root, files):
    out = []
    for f in files:
        if os.path.basename(f) == "Dockerfile" or f.endswith(".Dockerfile"):
            for idx, text in enumerate(read_text(root, f) or [], start=1):
                m = re.match(r"\s*(ADD|COPY)\s+((?:--\S+\s+)*)(\S+)\s+\S+", text, re.I)
                if m and not m.group(2).strip().startswith("--from"):
                    out.append((f, idx, m.group(3)))
    return out


def describe(root, path, line_no, col, copies):
    text = line_at(root, path, line_no)
    ident = None
    if col is not None and col >= 0:
        m = IDENT_BEFORE_URL.search(text[:col]) or IDENT_BEFORE_VALUE.search(text[:col])
        ident = m.group(1) if m else None
    base = os.path.basename(path)
    stored = "source code"
    if path.endswith(".py"):
        ctx, block = python_context(root, path, line_no)
    elif path.endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")):
        ctx, block = js_context(root, path, line_no)
    elif path.endswith(".tf"):
        ctx, block, stored = terraform_context(root, path, line_no)
    elif base == "Dockerfile" or base.endswith(".Dockerfile"):
        instr = (re.match(r"\s*(\w+)", text) or re.match(r"(.*)", "?")).group(1).upper()
        ctx, block, stored = "image %s %s" % (instr, ident or ""), path + "::image", "image layers, container env"
    elif path.endswith((".yaml", ".yml")):
        y = yaml_context(root, path, line_no)
        if y:
            ctx, block, stored, env_name = y
            if env_name and ident in (None, "value"):
                ident = env_name
        else:
            ctx, block = "YAML file", path + "::file"
    elif path.endswith(KEY_EXT):
        ctx, block = "private key file", path + "::file"
    else:
        ctx, block = "file content", path + "::file"
    if not path.endswith((".tf", ".yaml", ".yml")) and base != "Dockerfile":
        for dockerfile, d_line, src in copies:
            src_n = src.rstrip("/")
            if src_n in (".", "") or path == src_n or path.startswith(src_n + "/"):
                stored += ", container image (%s:%d)" % (dockerfile, d_line)
                break
    return {"name": ident, "context": ctx.strip(), "block": block, "stored_in": stored}


SINKS = [
    (re.compile(r"jwt\.(sign|verify|encode|decode)|\.sign\(|\.verify\("), "signs or verifies tokens"),
    (re.compile(r"\bres\.(json|send|write|end)\(|\breturn\b"), "returned in an HTTP response"),
    (re.compile(r"console\.(log|info|warn|error)|\bprint\(|logging\.|logger\."), "written to logs"),
    (re.compile(r"process\.env|os\.environ|getenv\("), "read from the environment"),
    (re.compile(r"requests\.|fetch\(|axios|https?\.request|headers"), "sent to another service"),
    (re.compile(r"\bfile\("), "reads the key file"),
]


def classify_use(path, text, ctx):
    if path.endswith((".yaml", ".yml")) and re.match(r"\s*key:", text):
        return "read from a Kubernetes Secret"
    for pattern, label in SINKS:
        if pattern.search(text) and not (label.startswith("returned") and not ctx.startswith("route")):
            return label
    return "referenced"


# ---------------------------------------------------------------- verdicts and types

def false_positive(catalog, group):
    for rule in catalog.get("false_positive_rules", []):
        only = set(rule.get("only_rules", []))
        if only and not (only & group["rules"]):
            continue
        value = group["_value"]
        if rule.get("value_regex") and re.search(rule["value_regex"], value):
            return rule
        if "max_entropy" in rule and entropy(value) < rule["max_entropy"]:
            return rule
    return None


def match_type(catalog, group):
    for t in catalog.get("secret_types", []):
        if set(t.get("rules", [])) & group["rules"]:
            return t
        if t.get("identifier_regex") and any(re.search(t["identifier_regex"], i) for i in group["identifiers"]):
            return t
        if t.get("context_regex") and any(re.search(t["context_regex"], l["block"]) for l in group["locations"]):
            return t
        if t.get("value_regex") and re.search(t["value_regex"], group["_value"]):
            return t
    return {"id": "unclassified", "name": "Unclassified secret"}


# ---------------------------------------------------------------- analysis

def analyse(args):
    root = args.root
    files = tracked_files(root)
    tracked = set(files)
    catalog = load_json(args.catalog, {})
    copies = image_copies(root, files)
    groups = {}

    def group_for(value):
        gid = short_id(value)
        if gid not in groups:
            groups[gid] = {"id": gid, "_value": value, "rules": set(), "detectors": set(), "found": {},
                           "locations": [], "identifiers": set(), "history": [], "verified": False}
        return groups[gid]

    for f in load_json(args.gitleaks, []):
        path = rel(f.get("File", ""))
        if path in tracked and f.get("Secret") and f.get("Secret") != "REDACTED":
            g = group_for(f["Secret"])
            g["rules"].add(f.get("RuleID", "?"))
            g["found"].setdefault((path, f.get("StartLine", 0)), set()).add(f.get("RuleID", "?"))

    # TruffleHog git scan: every commit, so each result names the commit that added the secret. A result
    # whose value is still in that file today is also a finding in the current files.
    history = []
    for f in load_json_lines(args.trufflehog):
        meta = (f.get("SourceMetadata") or {}).get("Data") or {}
        src = meta.get("Git") or meta.get("Filesystem") or {}
        raw = f.get("Raw") or ""
        if not raw:
            continue
        path, line_no = rel(src.get("file", "")), src.get("line") or 0
        label, verified, first = "trufflehog:" + f.get("DetectorName", "?"), bool(f.get("Verified")), raw.splitlines()[0]
        if path in tracked:
            lines = read_text(root, path) or []
            current = line_no if 0 < line_no <= len(lines) and first in lines[line_no - 1] else next(
                (i for i, text in enumerate(lines, start=1) if first in text), None)
            if current:
                g = group_for(raw)
                g["detectors"].add(label)
                g["verified"] |= verified
                g["found"].setdefault((path, current), set()).add(label)
        if src.get("commit"):
            history.append({"commit": src["commit"], "author": no_email(src.get("email", "?")) or "?",
                            "date": (src.get("timestamp") or "")[:10], "file": path, "line": line_no,
                            "rule": label, "verified": verified, "_value": raw})

    for f in load_json(args.gitleaks_history, []):
        value = f.get("Secret")
        if value and value != "REDACTED":
            history.append({"commit": f.get("Commit") or "", "author": no_email(f.get("Author", "?")) or "?",
                            "date": (f.get("Date") or "")[:10], "file": rel(f.get("File", "")),
                            "line": f.get("StartLine", 0), "rule": f.get("RuleID", "?"), "verified": False,
                            "_value": value})

    history_only = {}
    for entry in history:
        gid = short_id(entry["_value"])
        if gid in groups:
            groups[gid]["history"].append(entry)
            groups[gid]["verified"] |= entry["verified"]
        else:
            history_only.setdefault(gid, []).append(entry)

    # one secret seen by two scanners as different strings (e.g. a password and the URL around it)
    for a in sorted(list(groups.values()), key=lambda g: len(g["_value"])):
        for b in list(groups.values()):
            if (a is not b and a["id"] in groups and b["id"] in groups and a["_value"] in b["_value"]
                    and set(a["found"]) & set(b["found"])):
                a["rules"] |= b["rules"]
                a["detectors"] |= b["detectors"]
                a["verified"] |= b["verified"]
                for k, v in b["found"].items():
                    a["found"].setdefault(k, set()).update(v)
                a["history"] += b["history"]
                del groups[b["id"]]

    for g in groups.values():
        value, seen = g["_value"], set()
        if len(value) >= 6 and "\n" not in value:
            for path in files:
                if path in SKIP_FILES or path.endswith(".md"):
                    continue
                for idx, text in enumerate(read_text(root, path) or [], start=1):
                    col = text.find(value)
                    if col >= 0:
                        seen.add((path, idx, col))
        for (path, line_no) in g["found"]:
            if not any(p == path and l == line_no for p, l, _ in seen):
                seen.add((path, line_no, line_at(root, path, line_no).find(value.splitlines()[0]) if value else -1))
        for path, line_no, col in sorted(seen):
            d = describe(root, path, line_no, col, copies)
            d.update(file=path, line=line_no, rules=sorted(g["found"].get((path, line_no), [])) or ["same value"])
            g["locations"].append(d)
            if d["name"]:
                g["identifiers"].add(d["name"])
        fp = false_positive(catalog, g)
        g["verdict"] = {"real": fp is None, "rule": fp and fp["id"], "reason": fp and fp["reason"]}
        g["type"] = match_type(catalog, g)

    # merge the two halves of one credential (AWS key ID + secret in the same provider block)
    merged, pairs = [], {}
    for g in sorted(groups.values(), key=lambda g: g["id"]):
        if g["type"].get("pair") and g["verdict"]["real"]:
            key = (g["type"]["id"], frozenset(l["block"] for l in g["locations"]))
            if key in pairs:
                head = pairs[key]
                for field in ("rules", "detectors", "identifiers"):
                    head[field] |= g[field]
                head["locations"] += g["locations"]
                head["history"] += g["history"]
                head["verified"] |= g["verified"]
                head["ids"].append(g["id"])
                continue
            pairs[key] = g
        g["ids"] = [g["id"]]
        merged.append(g)

    # what uses it: references to the names it is stored under, and framework reads
    stored_lines = {(l["file"], l["line"]) for g in merged for l in g["locations"]}
    for g in merged:
        g["locations"].sort(key=lambda l: (l["file"], l["line"]))
        own = {(l["file"], l["line"]) for l in g["locations"]}
        names = sorted(n for n in g["identifiers"] if n.lower() not in GENERIC_NAMES and (
            re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", n) or any(l["file"].endswith(CODE_EXT) and l["name"] == n for l in g["locations"])))
        names += sorted({os.path.basename(l["file"]) for l in g["locations"] if l["file"].endswith(KEY_EXT)})
        hard_coded = all(l["file"].endswith(APP_CODE_EXT) for l in g["locations"])
        uses = []
        for l in g["locations"]:
            how = FRAMEWORK_READS.get((l["context"], l["name"]))
            if how:
                uses.append({"file": l["file"], "line": l["line"], "name": l["name"], "context": l["context"], "how": how})
        for path in files:
            if path.endswith(".md") or path in SKIP_FILES:
                continue
            lines = read_text(root, path) or []
            for idx, text in enumerate(lines, start=1):
                if (path, idx) in stored_lines or re.match(r"\s*(#|//)", text):
                    continue
                n = next((n for n in names if re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(n), text)), None)
                if not n:
                    continue
                nxt = lines[idx].strip() if idx < len(lines) else ""
                if path.endswith((".yaml", ".yml")) and re.match(r"\s*- name:", text) and ((path, idx + 1) in own or nxt.startswith("valueFrom:")):
                    continue  # env var declaration; its value or secretKeyRef line is listed instead
                ctx = describe(root, path, idx, None, [])["context"]
                how = classify_use(path, text, ctx)
                if how == "read from the environment" and hard_coded:
                    continue  # same name, different value: the env var does not hold this hard-coded secret
                uses.append({"file": path, "line": idx, "name": n, "context": ctx, "how": how})
        g["uses"], g["searched_names"] = uses, names
    merged.sort(key=lambda g: (not g["verdict"]["real"], -len(g["locations"]), g["type"].get("name", ""), g["id"]))
    return merged, history_only, catalog


def gitleaks_rule_ids(root, config):
    return [m.group(1) for m in (re.match(r'id\s*=\s*"([^"]+)"', l) for l in read_text(root, config) or []) if m]


def check_cases(root, files, groups, rule_ids):
    """Compare the report with the 'expect: TP|FP <rule>' and 'expect: GAP' markers in the code."""
    reported = {}
    for g in groups:
        for l in g["locations"]:
            reported[(l["file"], l["line"])] = (g, [r for r in l["rules"] if r in rule_ids])
    cases = []
    for path in files:
        if path.endswith(".md") or path in SKIP_FILES:
            continue
        for idx, text in enumerate(read_text(root, path) or [], start=1):
            m = MARKER_RE.search(text)
            if m:
                target = idx + 1 if re.match(r"\s*(#|//)", text) else idx  # a comment-only line marks the next line
                cases.append((path, target, m.group(1), m.group(2)))
    out = []
    for path, line_no, expected, rule in cases:
        g, flagged = reported.get((path, line_no), (None, []))
        real = g is not None and g["verdict"]["real"]
        if g is None:
            got = "not reported"
        elif real:
            got = "real secret: " + (", ".join(flagged) if flagged else "TruffleHog only")
        else:
            got = "false positive: %s%s" % (g["verdict"]["reason"], " (%s)" % ", ".join(flagged) if flagged else "")
        if expected == "TP":
            ok = real and (rule in flagged if rule else bool(flagged))
        elif expected == "FP":
            ok = not real
        else:
            ok = not flagged
        out.append({"file": path, "line": line_no, "expected": expected, "rule": rule, "report": got, "ok": ok})
    marked = {(c["file"], c["line"]) for c in out}
    unmarked = sorted(k for k, (g, flagged) in reported.items() if flagged and k not in marked)
    return out, unmarked


# ---------------------------------------------------------------- tiers

def tier_of(real, rules, verified):
    gitleaks = any(not r.startswith("trufflehog:") for r in rules)
    trufflehog = any(r.startswith("trufflehog:") for r in rules)
    if verified:
        return "BLOCK"
    if not real:
        return "FALSE_POSITIVE"
    return "WARNING" if gitleaks and trufflehog else "INFO"


def rule_order(rules):
    return sorted(rules, key=lambda r: (r.startswith("trufflehog:"), r))


# ---------------------------------------------------------------- output

def build(args, groups, history_only, catalog):
    files = tracked_files(args.root)
    secrets = []
    for g in groups:
        rules = g["rules"] | g["detectors"] | {h["rule"] for h in g["history"]}
        entry = {"ids": g["ids"], "type": g["type"].get("name", "Unclassified secret"), "verdict": g["verdict"],
                 "verified": g["verified"], "tier": tier_of(g["verdict"]["real"], rules, g["verified"]),
                 "rules": rule_order(rules), "uses": g["uses"], "places": []}
        for l in g["locations"]:
            hist = [h for h in g["history"] if h["file"] == l["file"]] or g["history"]
            first = sorted(hist, key=lambda h: (h["date"], h["commit"]))[0] if hist else None
            place = {k: v for k, v in l.items() if k != "block"}
            place["introduced"] = {k: first[k] for k in ("commit", "author", "date")} if first else None
            place["current"] = True
            entry["places"].append(place)
        secrets.append(entry)
    for gid, entries in sorted(history_only.items()):
        e = sorted(entries, key=lambda h: (h["date"], h["commit"]))[0]
        rules = {x["rule"] for x in entries}
        verified = any(x["verified"] for x in entries)
        probe = {"_value": e["_value"], "rules": rules, "identifiers": set(), "locations": []}
        fp = false_positive(catalog, probe)
        verdict = {"real": fp is None, "rule": fp and fp["id"], "reason": fp and fp["reason"]}
        secrets.append({"ids": [gid], "type": match_type(catalog, probe).get("name", "Unclassified secret"),
                        "verdict": verdict, "verified": verified, "tier": tier_of(verdict["real"], rules, verified),
                        "rules": rule_order(rules), "uses": [],
                        "places": [{"file": e["file"], "line": e["line"], "rules": rule_order(rules), "name": None,
                                    "context": "removed from the code, still in git history", "stored_in": "git history",
                                    "introduced": {k: e[k] for k in ("commit", "author", "date")}, "current": False}]})
    order = {t: i for i, t in enumerate(TIERS + ("FALSE_POSITIVE",))}
    secrets.sort(key=lambda s: (order[s["tier"]], not s["places"][0]["current"], s["type"], s["ids"][0]))
    n = 0
    for s in secrets:
        if s["tier"] != "FALSE_POSITIVE":
            n += 1
            s["ref"] = "S%d" % n
    rule_ids = gitleaks_rule_ids(args.root, args.config)
    cases, unmarked = check_cases(args.root, files, groups, rule_ids)
    counts = {t: sum(1 for s in secrets if s["tier"] == t) for t in order}
    commits = git(args.root, "rev-list", "--count", "HEAD").strip() or "?"
    return {"scope": {"ref": args.ref, "sha": args.sha, "commits": commits, "rules": rule_ids},
            "gate": "FAILED" if counts["BLOCK"] else "PASSED", "counts": counts, "secrets": secrets,
            "test_cases": cases, "unmarked_findings": [{"file": f, "line": l} for f, l in unmarked]}


def link(args, path, line_no, md=True):
    if not md:
        return "%s:%d" % (path, line_no)
    text = "`%s:%d`" % (path, line_no)
    if args.repo_url and args.sha:
        return "[%s](%s/blob/%s/%s#L%d)" % (text, args.repo_url, args.sha, path, line_no)
    return text


def commit_link(args, sha):
    if not sha:
        return "—"
    return "[`%s`](%s/commit/%s)" % (sha[:7], args.repo_url, sha) if args.repo_url else "`%s`" % sha[:7]


def used_by(args, s, place, md=True):
    if not place["current"]:
        return place["context"]
    if place["file"].endswith(CODE_EXT + KEY_EXT):
        if not s["uses"]:
            return "nothing in the repo reads it"
        shown = ["%s in %s (%s)" % (u["how"], link(args, u["file"], u["line"], md), u["context"]) for u in s["uses"][:2]]
        return "; ".join(shown) + (" +%d more" % (len(s["uses"]) - 2) if len(s["uses"]) > 2 else "")
    return place["context"]


def place_rules(s, place):
    return [r for r in place["rules"] if r != "same value"] or s["rules"][:1] or ["unknown"]


def summary(args, report):
    """Markdown for the run's Summary page: only BLOCK and WARNING."""
    sc, c = report["scope"], report["counts"]
    out = ["## Secrets Gate: %s" % report["gate"], "",
           "Full scan of `%s` at `%s`: the current files and all %s commits of history, Gitleaks (%d rules) and "
           "TruffleHog with live verification. The gate fails on BLOCK." % (
               sc["ref"] or "HEAD", (sc["sha"] or "")[:7] or "HEAD", sc["commits"], len(sc["rules"])), "",
           "**BLOCK %d · WARNING %d** · INFO %d and %d false positives are listed only in the report "
           "(artifact `secrets-reports`, file `secrets-gate.sarif`)." % (
               c["BLOCK"], c["WARNING"], c["INFO"], c["FALSE_POSITIVE"]), ""]
    for tier in ("BLOCK", "WARNING"):
        rows = [s for s in report["secrets"] if s["tier"] == tier]
        out += ["### %s: %s (%d)" % (tier, TIER_TEXT[tier], len(rows)), ""]
        if not rows:
            out += ["None.", ""]
            continue
        out += ["| Secret | Rule ID | Location | Commit | Author | Date | Used by |", "|---|---|---|---|---|---|---|"]
        for s in rows:
            for p in s["places"]:
                intro = p["introduced"] or {}
                location = link(args, p["file"], p["line"]) if p["current"] else "`%s:%s` (at %s)" % (
                    p["file"], p["line"], (intro.get("commit") or "?")[:7])
                out.append("| %s %s | %s | %s | %s | %s | %s | %s |" % (
                    s["ref"], cell(s["type"]), cell(", ".join(place_rules(s, p))), location,
                    commit_link(args, intro.get("commit")), cell(intro.get("author", "—")),
                    intro.get("date", "—"), cell(used_by(args, s, p))))
        out.append("")
    return "\n".join(out)


def sarif(args, report):
    """The full report as SARIF 2.1.0: one result per finding and place, level by tier."""
    rule_ids = sorted({r for s in report["secrets"] for p in s["places"] for r in place_rules(s, p)},
                      key=lambda r: (r.startswith("trufflehog:"), r))
    rules = [{"id": r, "name": r,
              "shortDescription": {"text": ("TruffleHog detector " + r.split(":", 1)[1]) if r.startswith("trufflehog:")
                                   else "Gitleaks rule " + r}} for r in rule_ids]
    results = []
    for s in report["secrets"]:
        for p in s["places"]:
            intro = p["introduced"] or {}
            ids = place_rules(s, p)
            added = "added in %s by %s on %s" % ((intro.get("commit") or "?")[:7], intro.get("author", "?"),
                                                 intro.get("date", "?")) if intro else "commit unknown"
            label = s.get("ref") or "False positive"
            text = "%s %s · %s (%s) · %s · %s · used by: %s" % (
                label, s["type"], s["tier"], s["verdict"]["reason"] if s["tier"] == "FALSE_POSITIVE" else TIER_TEXT[s["tier"]],
                ", ".join(ids), added, used_by(args, s, p, md=False))
            result = {
                "ruleId": ids[0], "ruleIndex": rule_ids.index(ids[0]), "level": SARIF_LEVEL[s["tier"]],
                "message": {"text": text},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": p["file"]},
                                                    "region": {"startLine": max(1, int(p["line"] or 1))}}}],
                "partialFingerprints": {"secretSha256Prefix/v1": s["ids"][0]},
                "properties": {"tier": s["tier"], "secret": s.get("ref"), "secretType": s["type"],
                               "verified": s["verified"], "ruleIds": ids, "foundBy": s["rules"],
                               "commit": intro.get("commit"), "author": intro.get("author"), "date": intro.get("date"),
                               "usedBy": used_by(args, s, p, md=False), "storedIn": p.get("stored_in"),
                               "inCurrentFiles": p["current"]},
            }
            if s["tier"] == "FALSE_POSITIVE":
                result["suppressions"] = [{"kind": "external", "status": "accepted",
                                           "justification": s["verdict"]["reason"]}]
            results.append(result)
    cases = report["test_cases"]
    per_rule = []
    for rule in report["scope"]["rules"]:
        row = {"rule": rule}
        for kind in ("TP", "FP"):
            mine = [c for c in cases if c["expected"] == kind and c["rule"] == rule]
            row[kind] = "%d/%d" % (sum(1 for c in mine if c["ok"]), len(mine))
        per_rule.append(row)
    gaps = [c for c in cases if c["expected"] == "GAP"]
    driver = {"name": "Secrets Gate", "semanticVersion": "2.0.0", "rules": rules}
    run = {"tool": {"driver": driver}, "results": results,
           "properties": {"gate": report["gate"], "counts": report["counts"], "scope": report["scope"],
                          "tiers": {t: TIER_TEXT[t] for t in TIERS},
                          "testCases": {"asExpected": sum(1 for c in cases if c["ok"]), "total": len(cases),
                                        "perRule": per_rule,
                                        "knownGaps": {"total": len(gaps), "nowCaught": sum(1 for c in gaps if not c["ok"])},
                                        "cases": cases, "unmarkedFindings": report["unmarked_findings"]}}}
    if args.repo_url:
        driver["informationUri"] = "%s/blob/%s/.github/scripts/secret_context.py" % (args.repo_url, args.sha or "HEAD")
        provenance = {"repositoryUri": args.repo_url}
        if args.sha:
            provenance["revisionId"] = args.sha
        if args.ref:
            provenance["branch"] = args.ref
        run["versionControlProvenance"] = [provenance]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def scrub(obj):
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    return EMAIL_RE.sub("", obj) if isinstance(obj, str) else obj


def main():
    p = argparse.ArgumentParser(description="Secrets Gate")
    p.add_argument("--root", default=".")
    p.add_argument("--gitleaks", required=True, help="Gitleaks JSON report of the working tree (unredacted)")
    p.add_argument("--gitleaks-history", required=True, help="Gitleaks JSON report of git history (unredacted)")
    p.add_argument("--trufflehog", required=True, help="TruffleHog JSON lines from a git scan with verification")
    p.add_argument("--catalog", default=".github/secret-catalog.json")
    p.add_argument("--config", default=".gitleaks.toml", help="Gitleaks config (relative to --root), for the rule list")
    p.add_argument("--repo-url", default="", help="e.g. https://github.com/owner/repo, for links")
    p.add_argument("--sha", default="", help="commit being scanned, for links")
    p.add_argument("--ref", default="", help="branch being scanned")
    p.add_argument("--sarif", required=True, help="write the full report (SARIF 2.1.0) here")
    p.add_argument("--summary", help="append the BLOCK and WARNING summary (Markdown) to this file")
    p.add_argument("--fail-on-block", action="store_true", help="exit 1 when any finding is BLOCK")
    args = p.parse_args()
    for path in (args.gitleaks, args.gitleaks_history, args.trufflehog, args.catalog):
        if not os.path.isfile(path):
            sys.exit("missing input %s: failing closed" % path)

    groups, history_only, catalog = analyse(args)
    report = scrub(build(args, groups, history_only, catalog))
    md = summary(args, report)
    data = json.dumps(sarif(args, report), indent=2)
    values = [g["_value"] for g in groups] + [h["_value"] for hs in history_only.values() for h in hs]
    for text in (md, data):
        if any(v and v in text for v in values) or EMAIL_RE.search(text):
            sys.exit("refusing to write: a secret value or an email address reached the output")
    with open(args.sarif, "w", encoding="utf-8") as fh:
        fh.write(data)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    else:
        sys.stdout.write(md + "\n")

    c, cases = report["counts"], report["test_cases"]
    print("Secrets Gate %s: BLOCK %d, WARNING %d, INFO %d, false positives %d" % (
        report["gate"], c["BLOCK"], c["WARNING"], c["INFO"], c["FALSE_POSITIVE"]))
    print("Test cases: %d/%d as expected" % (sum(1 for x in cases if x["ok"]), len(cases)))
    for x in cases:
        if not x["ok"]:
            print("  not as expected: %s:%d expected %s %s, report says %s" % (
                x["file"], x["line"], x["expected"], x["rule"] or "", x["report"]))
    if args.fail_on_block and c["BLOCK"]:
        sys.exit("Secrets gate failed: %d secret(s) live-verified by TruffleHog (BLOCK)" % c["BLOCK"])


if __name__ == "__main__":
    main()
