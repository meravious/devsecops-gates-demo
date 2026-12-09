#!/usr/bin/env python3
"""Secrets Gate report.

Builds on the Gitleaks findings table (rule, location, commit, author, date) and adds, with fixed rules
only (no AI, no network):
  * a verdict per finding: real secret, or false positive with the reason (catalog false_positive_rules)
  * where the secret sits in the product and what uses it (parsers for Python, JS, Terraform, Kubernetes, Dockerfile)
  * who is affected if it is rotated (catalog secret_types) and which team owns each place (catalog components)
  * a check of the report against the test-case markers in the code ("expect: TP" / "expect: FP")

Inputs : Gitleaks JSON for the working tree and for git history (unredacted, kept out of artifacts),
         TruffleHog JSON lines (optional), .github/secret-catalog.json, CODEOWNERS (optional).
Outputs: Markdown and JSON. Secret values and email addresses are never written: a secret is named by the
         first 12 hex digits of its SHA-256, and the script refuses to write output containing either.

Python standard library only.
"""
import argparse
import ast
import fnmatch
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
CODE_EXT = (".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".sh")
KEY_EXT = (".pem", ".key", ".p12", ".pfx", ".jks", ".ppk")
SKIP_FILES = (".gitleaks.toml", ".github/secret-catalog.json", ".github/scripts/secret_context.py")
GENERIC_NAMES = {"value", "password", "passwd", "pwd", "secret", "key", "token", "api_key", "apikey"}
IDENT_BEFORE_VALUE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[\"']?\]?\s*[:=]\s*[\"']?$")
IDENT_BEFORE_URL = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[\"']?\]?\s*[:=]\s*[\"']?[A-Za-z][A-Za-z0-9+.-]*://[^\"'\s]*$")
MARKER_RE = re.compile(r"(?:#|//)\s*expect:\s*(TP|FP)\b")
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


def parse_codeowners(root):
    for candidate in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        lines = read_text(root, candidate)
        if lines is not None:
            rules = []
            for line in lines:
                parts = line.split("#", 1)[0].split()
                if parts:
                    rules.append((parts[0], [o for o in parts[1:] if not EMAIL_RE.fullmatch(o)]))
            return rules
    return []


def codeowners_for(rules, path):
    match = None
    for pattern, owners in rules:
        pat = pattern.lstrip("/") + ("*" if pattern.endswith("/") else "")
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(path, pat + "/*") or ("/" not in pat and fnmatch.fnmatch(os.path.basename(path), pat)):
            match = owners
    return match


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
    (re.compile(r"\bres\.(json|send|write|end)\(|\breturn\b"), "returned in an HTTP response"),
    (re.compile(r"console\.(log|info|warn|error)|\bprint\(|logging\.|logger\."), "written to logs"),
    (re.compile(r"process\.env|os\.environ|getenv\("), "read from the environment"),
    (re.compile(r"jwt\.(sign|verify|encode|decode)|\.sign\(|\.verify\("), "signs or verifies tokens"),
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
    return {"id": "unclassified", "name": "Unclassified secret", "impact_short": "Unknown"}


def component_for(catalog, codeowners, path):
    owners = codeowners_for(codeowners, path)
    for c in catalog.get("components", []):
        if any(fnmatch.fnmatch(path, p) for p in c.get("paths", [])):
            return c.get("component", "?"), ", ".join(owners) if owners else c.get("owner", "unowned")
    return "unmapped", ", ".join(owners) if owners else "unowned"


# ---------------------------------------------------------------- analysis

def analyse(args):
    root = args.root
    files = tracked_files(root)
    tracked = set(files)
    catalog = load_json(args.catalog, {})
    codeowners = parse_codeowners(root)
    copies = image_copies(root, files)
    groups = {}

    def group_for(value):
        gid = short_id(value)
        if gid not in groups:
            groups[gid] = {"id": gid, "_value": value, "rules": set(), "detectors": set(), "found": {},
                           "locations": [], "identifiers": set(), "history": []}
        return groups[gid]

    for f in load_json(args.gitleaks, []):
        path = rel(f.get("File", ""))
        if path in tracked and f.get("Secret") and f.get("Secret") != "REDACTED":
            g = group_for(f["Secret"])
            g["rules"].add(f.get("RuleID", "?"))
            g["found"].setdefault((path, f.get("StartLine", 0)), set()).add(f.get("RuleID", "?"))

    for f in load_json_lines(args.trufflehog):
        meta = (f.get("SourceMetadata") or {}).get("Data") or {}
        fs = meta.get("Filesystem") or meta.get("Git") or {}
        path, raw = rel(fs.get("file", "")), f.get("Raw") or ""
        if path in tracked and raw:
            g = group_for(raw)
            label = "trufflehog:%s%s" % (f.get("DetectorName", "?"), " (verified)" if f.get("Verified") else "")
            g["detectors"].add(label)
            g["found"].setdefault((path, fs.get("line", 0)), set()).add(label)

    history_only = {}
    for f in load_json(args.gitleaks_history, []):
        value = f.get("Secret")
        if not value or value == "REDACTED":
            continue
        gid = short_id(value)
        entry = {"commit": f.get("Commit") or "", "author": no_email(f.get("Author", "?")) or "?",
                 "date": (f.get("Date") or "")[:10], "file": rel(f.get("File", "")), "line": f.get("StartLine", 0),
                 "rule": f.get("RuleID", "?"), "_value": value}
        (groups[gid]["history"] if gid in groups else history_only.setdefault(gid, [])).append(entry)

    # one secret seen by two scanners as different strings (e.g. a password and the URL around it)
    for a in sorted(list(groups.values()), key=lambda g: len(g["_value"])):
        for b in list(groups.values()):
            if (a is not b and a["id"] in groups and b["id"] in groups and a["_value"] in b["_value"]
                    and set(a["found"]) & set(b["found"])):
                a["rules"] |= b["rules"]
                a["detectors"] |= b["detectors"]
                for k, v in b["found"].items():
                    a["found"].setdefault(k, set()).update(v)
                a["history"] += b["history"]
                del groups[b["id"]]

    for g in groups.values():
        value, seen = g["_value"], set()
        if len(value) >= 6 and "\n" not in value:
            for path in files:
                if path in SKIP_FILES:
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
            d["component"], d["owner"] = component_for(catalog, codeowners, path)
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
                head["ids"].append(g["id"])
                continue
            pairs[key] = g
        g["ids"] = [g["id"]]
        merged.append(g)

    # what uses it: references to the names it is stored under, and framework reads
    for g in merged:
        g["locations"].sort(key=lambda l: (l["file"], l["line"]))
        own = {(l["file"], l["line"]) for l in g["locations"]}
        names = sorted(n for n in g["identifiers"] if n.lower() not in GENERIC_NAMES and (
            re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", n) or any(l["file"].endswith(CODE_EXT) and l["name"] == n for l in g["locations"])))
        names += sorted({os.path.basename(l["file"]) for l in g["locations"] if l["file"].endswith(KEY_EXT)})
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
                if (path, idx) in own or re.match(r"\s*(#|//)", text):
                    continue
                n = next((n for n in names if re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(n), text)), None)
                if not n:
                    continue
                nxt = lines[idx].strip() if idx < len(lines) else ""
                if path.endswith((".yaml", ".yml")) and re.match(r"\s*- name:", text) and ((path, idx + 1) in own or nxt.startswith("valueFrom:")):
                    continue  # env var declaration; its value or secretKeyRef line is listed instead
                ctx = describe(root, path, idx, None, [])["context"]
                uses.append({"file": path, "line": idx, "name": n, "context": ctx, "how": classify_use(path, text, ctx)})
        for u in uses:
            u["component"], u["owner"] = component_for(catalog, codeowners, u["file"])
        g["uses"], g["searched_names"] = uses, names
    merged.sort(key=lambda g: (not g["verdict"]["real"], -len(g["locations"]), g["type"].get("name", ""), g["id"]))
    return merged, history_only, catalog


def check_cases(root, files, groups):
    """Compare the report with the 'expect: TP|FP' markers in the code."""
    reported = {}
    for g in groups:
        for l in g["locations"]:
            reported[(l["file"], l["line"])] = g
    cases = []
    for path in files:
        if path.endswith(".md") or path in SKIP_FILES:
            continue
        lines = read_text(root, path) or []
        for idx, text in enumerate(lines, start=1):
            m = MARKER_RE.search(text)
            if not m:
                continue
            target = idx
            if re.match(r"\s*(#|//)", text):  # a comment-only line marks the next line
                target = idx + 1
            cases.append((path, target, m.group(1)))
    out = []
    for path, line_no, expected in cases:
        g = reported.get((path, line_no))
        if g is None:
            got, ok = "not reported", expected == "FP"
        elif g["verdict"]["real"]:
            got, ok = "real secret", expected == "TP"
        else:
            got, ok = "false positive: " + g["verdict"]["reason"], expected == "FP"
        out.append({"file": path, "line": line_no, "expected": expected, "report": got, "ok": ok})
    marked = {(c["file"], c["line"]) for c in out}
    unmarked = sorted(k for k in reported if k not in marked)
    return out, unmarked


# ---------------------------------------------------------------- output

def build(args, groups, history_only, catalog):
    files = tracked_files(args.root)
    secrets, n = [], 0
    for g in groups:
        t = g["type"]
        note = None
        for prefix, text in sorted((t.get("prefix_notes") or {}).items(), key=lambda kv: -len(kv[0])):
            if g["_value"].startswith(prefix):
                note = text
                break
        entry = {"ids": g["ids"], "type": t.get("name", "Unclassified secret"), "verdict": g["verdict"],
                 "rules": sorted(g["rules"]) + sorted(g["detectors"]),
                 "if_rotated": note or t.get("impact_short", ""), "steps": t.get("rotate", ""),
                 "uses": g["uses"], "places": []}
        if g["verdict"]["real"]:
            n += 1
            entry["ref"] = "S%d" % n
        for l in g["locations"]:
            hist = [h for h in g["history"] if h["file"] == l["file"]] or g["history"]
            first = sorted(hist, key=lambda h: (h["date"], h["commit"]))[0] if hist else None
            place = {k: v for k, v in l.items() if k != "block"}
            place["introduced"] = {k: first[k] for k in ("commit", "author", "date")} if first else None
            entry["places"].append(place)
        secrets.append(entry)
    hist = []
    for gid, entries in sorted(history_only.items()):
        e = sorted(entries, key=lambda h: (h["date"], h["commit"]))[0]
        fp = false_positive(catalog, {"_value": e["_value"], "rules": {e["rule"]}})
        hist.append({"id": gid, "rule": e["rule"], "file": e["file"], "line": e["line"], "commit": e["commit"],
                     "author": e["author"], "date": e["date"], "false_positive": fp and fp["reason"]})
    cases, unmarked = check_cases(args.root, files, groups)
    commits = git(args.root, "rev-list", "--count", "HEAD").strip() or "?"
    return {"scope": {"ref": args.ref, "sha": args.sha, "commits": commits},
            "secrets": secrets, "history_only": hist, "test_cases": cases,
            "unmarked_findings": [{"file": f, "line": l} for f, l in unmarked]}


def link(args, path, line_no):
    text = "`%s:%d`" % (path, line_no)
    if args.repo_url and args.sha:
        return "[%s](%s/blob/%s/%s#L%d)" % (text, args.repo_url, args.sha, path, line_no)
    return text


def commit_link(args, sha):
    if not sha:
        return "—"
    return "[`%s`](%s/commit/%s)" % (sha[:7], args.repo_url, sha) if args.repo_url else "`%s`" % sha[:7]


def used_by(args, s, place):
    if place["file"].endswith(CODE_EXT + KEY_EXT):
        if not s["uses"]:
            return "nothing in the repo reads it"
        shown = ["%s in %s (%s)" % (u["how"], link(args, u["file"], u["line"]), u["context"]) for u in s["uses"][:2]]
        return "; ".join(shown) + (" +%d more" % (len(s["uses"]) - 2) if len(s["uses"]) > 2 else "")
    return place["context"]


def markdown(args, report):
    real = [s for s in report["secrets"] if s["verdict"]["real"]]
    fps = [s for s in report["secrets"] if not s["verdict"]["real"]]
    places = sum(len(s["places"]) for s in real)
    teams = {}
    for s in real:
        for p in s["places"] + s["uses"]:
            for o in p["owner"].split(", "):
                teams.setdefault(o, [])
                if s not in teams[o]:
                    teams[o].append(s)
    verified = sum(1 for s in report["secrets"] for r in s["rules"] if r.endswith("(verified)"))
    sc = report["scope"]
    out = ["## Secrets Gate report", "",
           "Full scan of `%s` at `%s`: the current files and all %s commits of history. Fixed rules, no AI "
           "(`.gitleaks.toml`, `.github/secret-catalog.json`). Secret values and email addresses are never shown." % (
               sc["ref"] or "HEAD", (sc["sha"] or "")[:7] or "HEAD", sc["commits"]), "",
           "**%d real secrets in %d places** · %d teams affected · %d flagged values are false positives · "
           "%d only in git history · TruffleHog verified: %d" % (
               len(real), places, len(teams), len(fps), len(report["history_only"]), verified), "",
           "| Secret | Rule ID | Location | Commit | Author | Date | Used by | If rotated | Team |",
           "|---|---|---|---|---|---|---|---|---|"]
    for s in real:
        for p in s["places"]:
            intro = p["introduced"] or {}
            out.append("| %s %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                s["ref"], cell(s["type"]), cell(", ".join(p["rules"])), link(args, p["file"], p["line"]),
                commit_link(args, intro.get("commit")), cell(intro.get("author", "—")), intro.get("date", "—"),
                cell(used_by(args, s, p)), cell(s["if_rotated"]), cell(p["owner"])))

    out += ["", "### By team", ""]
    for team in sorted(teams):
        mine = teams[team]
        n_places = sum(1 for s in mine for p in s["places"] if team in p["owner"].split(", "))
        out += ["<details><summary><b>%s</b> · %d secret%s · %d place%s in your code</summary>" % (
            team, len(mine), "" if len(mine) == 1 else "s", n_places, "" if n_places == 1 else "s"), ""]
        for s in mine:
            yours = [p for p in s["places"] if team in p["owner"].split(", ")]
            others = {}
            for p in s["places"]:
                if team not in p["owner"].split(", "):
                    others.setdefault(p["owner"], []).append("`%s:%d`" % (p["file"], p["line"]))
            reads = [u for u in s["uses"] if team in u["owner"].split(", ")]
            out.append("**%s %s**" % (s["ref"], s["type"]))
            if yours:
                out.append("- Stored in your code: " + "; ".join("%s (%s; also in %s)" % (
                    link(args, p["file"], p["line"]), p["context"], p["stored_in"]) for p in yours))
            if reads:
                out.append("- Read by your code: " + "; ".join("%s %s" % (link(args, u["file"], u["line"]), u["how"]) for u in reads))
            if others:
                out.append("- Rotate together with: " + "; ".join("%s (%s)" % (o, ", ".join(v)) for o, v in sorted(others.items())))
            out.append("- If rotated: " + s["if_rotated"])
            out.append("- Steps: " + s["steps"])
            out.append("")
        out += ["</details>", ""]

    if fps:
        out += ["### False positives (flagged, not real secrets)", "", "| Rule ID | Location | Reason |", "|---|---|---|"]
        for s in fps:
            for p in s["places"]:
                out.append("| %s | %s | %s |" % (cell(", ".join(p["rules"])), link(args, p["file"], p["line"]), cell(s["verdict"]["reason"])))
        out.append("")
    if report["history_only"]:
        out += ["### Only in git history (removed from the code, still exposed)", "",
                "| Rule ID | Location (at that commit) | Commit | Author | Date | Verdict |", "|---|---|---|---|---|---|"]
        for h in report["history_only"]:
            out.append("| %s | `%s:%s` | %s | %s | %s | %s |" % (
                cell(h["rule"]), cell(h["file"]), h["line"], commit_link(args, h["commit"]), cell(h["author"]), h["date"],
                cell("false positive: " + h["false_positive"] if h["false_positive"] else "real: rotate it")))
        out.append("")
    cases = report["test_cases"]
    if cases:
        bad = [c for c in cases if not c["ok"]]
        out += ["### Test cases: %d/%d as expected%s" % (len(cases) - len(bad), len(cases), "" if not bad else " · %d wrong" % len(bad)), "",
                "<details><summary>Show the %d marked cases (TP %d, FP %d)%s</summary>" % (
                    len(cases), sum(c["expected"] == "TP" for c in cases), sum(c["expected"] == "FP" for c in cases),
                    "" if not report["unmarked_findings"] else " · %d findings without a marker" % len(report["unmarked_findings"])), "",
                "| Case | Expected | Report says | Result |", "|---|---|---|---|"]
        for c in sorted(cases, key=lambda c: (c["ok"], c["file"], c["line"])):
            out.append("| %s | %s | %s | %s |" % (link(args, c["file"], c["line"]), c["expected"], cell(c["report"]), "✅" if c["ok"] else "❌"))
        for u in report["unmarked_findings"]:
            out.append("| %s | — | reported, no marker | ⚠️ |" % link(args, u["file"], u["line"]))
        out += ["", "</details>", ""]
    return "\n".join(out)


def scrub(obj):
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    return EMAIL_RE.sub("", obj) if isinstance(obj, str) else obj


def main():
    p = argparse.ArgumentParser(description="Secrets Gate report")
    p.add_argument("--root", default=".")
    p.add_argument("--gitleaks", required=True, help="Gitleaks JSON report of the working tree (unredacted)")
    p.add_argument("--gitleaks-history", help="Gitleaks JSON report of git history (unredacted)")
    p.add_argument("--trufflehog", help="TruffleHog JSON lines")
    p.add_argument("--catalog", default=".github/secret-catalog.json")
    p.add_argument("--repo-url", default="", help="e.g. https://github.com/owner/repo, for links")
    p.add_argument("--sha", default="", help="commit being scanned, for links")
    p.add_argument("--ref", default="", help="branch being scanned")
    p.add_argument("--md", help="write Markdown here (default: stdout)")
    p.add_argument("--json", dest="json_out", help="write JSON here")
    args = p.parse_args()

    groups, history_only, catalog = analyse(args)
    report = scrub(build(args, groups, history_only, catalog))
    md = markdown(args, report)
    values = [g["_value"] for g in groups] + [h["_value"] for hs in history_only.values() for h in hs]
    data = json.dumps(report, indent=2)
    for text in (md, data):
        if any(v and v in text for v in values) or EMAIL_RE.search(text):
            sys.exit("refusing to write: a secret value or an email address reached the output")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(md)
    else:
        sys.stdout.write(md)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(data)


if __name__ == "__main__":
    main()
