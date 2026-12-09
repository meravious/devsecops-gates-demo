#!/usr/bin/env python3
"""Secret context report for the Secrets Gate.

For every secret the scanners found, answer three questions with fixed rules only (no AI, no network):
  1. Where is it in the code?            file, line, variable name, function / route / resource
  2. Where is it used and who owns it?   code that reads it, where the value is stored, owning team, who committed it
  3. Who is affected if it is rotated?   components to change together, teams to notify, impact by secret type

Inputs : Gitleaks JSON for the working tree and for git history (unredacted, kept out of artifacts),
         TruffleHog JSON lines (optional), .github/secret-catalog.json, CODEOWNERS (optional).
Outputs: Markdown and JSON. Secret values and email addresses are never written: a secret is named by
         the first 12 hex digits of its SHA-256, and anything that looks like an email is removed.

Python standard library only.
"""
import argparse
import ast
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys

EMAIL_RE = re.compile(r"<?[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}>?")
PATH_PREFIXES = ("/repo/", "/src/", "/pwd/", "./")
CODE_EXT = (".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".sh")
SKIP_REFERENCE_FILES = (".gitleaks.toml", ".github/secret-catalog.json", ".github/scripts/secret_context.py")
GENERIC_NAMES = {"value", "password", "passwd", "pwd", "secret", "key", "token", "api_key", "apikey"}
IDENT_BEFORE_VALUE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)[\"']?\]?\s*[:=]\s*[\"']?$")
# Settings that a framework reads by itself, so no line of the app's own code references them.
FRAMEWORK_READS = {
    ("Flask app config", "SECRET_KEY"): ("Flask framework", "signs session cookies and flash messages (read by Flask itself)"),
    ("Flask app config", "JWT_SECRET_KEY"): ("Flask-JWT-Extended", "signs and verifies JWTs (read by the extension itself)"),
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
    if not path or not os.path.isfile(path):
        return items
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line.startswith("{"):
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return items


def tracked_files(root):
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True)
        files = [f for f in out.stdout.decode("utf-8", "replace").split("\0") if f]
        if files:
            return sorted(files)
    except (OSError, subprocess.CalledProcessError):
        pass
    found = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        for name in names:
            found.append(os.path.relpath(os.path.join(base, name), root).replace("\\", "/"))
    return sorted(found)


def read_text(root, path, cache={}):
    if path not in cache:
        full = os.path.join(root, path)
        try:
            with open(full, "rb") as fh:
                data = fh.read(2_000_000)
            cache[path] = None if b"\0" in data else data.decode("utf-8", "replace").splitlines()
        except OSError:
            cache[path] = None
    return cache[path]


def parse_codeowners(root):
    for candidate in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
        lines = read_text(root, candidate)
        if lines is None:
            continue
        rules = []
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            owners = [o for o in parts[1:] if not EMAIL_RE.fullmatch(o)]
            rules.append((parts[0], owners))
        return rules
    return []


def codeowners_for(rules, path):
    match = None
    for pattern, owners in rules:
        pat = pattern.lstrip("/")
        if pat.endswith("/"):
            pat += "*"
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(path, pat + "/*") or ("/" not in pat and fnmatch.fnmatch(os.path.basename(path), pat)):
            match = owners
    return match


# ---------------------------------------------------------------- context per file type

def python_context(root, path, line_no):
    lines = read_text(root, path) or []
    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        return "module " + path, path + "::module"
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.lineno <= line_no <= (node.end_lineno or node.lineno):
                if best is None or node.lineno > best.lineno:
                    best = node
    if best is None:
        text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
        if re.search(r"\.config\[", text):
            return "Flask app config, set at module level", path + "::module"
        return "module-level constant", path + "::module"
    for deco in getattr(best, "decorator_list", []):
        if isinstance(deco, ast.Call) and isinstance(deco.func, ast.Attribute) and deco.func.attr in ("route", "get", "post", "put", "patch", "delete"):
            route = deco.args[0].value if deco.args and isinstance(deco.args[0], ast.Constant) else "?"
            methods = ["GET"] if deco.func.attr == "route" else [deco.func.attr.upper()]
            for kw in deco.keywords:
                if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    methods = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)]
            return "route %s %s (function %s)" % ("/".join(methods), route, best.name), path + "::" + best.name
    kind = "class" if isinstance(best, ast.ClassDef) else "function"
    return "%s %s" % (kind, best.name), path + "::" + best.name


JS_ROUTE = re.compile(r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\(\s*['\"`]([^'\"`]+)")
JS_FUNC = re.compile(r"\bfunction\s+([A-Za-z0-9_$]+)\s*\(")


def js_context(root, path, line_no):
    lines = read_text(root, path) or []
    depth = 0
    stack = []  # (description, depth before the opening line)
    for idx, text in enumerate(lines[:line_no], start=1):
        stripped = re.sub(r"(['\"`])(?:\\.|(?!\1).)*\1", "''", text)
        route = JS_ROUTE.search(text)
        func = JS_FUNC.search(text)
        opened = None
        if route:
            opened = "route %s %s" % (route.group(1).upper(), route.group(2))
        elif func:
            opened = "function " + func.group(1)
        if opened and idx <= line_no:
            stack.append((opened, depth))
        depth += stripped.count("{") - stripped.count("}")
        if idx < line_no:
            while stack and depth <= stack[-1][1]:
                stack.pop()
    if stack:
        return stack[-1][0], path + "::" + stack[-1][0]
    return "module-level constant", path + "::module"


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
    text = lines[line_no - 1]
    attr = re.match(r"\s*([A-Za-z0-9_]+)\s*=", text)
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
        resources = []
        for f in sorted(os.listdir(os.path.join(root, directory) or ".")):
            if f.endswith(".tf"):
                for _, rm in tf_blocks(read_text(root, os.path.join(directory, f).replace("\\", "/")) or []):
                    if rm.group(1) == "resource" and rm.group(2).startswith(provider + "_"):
                        resources.append("%s.%s" % (rm.group(2), rm.group(3)))
        desc = 'provider "%s" credentials (%s), used to create every %s_* resource in %s/: %s' % (
            provider, attr_name or "?", provider, directory or ".", ", ".join(resources) or "none")
        return desc, '%s::provider "%s"' % (path, provider), "Terraform source; sent with every plan and apply of this module"
    if m.group(1):
        name = "%s.%s" % (m.group(2), m.group(3))
        stored = "Terraform state file (plain text) and the live resource"
        if attr_name == "user_data":
            stored = "Terraform state, and EC2 user data: readable from the instance metadata service and by anyone with ec2:DescribeInstanceAttribute"
        return "resource %s, attribute %s" % (name, attr_name or "?"), "%s::%s" % (path, name), stored
    label = m.group(4) or m.group(6)
    return "%s block, attribute %s" % (label, attr_name or "?"), "%s::%s" % (path, label), "Terraform source"


def yaml_context(root, path, line_no):
    lines = read_text(root, path) or []
    start = 0
    for idx in range(line_no - 1, -1, -1):
        if lines[idx].strip() == "---":
            start = idx + 1
            break
    end = len(lines)
    for idx in range(line_no, len(lines)):
        if lines[idx].strip() == "---":
            end = idx
            break
    doc = lines[start:end]
    kind = next((re.match(r"kind:\s*(\S+)", l).group(1) for l in doc if re.match(r"kind:\s*\S+", l)), None)
    if not kind:
        return None
    name, namespace, in_meta = "?", "default", False
    for l in doc:
        if re.match(r"metadata:\s*$", l):
            in_meta = True
            continue
        if in_meta and re.match(r"\S", l):
            in_meta = False
        if in_meta:
            n = re.match(r"\s{2}name:\s*(\S+)", l)
            ns = re.match(r"\s{2}namespace:\s*(\S+)", l)
            if n:
                name = n.group(1)
            if ns:
                namespace = ns.group(1)
    # walk up: first "- name:" with smaller indent is the env entry, the next smaller one the container
    names = []
    indent = len(lines[line_no - 1]) - len(lines[line_no - 1].lstrip())
    for idx in range(line_no - 1, start - 1, -1):
        l = lines[idx]
        nm = re.match(r"(\s*)- name:\s*(\S+)", l)
        if nm and len(nm.group(1)) < indent:
            names.append(nm.group(2))
            indent = len(nm.group(1))
    parts = ["%s %s (namespace %s)" % (kind, name, namespace)]
    if len(names) >= 2:
        parts.append("container " + names[1])
        parts.append("env " + names[0])
    elif names:
        parts.append(names[0])
    stored = "Kubernetes API (etcd) in plain text in the %s spec, readable by anyone who can get %ss in namespace %s; also in each pod's environment" % (kind, kind, namespace)
    return ", ".join(parts), "%s::%s/%s" % (path, kind, name), stored, (names[0] if len(names) >= 2 else None)


def dockerfile_context(path, text):
    m = re.match(r"\s*(\w+)\s+([A-Za-z_][A-Za-z0-9_]*)?", text)
    instr = m.group(1).upper() if m else "?"
    stored = "Every image layer built from this Dockerfile (docker history shows it) and every registry the image is pushed to"
    if instr == "ENV":
        stored += "; also the environment of every container started from the image"
    return "%s instruction in the image build" % instr, path + "::image", stored


def image_copies(root, files):
    """Return [(dockerfile, line, source, instruction)] for ADD/COPY, to tell which files end up in an image."""
    out = []
    for f in files:
        if os.path.basename(f) == "Dockerfile" or f.endswith(".Dockerfile"):
            for idx, text in enumerate(read_text(root, f) or [], start=1):
                m = re.match(r"\s*(ADD|COPY)\s+((?:--\S+\s+)*)(\S+)\s+\S+", text, re.I)
                if m and not m.group(2).strip().startswith("--from"):
                    out.append((f, idx, m.group(3), text.strip()))
    return out


# ---------------------------------------------------------------- analysis

def describe(root, path, line_no, col, copies):
    lines = read_text(root, path) or []
    text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
    ident = None
    if col is not None and col >= 0:
        m = IDENT_BEFORE_VALUE.search(text[:col])
        ident = m.group(1) if m else None
    base = os.path.basename(path)
    stored = "Repository source (anyone with read access, and every clone and fork)"
    if path.endswith(".py"):
        ctx, block = python_context(root, path, line_no)
    elif path.endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")):
        ctx, block = js_context(root, path, line_no)
    elif path.endswith(".tf"):
        ctx, block, stored = terraform_context(root, path, line_no)
    elif base == "Dockerfile" or base.endswith(".Dockerfile"):
        ctx, block, stored = dockerfile_context(path, text)
    elif path.endswith((".yaml", ".yml")):
        y = yaml_context(root, path, line_no)
        if y:
            ctx, block, stored, env_name = y
            if env_name and (ident in (None, "value")):
                ident = env_name
        else:
            ctx, block = "YAML file", path + "::file"
    else:
        ctx, block = "file content", path + "::file"
    if not path.endswith((".tf", ".yaml", ".yml")) and base != "Dockerfile":
        for dockerfile, d_line, src, instruction in copies:
            src_n = src.rstrip("/")
            if src_n in (".", "") or path == src_n or path.startswith(src_n + "/"):
                stored += "; copied into the container image (%s:%d `%s`)" % (dockerfile, d_line, instruction)
                break
    return ident, ctx, block, stored


SINKS = [
    (re.compile(r"\bres\.(json|send|write|end)\(|\breturn\b"), "returned in an HTTP response"),
    (re.compile(r"console\.(log|info|warn|error)|\bprint\(|logging\.|logger\."), "written to logs"),
    (re.compile(r"process\.env|os\.environ|getenv\("), "read from the environment"),
    (re.compile(r"jwt\.(sign|verify|encode|decode)|\.sign\(|\.verify\("), "signs or verifies tokens"),
    (re.compile(r"requests\.|fetch\(|axios|http\.request|headers"), "sent to another service"),
]


def classify_use(path, text, ctx):
    for pattern, label in SINKS:
        if pattern.search(text):
            if label == "returned in an HTTP response" and "route" not in ctx:
                continue
            return label
    if path.endswith((".yaml", ".yml")) and re.match(r"\s*- name:", text):
        return "environment variable declared"
    return "referenced"


def match_type(catalog, group):
    for t in catalog.get("secret_types", []):
        if set(t.get("rules", [])) & group["rules"]:
            return t
        if t.get("identifier_regex") and any(re.search(t["identifier_regex"], i) for i in group["identifiers"]):
            return t
        if t.get("context_regex") and any(re.search(t["context_regex"], o["block"]) for o in group["locations"]):
            return t
        if t.get("value_regex") and re.search(t["value_regex"], group["_value"]):
            return t
    return {"id": "unclassified", "name": "Unclassified secret"}


def component_for(catalog, path):
    for c in catalog.get("components", []):
        if any(fnmatch.fnmatch(path, p) for p in c.get("paths", [])):
            return c.get("component", "?"), c.get("owner", "unowned")
    return "unmapped (%s)" % path, "unowned"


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
        if path not in tracked or not f.get("Secret") or f.get("Secret") == "REDACTED":
            continue
        g = group_for(f["Secret"])
        g["rules"].add(f.get("RuleID", "?"))
        g["found"].setdefault((path, f.get("StartLine", 0)), set()).add("Gitleaks " + f.get("RuleID", "?"))

    for f in load_json_lines(args.trufflehog):
        meta = (f.get("SourceMetadata") or {}).get("Data") or {}
        fs = meta.get("Filesystem") or meta.get("Git") or {}
        path = rel(fs.get("file", ""))
        raw = f.get("Raw") or ""
        if path not in tracked or not raw:
            continue
        g = group_for(raw)
        verified = "verified" if f.get("Verified") else "not verified"
        g["detectors"].add("%s (%s)" % (f.get("DetectorName", "?"), verified))
        g["found"].setdefault((path, fs.get("line", 0)), set()).add("TruffleHog %s, %s" % (f.get("DetectorName", "?"), verified))

    history = load_json(args.gitleaks_history, [])
    history_only = {}
    for f in history:
        value = f.get("Secret")
        if not value or value == "REDACTED":
            continue
        gid = short_id(value)
        entry = {"commit": (f.get("Commit") or "")[:7], "author": no_email(f.get("Author", "?")) or "?",
                 "date": (f.get("Date") or "")[:10], "file": rel(f.get("File", "")), "rule": f.get("RuleID", "?")}
        if gid in groups:
            groups[gid]["history"].append(entry)
        else:
            history_only.setdefault(gid, []).append(entry)

    # every place the exact value appears in tracked files, plus each scanner location
    for g in groups.values():
        value = g["_value"]
        seen = set()
        if len(value) >= 6:
            for path in files:
                for idx, text in enumerate(read_text(root, path) or [], start=1):
                    col = text.find(value)
                    if col >= 0:
                        seen.add((path, idx, col))
        for (path, line_no) in g["found"]:
            if not any(p == path and l == line_no for p, l, _ in seen):
                lines = read_text(root, path) or []
                text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
                seen.add((path, line_no, text.find(value.splitlines()[0]) if value else -1))
        for path, line_no, col in sorted(seen):
            ident, ctx, block, stored = describe(root, path, line_no, col, copies)
            component, owner = component_for(catalog, path)
            owners = codeowners_for(codeowners, path)
            found_by = sorted(g["found"].get((path, line_no), [])) or ["exact match of the same value"]
            g["locations"].append({"file": path, "line": line_no, "name": ident or "?", "context": ctx,
                                   "block": block, "stored_in": stored, "component": component,
                                   "owner": ", ".join(owners) if owners else owner, "found_by": found_by})
            if ident:
                g["identifiers"].add(ident)

    # merge values that are one credential (e.g. AWS key ID + secret in the same provider block)
    typed = {}
    for g in groups.values():
        t = match_type(catalog, g)
        g["type"] = t
        key = (t.get("id"), frozenset(l["block"] for l in g["locations"]))
        typed.setdefault(key, []).append(g)
    merged = []
    for key, members in sorted(typed.items(), key=lambda kv: (kv[0][0], sorted(kv[0][1]))):
        members.sort(key=lambda g: g["id"])
        head = members[0]
        if len(members) > 1:
            for other in members[1:]:
                head["rules"] |= other["rules"]
                head["detectors"] |= other["detectors"]
                head["identifiers"] |= other["identifiers"]
                head["locations"] += other["locations"]
                head["history"] += other["history"]
            head["ids"] = [m["id"] for m in members]
        else:
            head["ids"] = [head["id"]]
        merged.append(head)

    # code that uses it: references to the names it is stored under
    location_keys = {(l["file"], l["line"]) for g in merged for l in g["locations"]}
    for g in merged:
        names = sorted(n for n in g["identifiers"]
                       if n.lower() not in GENERIC_NAMES and (re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", n)
                       or any(l["file"].endswith(CODE_EXT) and l["name"] == n for l in g["locations"])))
        own = {(l["file"], l["line"]) for l in g["locations"]}
        g["locations"].sort(key=lambda l: (l["file"], l["line"]))
        uses = []
        for l in g["locations"]:
            for (ctx_prefix, name), (who, how) in FRAMEWORK_READS.items():
                if l["context"].startswith(ctx_prefix) and l["name"] == name:
                    uses.append({"file": l["file"], "line": l["line"], "name": name, "context": who, "how": how,
                                 "component": l["component"], "owner": l["owner"], "also_holds_other_secret": False})
        for path in files:
            if path.endswith(".md") or path in SKIP_REFERENCE_FILES:
                continue
            lines = read_text(root, path) or []
            for idx, text in enumerate(lines, start=1):
                if (path, idx) in own:
                    continue
                for n in names:
                    if re.search(r"(?<![A-Za-z0-9_])%s(?![A-Za-z0-9_])" % re.escape(n), text):
                        if path.endswith((".yaml", ".yml")) and (path, idx + 1) in own and re.match(r"\s*- name:", text):
                            break  # env var name of a value already listed
                        _, ctx, _, _ = describe(root, path, idx, None, [])
                        component, owner = component_for(catalog, path)
                        owners = codeowners_for(codeowners, path)
                        uses.append({"file": path, "line": idx, "name": n, "context": ctx,
                                     "how": classify_use(path, text, ctx), "component": component,
                                     "owner": ", ".join(owners) if owners else owner,
                                     "also_holds_other_secret": (path, idx) in location_keys})
                        break
        g["uses"] = uses
        g["searched_names"] = names

    merged.sort(key=lambda g: (-len(g["locations"]), g["type"].get("name", ""), g["id"]))
    return merged, history_only, catalog


# ---------------------------------------------------------------- output

def prefix_note(t, value):
    for prefix, note in sorted((t.get("prefix_notes") or {}).items(), key=lambda kv: -len(kv[0])):
        if value.startswith(prefix):
            return note
    return None


def introduced(g):
    if not g["history"]:
        return None
    first = sorted(g["history"], key=lambda h: (h["date"], h["commit"]))[0]
    return first


def build(groups, history_only):
    secrets = []
    for n, g in enumerate(groups, start=1):
        t = g["type"]
        first = introduced(g)
        components, owners = [], []
        for item in g["locations"] + g["uses"]:
            if item["component"] not in components:
                components.append(item["component"])
            for o in item["owner"].split(", "):
                if o not in owners:
                    owners.append(o)
        secrets.append({
            "ref": "S%d" % n,
            "ids": g["ids"],
            "type": t.get("name", "Unclassified secret"),
            "type_id": t.get("id", "unclassified"),
            "belongs_to": t.get("belongs_to", "Unknown"),
            "note": prefix_note(t, g["_value"]),
            "detected_by": sorted(g["rules"]) + sorted(g["detectors"]),
            "first_committed": first,
            "locations": [{k: v for k, v in l.items() if k != "block"} for l in g["locations"]],
            "uses": g["uses"],
            "searched_names": g["searched_names"],
            "rotation": {
                "impact": t.get("impact", ""),
                "change_together": components,
                "notify": owners + ([first["author"] + " (committed it)"] if first else []),
                "outside_repo": t.get("outside_repo", ""),
                "steps": t.get("rotate", ""),
            },
        })
    hist = []
    for gid, entries in sorted(history_only.items()):
        e = sorted(entries, key=lambda h: (h["date"], h["commit"]))[0]
        hist.append({"id": gid, "rule": e["rule"], "file": e["file"], "commit": e["commit"],
                     "author": e["author"], "date": e["date"]})
    return {"secrets": secrets, "history_only": hist}


def markdown(report):
    s = report["secrets"]
    out = ["## Secret context report", "",
           "Fixed rules only, no AI: Gitleaks (working tree and git history), TruffleHog, exact value matching, "
           "file parsers and `.github/secret-catalog.json`. Secret values and email addresses are never printed; "
           "`ID` is the first 12 hex digits of the value's SHA-256.", ""]
    n_loc = sum(len(x["locations"]) for x in s)
    n_files = len({l["file"] for x in s for l in x["locations"]})
    out.append("**%d secret%s** at **%d location%s** in %d file%s; %d more only in git history." % (
        len(s), "" if len(s) == 1 else "s", n_loc, "" if n_loc == 1 else "s", n_files, "" if n_files == 1 else "s",
        len(report["history_only"])))
    out += ["", "| # | Secret | ID | Locations | Code that uses it | Teams to involve |", "|---|---|---|---|---|---|"]
    for x in s:
        teams = [o for o in x["rotation"]["notify"] if "(committed it)" not in o]
        out.append("| %s | %s | `%s` | %d | %s | %s |" % (
            x["ref"], cell(x["type"]), cell(", ".join(x["ids"])), len(x["locations"]),
            len(x["uses"]) or "none found", cell(", ".join(teams))))
    for x in s:
        out += ["", "### %s · %s" % (x["ref"], x["type"]), ""]
        meta = ["**Belongs to:** " + x["belongs_to"]]
        if x["first_committed"]:
            fc = x["first_committed"]
            meta.append("**First committed:** `%s` by %s on %s" % (fc["commit"], fc["author"], fc["date"]))
        meta.append("**Detected by:** " + (", ".join(x["detected_by"]) or "exact value match"))
        out.append(" · ".join(meta))
        if x["note"]:
            out += ["", "> " + x["note"]]
        out += ["", "**1. Where it is in the code**", "",
                "| Location | Stored as | Product context | Value also stored in | Component · owner |",
                "|---|---|---|---|---|"]
        for l in x["locations"]:
            out.append("| `%s:%d` | `%s` | %s | %s | %s · %s |" % (
                cell(l["file"]), l["line"], cell(l["name"]), cell(l["context"]), cell(l["stored_in"]),
                cell(l["component"]), cell(l["owner"])))
        out += ["", "**2. Where it is used**", ""]
        if x["uses"]:
            out += ["| Location | Name | Product context | How | Component · owner |", "|---|---|---|---|---|"]
            for u in x["uses"]:
                out.append("| `%s:%d` | `%s` | %s | %s | %s · %s |" % (
                    cell(u["file"]), u["line"], cell(u["name"]), cell(u["context"]), cell(u["how"]),
                    cell(u["component"]), cell(u["owner"])))
        elif x["searched_names"]:
            out.append("No code in the repository reads it (searched for %s). It is stored but never used here: "
                       "removing it breaks nothing in this repository." % ", ".join("`%s`" % n for n in x["searched_names"]))
        else:
            out.append("Used only where it is defined (see the product context above); no separate code reads it.")
        r = x["rotation"]
        out += ["", "**3. If you rotate it**", "",
                "- **Impact:** " + r["impact"],
                "- **Change together, in one release:** " + "; ".join(r["change_together"]),
                "- **Notify:** " + ", ".join(r["notify"]),
                "- **Not visible from the repository:** " + r["outside_repo"],
                "- **Steps:** " + r["steps"]]
    if report["history_only"]:
        out += ["", "### Only in git history", "",
                "Removed from the current code but still in history, so still exposed: rotate them too.", "",
                "| ID | Rule | File | Commit | Committed by | Date |", "|---|---|---|---|---|---|"]
        for h in report["history_only"]:
            out.append("| `%s` | %s | `%s` | `%s` | %s | %s |" % (
                h["id"], cell(h["rule"]), cell(h["file"]), h["commit"], cell(h["author"]), h["date"]))
    out.append("")
    return "\n".join(out)


def scrub(obj):
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    if isinstance(obj, str):
        return EMAIL_RE.sub("", obj)
    return obj


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    p.add_argument("--root", default=".")
    p.add_argument("--gitleaks", required=True, help="Gitleaks JSON report of the working tree (unredacted)")
    p.add_argument("--gitleaks-history", help="Gitleaks JSON report of git history (unredacted)")
    p.add_argument("--trufflehog", help="TruffleHog JSON lines")
    p.add_argument("--catalog", default=".github/secret-catalog.json")
    p.add_argument("--md", help="write Markdown here (default: stdout)")
    p.add_argument("--json", dest="json_out", help="write JSON here")
    args = p.parse_args()

    groups, history_only, _ = analyse(args)
    report = scrub(build(groups, history_only))
    md = markdown(report)
    values = [g["_value"] for g in groups]
    for text in (md, json.dumps(report)):
        if any(v and v in text for v in values) or EMAIL_RE.search(text):
            sys.exit("refusing to write: a secret value or an email address reached the output")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(md)
    else:
        sys.stdout.write(md)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)


if __name__ == "__main__":
    main()
