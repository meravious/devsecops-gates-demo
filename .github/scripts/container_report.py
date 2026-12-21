import json
import os
import re

CONTROLS = [
    ("C-01", "Image has a CVE in CISA KEV (new in this change)"),
    ("C-02", "Image runs as root (changed Dockerfiles)"),
]
ROOT_USER = re.compile(r"DS-?0*2$")
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}
LEVELS = {"enforce": "error", "warning": "warning", "monitor": None}
IMAGE_DOCKERFILE = "Dockerfile"


def env_json(name):
    value = os.environ.get(name, "")
    return json.loads(value) if value else None


def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read().split("\n")
    except OSError:
        return []


def is_comment(line):
    return line.lstrip().startswith("#")


def numbered(lines, numbers):
    return [f"{n} | {lines[n - 1].rstrip()}" for n in numbers]


def code_block(lines):
    return ["```dockerfile", *lines, "```"] if lines else []


def load_scan(step_name, *outputs):
    step = os.environ.get(step_name, "success")
    if step != "success":
        return None, f"scan job {step}"
    try:
        values = [env_json(name) for name in outputs]
    except ValueError as error:
        return None, f"scan output unreadable ({error})"
    if values[0] is None:
        return None, "scan output missing"
    return values, None


def hit_key(hit):
    return (hit["cve"], hit["pkg"], hit["version"], hit["path"])


def new_kev_hits(image, base):
    on_main = {hit_key(hit) for hit in base}
    return [hit for hit in image if hit_key(hit) not in on_main]


def dockerfile_line(name, version):
    lines = read_lines(IMAGE_DOCKERFILE)
    short = name.split(":")[-1]
    hits = [n for n, line in enumerate(lines, 1) if short in line and version in line and not is_comment(line)]
    if not hits:
        hits = [n for n, line in enumerate(lines, 1) if short in line and not is_comment(line)]
    return hits[0] if hits else None


def user_lines(path):
    lines = read_lines(path)
    users = [n for n, line in enumerate(lines, 1) if re.match(r"\s*USER\b", line, re.I)]
    froms = [n for n, line in enumerate(lines, 1) if re.match(r"\s*FROM\b", line, re.I)]
    return lines, users, froms


def kev_section(result, findings):
    out = ["", f"### C-01 Image has a CVE in CISA KEV: {result}"]
    if result == "PASS":
        out.append("No new findings.")
    if result == "ERROR":
        out.append("No result: see the Trivy Image Scan job log.")
    for hit in findings:
        out += [
            f"#### {hit['cve']} · {hit['pkg']} {hit['version']}",
            f"- Where in the image: `{hit['path']}`",
            f"- Trivy: {hit.get('severity') or '-'}, {hit.get('title') or '-'}; "
            f"fixed in {hit.get('fixed') or 'no fix listed'}",
            f"- CISA KEV: added {hit['kev']['dateAdded']}, \"{hit['kev']['vulnerabilityName']}\", "
            f"known ransomware use: {hit['kev']['knownRansomwareCampaignUse']}",
        ]
        if hit["line"]:
            out += code_block(numbered(read_lines(IMAGE_DOCKERFILE), [hit["line"]]))
    return out


def root_section(result, findings):
    out = ["", f"### C-02 Image runs as root: {result}"]
    if result == "PASS":
        out.append("No findings.")
    if result == "ERROR":
        out.append("No result: see the Trivy Dockerfile Scan job log.")
    for finding in findings:
        lines, users, froms = user_lines(finding["file"])
        out += [
            f"#### `{finding['file']}:{finding['line']}`",
            f"- Rule: {finding['id']}, {finding['title']}",
        ]
        if users:
            out += ["- The last USER is root or 0."] + code_block(numbered(lines, users))
        else:
            out += ["- No USER instruction, so the container runs as root."] + code_block(numbered(lines, froms))
    return out


def annotations(mode, kev_hits, root_hits):
    level = LEVELS[mode]
    if not level:
        return []
    out = []
    for hit in kev_hits:
        where = f"file={IMAGE_DOCKERFILE}" + (f",line={hit['line']}" if hit["line"] else "")
        out.append(f"::{level} {where},title=#211 C-01: {hit['cve']}::"
                   f"The image adds {hit['pkg']} {hit['version']}, which has {hit['cve']} (in CISA KEV)")
    for finding in root_hits:
        out.append(f"::{level} file={finding['file']},line={finding['line']},title=#211 C-02: {finding['id']}::"
                   f"The image runs as root: {finding['title']}")
    return out


def main():
    mode = os.environ.get("GATE_MODE", "enforce")
    if mode not in MODES:
        mode = "enforce"

    image_scan, image_error = load_scan("IMAGE_STEP", "IMAGE_KEV", "BASE_KEV")
    dockerfile_scan, dockerfile_error = load_scan("DOCKERFILE_STEP", "DOCKERFILE_RESULTS", "DOCKERFILE_SCANNED")
    errors = []
    if image_error:
        errors.append(f"Trivy image scan ({image_error})")
    if dockerfile_error:
        errors.append(f"Trivy Dockerfile scan ({dockerfile_error})")

    kev_hits, on_main = [], []
    if image_scan:
        image, base = image_scan[0], image_scan[1] or []
        kev_hits = new_kev_hits(image, base)
        on_main = base
        for hit in kev_hits:
            hit["line"] = dockerfile_line(hit["pkg"], hit["version"])

    root_hits, other, scanned = [], [], []
    if dockerfile_scan:
        results, scanned = dockerfile_scan[0], dockerfile_scan[1] or []
        root_hits = [r for r in results if ROOT_USER.search(r["avd"])]
        other = [r for r in results if not ROOT_USER.search(r["avd"])]
        for finding in root_hits:
            if not finding["line"]:
                _, users, froms = user_lines(finding["file"])
                finding["line"] = (users or froms or [1])[-1]

    r1 = "ERROR" if image_error else "FAIL" if kev_hits else "PASS"
    r2 = "ERROR" if dockerfile_error else "FAIL" if root_hits else "PASS"
    gate = "PASSED" if (r1, r2) == ("PASS", "PASS") else "FAILED"
    total = len(kev_hits) + len(root_hits)
    if errors:
        why = "scan result missing: " + "; ".join(errors)
    elif total:
        why = f"{total} finding(s) in this change"
    else:
        why = "no finding in this change"

    lines = [
        f"## #211 Container gate: {gate}",
        f"Mode: **{MODES[mode]}**",
        f"**Why:** {why}.",
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-211`.",
        "",
        "| Control | Rule | Result | Findings |",
        "|---|---|---|---|",
        f"| {CONTROLS[0][0]} | {CONTROLS[0][1]} | **{r1}** | {len(kev_hits)} |",
        f"| {CONTROLS[1][0]} | {CONTROLS[1][1]} | **{r2}** | {len(root_hits)} |",
        f"| **Total** | | **{gate}** | **{total}** |",
    ]
    lines += kev_section(r1, kev_hits)
    lines += root_section(r2, root_hits)
    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    evidence = {
        "gate": gate,
        "mode": mode,
        "errors": errors,
        "findings": [dict(hit, control="C-01") for hit in kev_hits] + [dict(f, control="C-02") for f in root_hits],
        "kev_already_on_main": on_main,
        "dockerfiles_scanned": scanned,
        "other_dockerfile_findings": other,
    }
    with open("container.json", "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2)

    for line in annotations(mode, kev_hits, root_hits):
        print(line)
    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
