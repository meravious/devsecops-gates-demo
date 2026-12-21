import json
import os

RESTRICTIVE = {"CRITICAL", "HIGH"}  # Trivy license severity: forbidden = CRITICAL, restricted = HIGH


MODES = {
    "enforce": "A failed control blocks the merge.",
    "warning": "The gate reports but does not block the merge.",
    "monitor": "Report only, in the evidence artifact; the gate does not block the merge.",
}


def mode_line():
    mode = os.environ.get("GATE_MODE", "enforce")
    note = MODES.get(mode, f"Unknown mode, so the gate enforces. {MODES['enforce']}")
    return f"Mode: **{mode}**. {note}"


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def evidence(path, name, version=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().split("\n")
    except OSError:
        return []
    hits = [n for n, line in enumerate(lines, 1)
            if name in line and version in line and not line.lstrip().startswith(("#", "//"))]
    if not hits:  # package-lock.json: the name on one line, the version a line or two below
        first = next((n for n, line in enumerate(lines, 1) if name in line), None)
        hits = list(range(first, min(first + 3, len(lines)) + 1)) if first else []
    return [f"{n} | {lines[n - 1].rstrip()}" for n in hits[:3]]


def main():
    errors = []
    try:
        results = load("trivy.json").get("Results") or []
    except Exception as error:
        results = None
        errors.append(f"Trivy scan output missing ({error})")
    try:
        kev = {item["cveID"]: item for item in load("kev.json")["vulnerabilities"]}
    except Exception as error:
        kev = None
        errors.append(f"CISA KEV list missing ({error})")
    try:
        sbom = load("sbom.cdx.json")
    except Exception:
        sbom = {}
    components = sbom.get("components") or []

    kev_hits, licenses = {}, []
    for result in results or []:
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities") or []:
            ids = [vuln["VulnerabilityID"], *(vuln.get("VendorIDs") or [])]
            cve = next((i for i in ids if kev and i in kev), None)
            if cve:
                key = (vuln["PkgName"], vuln.get("InstalledVersion", ""), cve, target)
                kev_hits[key] = dict(vuln, Target=target, Cve=cve)
        for lic in result.get("Licenses") or []:
            if lic.get("Severity") in RESTRICTIVE:
                licenses.append(dict(lic, Target=target))

    def result_of(failed, broken):
        return "ERROR" if broken else "FAIL" if failed else "PASS"

    r1 = result_of(kev_hits, results is None or kev is None)
    r2 = result_of(licenses, results is None)
    r3 = "PASS" if components else "FAIL"
    gate = "PASSED" if (r1, r2, r3) == ("PASS", "PASS", "PASS") else "FAILED"

    out = [
        f"## #221 SCA gate (Trivy): {gate}",
        mode_line(),
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-221` (trivy.json, sbom.cdx.json, this report)",
        *[f"- **Error:** {e}" for e in errors],
        "",
        "| Control | Rule | Result | Findings |",
        "|---|---|---|---|",
        f"| C-01 | Dependency has a CVE in CISA KEV | **{r1}** | {len(kev_hits)} |",
        f"| C-02 | Restrictive license (Trivy CRITICAL or HIGH) | **{r2}** | {len(licenses)} |",
        f"| C-03 | CycloneDX SBOM generated | **{r3}** | {len(components)} components |",
        f"| **Total** | | **{gate}** | **{len(kev_hits) + len(licenses) + (0 if components else 1)}** |",
        "",
        f"### C-01 Dependency has a CVE in CISA KEV: {r1}",
    ]
    if not kev_hits:
        out.append("No findings.")
    for vuln in kev_hits.values():
        entry = kev[vuln["Cve"]]
        out += [
            f"#### {vuln['Cve']} · {vuln['PkgName']} {vuln.get('InstalledVersion', '')}",
            f"- Lockfile: `{vuln['Target']}`",
            f"- Trivy: {vuln.get('Severity', '-')}, {vuln.get('Title', '-')}; fixed in {vuln.get('FixedVersion') or 'no fix listed'}",
            f"- CISA KEV: added {entry['dateAdded']}, \"{entry['vulnerabilityName']}\", known ransomware use: {entry['knownRansomwareCampaignUse']}",
        ]
        lines = evidence(vuln["Target"], vuln["PkgName"].split(":")[-1], vuln.get("InstalledVersion", ""))
        if lines:
            out += ["```", *lines, "```"]

    out += ["", f"### C-02 Restrictive license: {r2}"]
    if not licenses:
        out.append("No findings.")
    for lic in licenses:
        path = lic.get("FilePath") or lic["Target"]
        out += [
            f"#### {lic['Severity']} · {lic['Name']} · {lic.get('PkgName') or '-'}",
            f"- Category: {lic.get('Category', '-')}",
            f"- Found in: `{path}`",
        ]
        lines = evidence(path, lic["Name"])
        if lines:
            out += ["```", *lines, "```"]

    out += ["", f"### C-03 CycloneDX SBOM: {r3}"]
    if components:
        named = [f"{c['name']}@{c['version']}" for c in components if c.get("version")][:10]
        out += [
            f"- File: `sbom.cdx.json`, CycloneDX {sbom.get('specVersion', '-')}, {len(components)} components",
            f"- Components: {', '.join(named)}",
        ]
    else:
        out.append("- No SBOM with components was produced.")

    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    raise SystemExit(0 if gate == "PASSED" else 1)


if __name__ == "__main__":
    main()
