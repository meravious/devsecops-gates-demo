import json
import os

RESTRICTIVE = {"CRITICAL", "HIGH"}
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}
COMMENT_PREFIXES = ("#", "//")


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def mode_line():
    mode = os.environ.get("GATE_MODE", "enforce")
    return f"Mode: **{MODES.get(mode, 'ENFORCED')}**"


def evidence(path, name, version=""):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().split("\n")
    except OSError:
        return []
    hits = [
        number for number, line in enumerate(lines, 1)
        if name in line and version in line and not line.lstrip().startswith(COMMENT_PREFIXES)
    ]
    if not hits:
        first = next((number for number, line in enumerate(lines, 1) if name in line), None)
        hits = list(range(first, min(first + 3, len(lines)) + 1)) if first else []
    return [f"{number} | {lines[number - 1].rstrip()}" for number in hits[:3]]


def load_inputs():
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
    return results, kev, sbom, errors


def kev_findings(results, kev):
    findings = {}
    for result in results or []:
        target = result.get("Target", "")
        for vuln in result.get("Vulnerabilities") or []:
            ids = [vuln["VulnerabilityID"], *(vuln.get("VendorIDs") or [])]
            cve = next((i for i in ids if kev and i in kev), None)
            if cve:
                key = (vuln["PkgName"], vuln.get("InstalledVersion", ""), cve, target)
                findings[key] = dict(vuln, Target=target, Cve=cve)
    return list(findings.values())


def license_findings(results):
    findings = []
    for result in results or []:
        target = result.get("Target", "")
        for lic in result.get("Licenses") or []:
            if lic.get("Severity") in RESTRICTIVE:
                findings.append(dict(lic, Target=target))
    return findings


def result_of(failed, broken):
    return "ERROR" if broken else "FAIL" if failed else "PASS"


def code_block(lines):
    return ["```", *lines, "```"] if lines else []


def kev_section(result, findings, kev):
    out = ["", f"### C-01 Dependency has a CVE in CISA KEV: {result}"]
    if not findings:
        out.append("No findings.")
    for vuln in findings:
        entry = kev[vuln["Cve"]]
        version = vuln.get("InstalledVersion", "")
        out += [
            f"#### {vuln['Cve']} · {vuln['PkgName']} {version}",
            f"- Lockfile: `{vuln['Target']}`",
            f"- Trivy: {vuln.get('Severity', '-')}, {vuln.get('Title', '-')}; "
            f"fixed in {vuln.get('FixedVersion') or 'no fix listed'}",
            f"- CISA KEV: added {entry['dateAdded']}, \"{entry['vulnerabilityName']}\", "
            f"known ransomware use: {entry['knownRansomwareCampaignUse']}",
        ]
        out += code_block(evidence(vuln["Target"], vuln["PkgName"].split(":")[-1], version))
    return out


def license_section(result, findings):
    out = ["", f"### C-02 Restrictive license: {result}"]
    if not findings:
        out.append("No findings.")
    for lic in findings:
        path = lic.get("FilePath") or lic["Target"]
        out += [
            f"#### {lic['Severity']} · {lic['Name']} · {lic.get('PkgName') or '-'}",
            f"- Category: {lic.get('Category', '-')}",
            f"- Found in: `{path}`",
        ]
        out += code_block(evidence(path, lic["Name"]))
    return out


def sbom_section(result, sbom, components):
    out = ["", f"### C-03 CycloneDX SBOM: {result}"]
    if not components:
        return out + ["- No SBOM with components was produced."]
    named = [f"{c['name']}@{c['version']}" for c in components if c.get("version")][:10]
    return out + [
        f"- File: `sbom.cdx.json`, CycloneDX {sbom.get('specVersion', '-')}, {len(components)} components",
        f"- Components: {', '.join(named)}",
    ]


def main():
    results, kev, sbom, errors = load_inputs()
    components = sbom.get("components") or []
    kev_hits = kev_findings(results, kev)
    licenses = license_findings(results)

    r1 = result_of(kev_hits, results is None or kev is None)
    r2 = result_of(licenses, results is None)
    r3 = "PASS" if components else "FAIL"
    gate = "PASSED" if (r1, r2, r3) == ("PASS", "PASS", "PASS") else "FAILED"
    total = len(kev_hits) + len(licenses) + (0 if components else 1)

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
        f"| **Total** | | **{gate}** | **{total}** |",
    ]
    out += kev_section(r1, kev_hits, kev)
    out += license_section(r2, licenses)
    out += sbom_section(r3, sbom, components)

    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    raise SystemExit(0 if gate == "PASSED" else 1)


if __name__ == "__main__":
    main()
