import json
import os

CONTROLS = [
    ("S-01", "Each Windows executable and installer is signed"),
    ("S-02", "Release has signed SLSA provenance with a SHA-256 for each file"),
]
JOBS = {"BUILD_STEP": "Build", "SIGN_STEP": "Mock Signing Service", "VERIFY_STEP": "Verify Signatures",
        "PROV_STEP": "Provenance"}
NEEDS = {"S-01": ["BUILD_STEP", "SIGN_STEP", "VERIFY_STEP"], "S-02": ["BUILD_STEP", "VERIFY_STEP", "PROV_STEP"]}
SLSA_V1 = "https://slsa.dev/provenance/v1"
VENDOR_LIST = ".github/signing/vendor-signed.txt"
MODES = {"enforce": "ENFORCED", "warning": "WARNING", "monitor": "MONITORING"}
LEVELS = {"enforce": "error", "warning": "warning", "monitor": None}


def env_json(name):
    value = os.environ.get(name, "")
    if not value:
        return None
    try:
        return json.loads(value)
    except ValueError:
        return None


def vendor_files():
    try:
        with open(VENDOR_LIST, encoding="utf-8") as fh:
            lines = [line.strip() for line in fh]
    except OSError:
        return {}
    return {line: number for number, line in enumerate(lines, 1) if line and not line.startswith("#")}


def job_errors():
    errors = {}
    for control, steps in NEEDS.items():
        failed = [f"{JOBS[s]} job {os.environ.get(s, 'missing')}" for s in steps
                  if os.environ.get(s, "missing") != "success"]
        if failed:
            errors[control] = failed[0]
    return errors


def s01_findings(signatures, rejected, vendors):
    if not signatures:
        return [], "no executable or installer in the release"
    rejected_by_file = {r["file"]: r["error"] for r in rejected}
    findings = []
    for sig in signatures:
        if sig["file"] in rejected_by_file:
            findings.append({"file": sig["file"], "problem": "rejected by the signing service",
                             "detail": rejected_by_file[sig["file"]]})
        elif sig["status"] != "valid" and sig["file"] in vendors:
            findings.append({"file": sig["file"], "problem": "listed as vendor-signed, but has no valid signature",
                             "detail": sig["reason"] or "signature not valid",
                             "source": VENDOR_LIST, "line": vendors[sig["file"]]})
        elif sig["status"] != "valid":
            findings.append({"file": sig["file"], "problem": "no valid signature",
                             "detail": sig["reason"] or "signature not valid"})
    return findings, None


def signature_findings(check):
    if check is None:
        return [{"file": "provenance.json", "problem": "no signature check for the provenance",
                 "detail": "the Provenance job gave no signature result"}]
    findings = []
    if check.get("signature") != "valid":
        findings.append({"file": "provenance.json", "problem": "provenance signature is not valid",
                         "detail": check.get("detail") or "cosign verify-blob failed"})
    for item in check.get("files") or []:
        if item.get("status") != "OK":
            findings.append({"file": item.get("file"), "problem": "file does not match the signed provenance",
                             "detail": item.get("status")})
    return findings


def s02_findings(provenance, files, check):
    if provenance is None:
        return [], "no provenance for the release"
    findings = signature_findings(check)
    predicate = provenance.get("predicate") or {}
    if provenance.get("predicateType") != SLSA_V1:
        findings.append({"file": "provenance.json", "problem": "not SLSA provenance v1",
                         "detail": f"predicateType is {provenance.get('predicateType')!r}"})
    if not ((predicate.get("runDetails") or {}).get("builder") or {}).get("id"):
        findings.append({"file": "provenance.json", "problem": "no builder ID", "detail": "runDetails.builder.id is empty"})
    if not (predicate.get("buildDefinition") or {}).get("buildType"):
        findings.append({"file": "provenance.json", "problem": "no build type",
                         "detail": "buildDefinition.buildType is empty"})
    digests = {s.get("name"): (s.get("digest") or {}).get("sha256") for s in provenance.get("subject") or []}
    for item in files:
        if item["file"] not in digests or not digests[item["file"]]:
            findings.append({"file": item["file"], "problem": "no SHA-256 entry in the provenance",
                             "detail": f"shipped file sha256 {item['sha256']}"})
        elif digests[item["file"]] != item["sha256"]:
            findings.append({"file": item["file"], "problem": "SHA-256 in the provenance does not match the file",
                             "detail": f"provenance {digests[item['file']]}, file {item['sha256']}"})
    return findings, None


def control_section(control, name, result, findings, error):
    out = ["", f"### {control} {name}: {result}"]
    if result == "PASS":
        out.append("No findings.")
    if result == "ERROR":
        out.append(f"No result: {error}.")
    for finding in findings:
        out += [f"#### `{finding['file']}`", f"- Problem: {finding['problem']}", f"- Detail: {finding['detail']}"]
        if finding.get("source"):
            out.append(f"- Listed in: `{finding['source']}:{finding['line']}`")
    return out


def annotations(mode, findings):
    level = LEVELS[mode]
    if not level:
        return []
    lines = []
    for f in findings:
        where = f"file={f['source']},line={f['line']}," if f.get("source") else ""
        lines.append(f"::{level} {where}title=#614 {f['control']}: {f['file']}::{f['problem']}: {f['detail']}")
    return lines


def main():
    mode = os.environ.get("GATE_MODE", "enforce")
    if mode not in MODES:
        mode = "enforce"

    signatures = env_json("VERIFY_SIGNATURES") or []
    files = env_json("VERIFY_FILES") or []
    rejected = env_json("SIGN_REJECTED") or []
    provenance = env_json("PROVENANCE")
    check = env_json("PROVENANCE_CHECK")
    errors = job_errors()
    by_control = {"S-01": [], "S-02": []}

    if "S-01" not in errors:
        by_control["S-01"], error = s01_findings(signatures, rejected, vendor_files())
        if error:
            errors["S-01"] = error
    if "S-02" not in errors:
        by_control["S-02"], error = s02_findings(provenance, files, check)
        if error:
            errors["S-02"] = error
    for control in by_control:
        if control in errors:
            by_control[control] = []
        for finding in by_control[control]:
            finding["control"] = control
    findings = by_control["S-01"] + by_control["S-02"]

    def result_of(control):
        return "ERROR" if control in errors else "FAIL" if by_control[control] else "PASS"

    gate = "FAILED" if errors or findings else "PASSED"
    if errors:
        why = "no result for " + "; ".join(f"{c} ({e})" for c, e in errors.items())
    elif findings:
        why = f"{len(findings)} finding(s) in this release"
    else:
        why = "every executable and installer is signed, and the signed provenance covers every file"

    lines = [
        f"## #614 Signing gate: {gate}",
        f"Mode: **{MODES[mode]}**",
        f"**Why:** {why}.",
        f"Run: {os.environ.get('RUN_URL', '')} · Evidence: artifact `evidence-614`.",
        "",
        "| Control | Rule | Result | Findings |",
        "|---|---|---|---|",
    ]
    for control, name in CONTROLS:
        lines.append(f"| {control} | {name} | **{result_of(control)}** | {len(by_control[control])} |")
    lines.append(f"| **Total** | | **{gate}** | **{len(findings)}** |")
    for control, name in CONTROLS:
        lines += control_section(control, name, result_of(control), by_control[control], errors.get(control))
    with open("report.md", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    evidence = {
        "gate": gate,
        "mode": mode,
        "errors": errors,
        "findings": findings,
        "signatures": signatures,
        "rejected_by_signing_service": rejected,
        "files": files,
        "provenance": provenance,
        "provenance_check": check,
    }
    with open("signing.json", "w", encoding="utf-8") as fh:
        json.dump(evidence, fh, indent=2)

    for line in annotations(mode, findings):
        print(line)
    raise SystemExit(1 if gate == "FAILED" else 0)


if __name__ == "__main__":
    main()
