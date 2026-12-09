# devsecops-gates-demo

**Deliberately vulnerable. Keep this repository private. Never run, install or deploy anything in it.**

This repository tests the GitHub Actions security gates from the
[OWASP DevSecOps Guideline, Security Gates](https://owasp.github.io/DevSecOpsGuideline/2-Process/2-3-Build/2-3-5-Security-Gates/#github-actions),
one workflow file per gate in `.github/workflows/`.
Every file has planted flaws, so every gate should fail and every tool should leave a report.

## Files and the tools that should flag them

| File | Planted flaws | Expected to flag it |
|---|---|---|
| `app/app.py` | Command injection, SQL injection, template injection, path traversal, pickle, eval, SSRF, open redirect, MD5, Flask debug, fake secrets | CodeQL (python), Semgrep, Gitleaks |
| `web/server.js` | Command injection, XSS, path traversal, eval, prototype pollution, open redirect, fake secret | CodeQL (javascript), Semgrep |
| `requirements.txt` | Flask 0.12.2, Jinja2 2.10, requests 2.19.1, urllib3 1.23, Django 2.2.10 (known CVEs); pylint (GPL-2.0) | Trivy SCA, license check |
| `web/package-lock.json` | express 4.17.1, lodash 4.17.15, minimist 1.2.5 (known CVEs) | Trivy SCA |
| `Dockerfile` | End-of-life base image, relative WORKDIR, ADD, secret in ENV, port 22, root user, no HEALTHCHECK | Trivy image, Hadolint, Checkov |
| `infra/terraform/main.tf` | Credentials in code, public S3 bucket, SSH/RDP open to 0.0.0.0/0, public unencrypted RDS, unencrypted EBS, IMDSv1 | Checkov, Gitleaks |
| `app/payments.py`, `app/graph_client.py`, `web/notify.js`, `web/.npmrc`, `scripts/publish.sh`, `infra/terraform/examples.tf`, `infra/keys/`, `k8s/secret.yaml` | Secret test cases per Gitleaks rule, true and false positives (`SECRET_CASES.md`) | Gitleaks, TruffleHog |
| `app/customers.py`, `web/seed.js` | Personal-data test cases per data type, true and false positives (`DATA_CASES.md`) | Data Gate (Presidio) |
| `k8s/deployment.yaml` | Privileged, root, host network/PID/IPC, docker.sock mount, added capabilities, `latest` tag, secret in env | Checkov |

`web/package-lock.json` is hand-written and lists only the three direct packages. It is enough for Trivy;
`npm ci` will not work with it.

## Gates and pass rules (from the OWASP page)

| Gate | Workflow file | Tools | Fails when |
|---|---|---|---|
| Secrets | `secrets-gate.yaml` | TruffleHog action (6 detectors, live verification), Gitleaks action (7 rules, `.gitleaks.toml`, report only), both over all history and the current files | A secret TruffleHog live-verifies (changed from the OWASP rule, see below) |
| Data (not on the OWASP page) | `data-gate.yaml` | Presidio (5 data types, `.github/data-gate.json`), Data Gate | Never: report only (`--fail-on-warning` makes WARNING fail it) |
| SAST | `sast-gate.yaml` | CodeQL, Semgrep | Any Semgrep finding at ERROR severity. CodeQL only reports |
| SCA | `sca-gate.yaml` | Trivy fs, pip-licenses | Any CRITICAL or HIGH CVE, or any GPL / AGPL licence (LGPL allowed) |
| Container | `container-gate.yaml` | Trivy image, Hadolint | Any CRITICAL or HIGH CVE in the image, or a Hadolint error |
| IaC | `iac-gate.yaml` | Checkov | Any failed check |

Each file holds one job, runs on every push to `main` or `develop`, every pull request to `main`, and by hand
(`workflow_dispatch`). Its run is the gate result; there is no summary job across gates. To require all gates
before merging, make each gate's job a required status check.

What to expect on the first run: Secrets passes, because fake secrets can never verify. Data passes with WARNING findings (the seed data). The other four gates fail.

## Before the first run

1. **Runner.** Every gate runs on GitHub-hosted `ubuntu-latest`, which is ephemeral: each job gets a fresh VM
   that is deleted when the job ends, so nothing from this deliberately vulnerable code stays behind. This needs
   an account that may use GitHub-hosted runners (enterprise-managed (EMU) personal repositories may not).
2. **CodeQL upload.** Private repositories need GitHub Code Security to upload results. Without it the
   workflow keeps the SARIF file as an artifact. If the repo has it, set the variable `CODEQL_UPLOAD` to `always`.
3. **Push protection** may block the push because of the fake AWS key pair. They are fake; choose
   "It's used in tests" to allow it, or delete them from `infra/terraform/main.tf`.
4. **Gitleaks** needs no licence key on a personal account. On an organisation account `gitleaks-action` needs `GITLEAKS_LICENSE`.

## Reading the reports

In the Actions tab each gate is its own workflow (Secrets Gate, Data Gate, SAST Gate, SCA Gate, Container Gate,
IaC Gate). Open a gate's run:

- **Summary page:** one section per tool listing each finding (for data, only WARNING). TruffleHog shows its
  findings as annotations, and Checkov prints its findings in the job log.
- **Artifacts** (bottom of the summary page): that gate's reports, with the raw JSON / SARIF / text from each
  tool: `secrets-reports`, `data-reports`, `sast-reports`, `sca-reports`, `container-reports` or `iac-reports`.
- **Job logs:** the failing step says why the gate failed.

## Secrets Gate

Both scanners run through their official actions over the **whole codebase**: all git history plus the current
files. The gate fails only on a secret TruffleHog live-verifies; everything else is report only.

- **TruffleHog** (`trufflesecurity/trufflehog@v3.97.9`) runs twice over all history (`head` is the commit under
  test and there is no `base`, so it does not stop at the commits of the push). Live verification is on.
  - *Gate:* `--results=verified`, so it fails only when a secret works against its provider's API.
  - *Report:* every result (verified, unknown, unverified) as an annotation on the run; it never fails the job.

  It runs only the 6 detectors that match a Gitleaks rule:

  | Gitleaks rule | TruffleHog detector |
  |---|---|
  | `aws-access-token` | `AWS` |
  | `azure-ad-client-secret` | `Azure` |
  | `github-pat` | `Github` |
  | `npm-access-token` | `NpmToken` |
  | `jwt` | `JWT` |
  | `private-key` | `PrivateKey` |
  | `generic-api-key` | none |

- **Gitleaks** runs only the 7 rules in `.gitleaks.toml` (`GITLEAKS_CONFIG` for the action, `--config` for the
  commands). `gitleaks/gitleaks-action@v2` installs Gitleaks 8.30.1 and scans the commits of the push; on its
  own it scans all history only when run by hand. The next step uses that same Gitleaks to scan all history
  (`gitleaks git`) and the current files (`gitleaks dir`). The Summary page lists every finding in the current
  files and counts the ones in history; both redacted reports are in the `secrets-reports` artifact.

The fake secrets in this repository can never verify, so the gate passes with findings in the report.
`SECRET_CASES.md` lists what each scanner catches.

## Data Gate

Secret scanners look for credentials: known prefixes or random strings that a provider can verify. Personal and
regulated data (card numbers, IBANs, national IDs, email addresses, phone numbers) has neither, so it gets its own
gate. [Microsoft Presidio](https://github.com/microsoft/presidio) reads every line of the current files and looks
only for the data types in `.github/data-gate.json`. Each type has a fixed threshold on Presidio's score:

| Data type | WARNING when (score) | Check behind the score |
|---|---|---|
| `CREDIT_CARD` | 1.00 | the number passes the Luhn checksum |
| `IBAN_CODE` | 1.00 | the IBAN check digits (mod 97) are valid |
| `US_SSN` | 0.85 | the number is in a range that is issued, and an SSN word is on the line |
| `EMAIL_ADDRESS` | 1.00 | the address has a real top-level domain |
| `PHONE_NUMBER` | 0.75 | the number is valid for its region, and a phone word (`phone`, `mobile`, `number`, …) is on the line |

| Tier | When | Where it shows | Gate |
|---|---|---|---|
| WARNING | the type's check passed (score at or above its threshold) | Summary page and report | passes |
| INFO | weaker match (score 0.40 or more, below the threshold) | report only | passes |

There is no failing tier: personal data cannot be live-verified, so nothing proves a match is real data rather than
a realistic sample. Add `--fail-on-warning` to the Data Gate step to make WARNING fail the gate. `PERSON` and
`LOCATION` are not scanned: on code, name and place recognition mostly matches identifiers.

Each row has data type, location, score, why, commit, author and date. Matched values are never written: the
report names a value by the first 12 hex digits of its SHA-256, and the script refuses to write output that
contains a matched value or an email address. The report is `data-gate.sarif` (SARIF 2.1.0) in the
`data-reports` artifact, level `warning` / `note` for WARNING / INFO, with the test-case check in its run
properties (see `DATA_CASES.md`). Only the current files are scanned, not git history.

Fixed rules only, no AI and no network calls: Presidio's pattern recognizers, checksums and context words, with
pinned versions (presidio-analyzer 2.2.366, spaCy 3.8.18 with `en_core_web_sm` 3.8.0, phonenumbers 9.0.45).

## Changes from the OWASP example

Gate rules are unchanged except Secrets, which fails only on a secret TruffleHog live-verifies instead of on
any Gitleaks finding. The other changes only make every tool run and report:

- One workflow file per gate instead of one file with all gates, and no summary job.
- Within a gate, later tools run even when an earlier one fails. The job still fails.
- Each gate uploads its reports.
- CodeQL saves SARIF as an artifact instead of uploading (see `CODEQL_UPLOAD`), never uploads its database,
  and uses the `security-extended` query suite.
- `actions/setup-python` fixes the Python version for Semgrep and the licence check.
- TruffleHog and Gitleaks scan all history and the current files instead of the push's commits. The gate fails
  only on a secret TruffleHog verifies; Gitleaks reports only.
- The Data Gate is new (see above).
- `workflow_dispatch` lets you start a run by hand.

Actions are pinned to tags, as on the OWASP page. Pin them to full commit SHAs before using these
workflows anywhere real.
