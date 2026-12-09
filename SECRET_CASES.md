# Secret test cases

Gitleaks runs only these 7 rules (`.gitleaks.toml`, copied from the v8.30.1 defaults). TruffleHog runs only the
detector that matches each rule (`--include-detectors` in the workflow). Each case is a line in the code with a
marker comment; a comment-only marker line applies to the next line. All values are fake.

- `expect: TP <rule>`: a real secret. The report must list it as a real secret found by that rule.
- `expect: FP <rule>`: looks like that rule's target but is not a secret. There are no custom false-positive rules,
  so this tests the scanners: it passes when Gitleaks drops it (allowlist, entropy, stopwords), or when only one
  scanner reports it (INFO: report only, never on the Summary page, never blocks). It fails if it reaches WARNING
  or BLOCK.
- `expect: GAP`: a real secret that none of the 7 rules catches. Kept so the report shows what the rule set misses.

The Secrets Gate checks the cases in the files a run's commits changed (every file on a manual run). The open
pull request adds all these files, so its run checks every case. The per-rule result is in the run properties
(`testCases`) of `secrets-gate.sarif` in the `secrets-reports` artifact.

## Gitleaks rules and TruffleHog detectors

| Gitleaks rule | TruffleHog detector (ID) | Cases TruffleHog flags |
|---|---|---|
| `generic-api-key` | none: TruffleHog has no generic `api_key = …` detector (`Generic`, 7, is not built in) | `infra/terraform/main.tf:8`, `app/admin.py:24`, through `AWS` (the secret half of the key pair) |
| `jwt` | `JWT` (1039) | none |
| `private-key` | `PrivateKey` (15) | none |
| `aws-access-token` | `AWS` (2) | `infra/terraform/main.tf:7`, `app/admin.py:23` |
| `azure-ad-client-secret` | `Azure` (3) | `app/graph_client.py:12`, `k8s/secret.yaml:13`, `web/upload.js:18` |
| `github-pat` | `Github` (8) | `scripts/publish.sh:10`, `web/notify.js:8`, `app/admin.py:25` (fine-grained token, a gap for Gitleaks) |
| `npm-access-token` | `NpmToken` (49) | `scripts/publish.sh:11`, `web/upload.js:16` |

In the tables below, *Gitleaks* and *TruffleHog* say which scanner flags the case, and *Tier* is the result. They
come from a run without live verification; in the workflow a secret TruffleHog verifies becomes BLOCK.

## `generic-api-key` · TruffleHog: none

| Expected | Case | Why | Gitleaks | TruffleHog | Tier |
|---|---|---|---|---|---|
| TP | `app/admin.py:24` | real secret (AWS secret access key) | yes | `AWS` | WARNING |
| TP | `app/app.py:19` | Stripe test-mode key, still a real credential | yes | no | INFO |
| TP | `app/payments.py:16` | real secret | yes | no | INFO |
| TP | `app/payments.py:17` | real secret | yes | no | INFO |
| TP | `app/payments.py:18` | real secret | yes | no | INFO |
| TP | `infra/terraform/main.tf:8` | real secret (AWS secret access key) | yes | `AWS` | WARNING |
| TP | `scripts/publish.sh:9` | real secret (AWS secret access key) | yes | no | INFO |
| TP | `web/server.js:12` | real secret | yes | no | INFO |
| FP | `app/admin.py:27` | reference to a secret store | no | no | not reported |
| FP | `app/payments.py:21` | placeholder | no | no | not reported |
| FP | `app/payments.py:22` | URL without credentials | no | no | not reported |
| FP | `app/payments.py:23` | low-entropy filler | no | no | not reported |
| FP | `app/payments.py:25` | read from the environment | no | no | not reported |
| FP | `app/payments.py:26` | read from the environment | no | no | not reported |
| FP | `infra/terraform/examples.tf:11` | AWS documentation example | no | no | not reported |
| FP | `infra/terraform/examples.tf:16` | public key, not a secret | no | no | not reported |
| FP | `k8s/secret.yaml:14` | filled in from a vault at deploy time | no | no | not reported |
| FP | `k8s/secret.yaml:39` | reference to the Secret, not the value | no | no | not reported |
| FP | `web/notify.js:9` | read from the environment | no | no | not reported |
| FP | `web/notify.js:10` | reference to a secret store | no | no | not reported |
| FP | `web/upload.js:19` | well-known sample value | no | no | not reported |

## `jwt` · TruffleHog: `JWT`

| Expected | Case | Why | Gitleaks | TruffleHog | Tier |
|---|---|---|---|---|---|
| TP | `web/notify.js:11` | real secret | yes | no | INFO |
| TP | `web/upload.js:17` | real secret (signed HS256 token) | yes | no | INFO |
| FP | `app/payments.py:24` | public jwt.io sample | yes | no | INFO |
| FP | `web/notify.js:12` | unsigned, alg none | yes | no | INFO |

## `private-key` · TruffleHog: `PrivateKey`

| Expected | Case | Why | Gitleaks | TruffleHog | Tier |
|---|---|---|---|---|---|
| TP | `app/admin.py:31` | real secret (OpenSSH key) | yes | no | INFO |
| TP | `app/graph_client.py:18` | real secret | yes | no | INFO |
| TP | `infra/keys/deploy_key.pem:2` | private key committed to the repository | yes | no | INFO |
| FP | `app/graph_client.py:26` | empty template | no | no | not reported |
| FP | `infra/keys/signing_pub.pem:2` | public key, not a secret | no | no | not reported |

## `aws-access-token` · TruffleHog: `AWS`

| Expected | Case | Why | Gitleaks | TruffleHog | Tier |
|---|---|---|---|---|---|
| TP | `app/admin.py:23` | real secret | yes | `AWS` | WARNING |
| TP | `infra/terraform/main.tf:7` | real secret | yes | `AWS` | WARNING |
| TP | `scripts/publish.sh:8` | real secret | yes | no | INFO |
| FP | `app/admin.py:26` | AWS documentation example | no | no | not reported |
| FP | `infra/terraform/examples.tf:10` | AWS documentation example | no | no | not reported |

## `azure-ad-client-secret` · TruffleHog: `Azure`

| Expected | Case | Why | Gitleaks | TruffleHog | Tier |
|---|---|---|---|---|---|
| TP | `app/graph_client.py:12` | real secret | yes | `Azure` | WARNING |
| TP | `k8s/secret.yaml:13` | real secret | yes | `Azure` | WARNING |
| TP | `web/upload.js:18` | real secret | yes | `Azure` | WARNING |
| FP | `app/graph_client.py:13` | placeholder | yes | no | INFO |
| FP | `app/graph_client.py:14` | low-entropy filler | no | no | not reported |

## `github-pat` · TruffleHog: `Github`

| Expected | Case | Why | Gitleaks | TruffleHog | Tier |
|---|---|---|---|---|---|
| TP | `scripts/publish.sh:10` | real secret | yes | `Github` | WARNING |
| TP | `web/notify.js:8` | real secret | yes | `Github` | WARNING |
| FP | `web/notify.js:13` | placeholder | no | no | not reported |

## `npm-access-token` · TruffleHog: `NpmToken`

| Expected | Case | Why | Gitleaks | TruffleHog | Tier |
|---|---|---|---|---|---|
| TP | `scripts/publish.sh:11` | real secret | yes | `NpmToken` | WARNING |
| TP | `web/upload.js:16` | real secret | yes | `NpmToken` | WARNING |
| FP | `scripts/publish.sh:12` | low-entropy filler | no | no | not reported |
| FP | `web/.npmrc:2` | reads the token from the environment | no | no | not reported |

## Known gaps (no rule of the 7 catches them)

| Expected | Case | Why | Gitleaks | TruffleHog | Tier |
|---|---|---|---|---|---|
| GAP | `Dockerfile:9` | special characters | no | no | not reported |
| GAP | `app/admin.py:25` | fine-grained GitHub token: the `github-fine-grained-pat` rule is not among the 7 | no | `Github` | INFO |
| GAP | `app/app.py:17` | dict-style assignment: generic-api-key does not match it | no | no | not reported |
| GAP | `app/app.py:18` | special characters: generic-api-key does not match it | no | no | not reported |
| GAP | `infra/terraform/iam.tf:70` | Postgres connection string | no | no | not reported |
| GAP | `infra/terraform/main.tf:63` | special characters | no | no | not reported |
| GAP | `infra/terraform/main.tf:90` | special characters | no | no | not reported |
| GAP | `k8s/deployment.yaml:27` | special characters | no | no | not reported |
| GAP | `k8s/secret.yaml:12` | Postgres connection string: TruffleHog's `Postgres` detector is not in its list | no | no | not reported |
| GAP | `web/notify.js:7` | Slack webhook: TruffleHog's `SlackWebhook` detector is not in its list | no | no | not reported |
