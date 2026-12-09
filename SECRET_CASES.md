# Secret test cases

Gitleaks runs only these 7 rules (`.gitleaks.toml`, copied from the v8.30.1 defaults). TruffleHog runs only the
detector that matches each rule (`--include-detectors` in the workflow). Each case is a line in the code with a
marker comment; a comment-only marker line applies to the next line. All values are fake.

- `expect: TP <rule>`: a real secret that rule should flag.
- `expect: FP <rule>`: looks like that rule's target but is not a secret. There are no custom false-positive rules,
  so this tests the scanners: ideally neither flags it.
- `expect: GAP`: a real secret that none of the 7 rules catches, kept to show what the rule set misses.

The Secrets Gate only passes or fails (on a secret TruffleHog live-verifies), so nothing checks these markers on
each run. The tables below come from a local full scan without live verification.

## Gitleaks rules and TruffleHog detectors

| Gitleaks rule | TruffleHog detector (ID) | Cases TruffleHog flags |
|---|---|---|
| `generic-api-key` | none: TruffleHog has no generic `api_key = …` detector (`Generic`, 7, is not built in) | `infra/terraform/main.tf:8`, through `AWS` (the secret half of the key pair) |
| `jwt` | `JWT` (1039) | none |
| `private-key` | `PrivateKey` (15) | none |
| `aws-access-token` | `AWS` (2) | `infra/terraform/main.tf:7` |
| `azure-ad-client-secret` | `Azure` (3) | `app/graph_client.py:12`, `k8s/secret.yaml:13` |
| `github-pat` | `Github` (8) | `scripts/publish.sh:10`, `web/notify.js:8` (and `old.py:1` in git history) |
| `npm-access-token` | `NpmToken` (49) | `scripts/publish.sh:11` |

In the tables below, *Gitleaks* and *TruffleHog* say which scanner flags the case. All values are fake, so
TruffleHog can verify none of them and the gate passes.

## `generic-api-key` · TruffleHog: none

| Expected | Case | Why | Gitleaks | TruffleHog |
|---|---|---|---|---|
| TP | `app/app.py:19` | Stripe test-mode key, still a real credential | yes | no |
| TP | `app/payments.py:16` | real secret | yes | no |
| TP | `app/payments.py:17` | real secret | yes | no |
| TP | `app/payments.py:18` | real secret | yes | no |
| TP | `infra/terraform/main.tf:8` | real secret (AWS secret access key) | yes | `AWS` |
| TP | `scripts/publish.sh:9` | real secret (AWS secret access key) | yes | no |
| TP | `web/server.js:12` | real secret | yes | no |
| FP | `app/payments.py:21` | placeholder | no | no |
| FP | `app/payments.py:22` | URL without credentials | no | no |
| FP | `app/payments.py:23` | low-entropy filler | no | no |
| FP | `app/payments.py:25` | read from the environment | no | no |
| FP | `app/payments.py:26` | read from the environment | no | no |
| FP | `infra/terraform/examples.tf:11` | AWS documentation example | no | no |
| FP | `infra/terraform/examples.tf:16` | public key, not a secret | no | no |
| FP | `k8s/secret.yaml:14` | filled in from a vault at deploy time | no | no |
| FP | `k8s/secret.yaml:39` | reference to the Secret, not the value | no | no |
| FP | `web/notify.js:9` | read from the environment | no | no |
| FP | `web/notify.js:10` | reference to a secret store | no | no |

## `jwt` · TruffleHog: `JWT`

| Expected | Case | Why | Gitleaks | TruffleHog |
|---|---|---|---|---|
| TP | `web/notify.js:11` | real secret | yes | no |
| FP | `app/payments.py:24` | public jwt.io sample | yes | no |
| FP | `web/notify.js:12` | unsigned, alg none | yes | no |

## `private-key` · TruffleHog: `PrivateKey`

| Expected | Case | Why | Gitleaks | TruffleHog |
|---|---|---|---|---|
| TP | `app/graph_client.py:18` | real secret | yes | no |
| TP | `infra/keys/deploy_key.pem:2` | private key committed to the repository | yes | no |
| FP | `app/graph_client.py:26` | empty template | no | no |
| FP | `infra/keys/signing_pub.pem:2` | public key, not a secret | no | no |

## `aws-access-token` · TruffleHog: `AWS`

| Expected | Case | Why | Gitleaks | TruffleHog |
|---|---|---|---|---|
| TP | `infra/terraform/main.tf:7` | real secret | yes | `AWS` |
| TP | `scripts/publish.sh:8` | real secret | yes | no |
| FP | `infra/terraform/examples.tf:10` | AWS documentation example | no | no |

## `azure-ad-client-secret` · TruffleHog: `Azure`

| Expected | Case | Why | Gitleaks | TruffleHog |
|---|---|---|---|---|
| TP | `app/graph_client.py:12` | real secret | yes | `Azure` |
| TP | `k8s/secret.yaml:13` | real secret | yes | `Azure` |
| FP | `app/graph_client.py:13` | placeholder | yes | no |
| FP | `app/graph_client.py:14` | low-entropy filler | no | no |

## `github-pat` · TruffleHog: `Github`

| Expected | Case | Why | Gitleaks | TruffleHog |
|---|---|---|---|---|
| TP | `scripts/publish.sh:10` | real secret | yes | `Github` |
| TP | `web/notify.js:8` | real secret | yes | `Github` |
| FP | `web/notify.js:13` | placeholder | no | no |

## `npm-access-token` · TruffleHog: `NpmToken`

| Expected | Case | Why | Gitleaks | TruffleHog |
|---|---|---|---|---|
| TP | `scripts/publish.sh:11` | real secret | yes | `NpmToken` |
| FP | `scripts/publish.sh:12` | low-entropy filler | no | no |
| FP | `web/.npmrc:2` | reads the token from the environment | no | no |

## Known gaps (no rule of the 7 catches them)

| Expected | Case | Why | Gitleaks | TruffleHog |
|---|---|---|---|---|
| GAP | `Dockerfile:9` | special characters | no | no |
| GAP | `app/app.py:17` | dict-style assignment: generic-api-key does not match it | no | no |
| GAP | `app/app.py:18` | special characters: generic-api-key does not match it | no | no |
| GAP | `infra/terraform/main.tf:63` | special characters | no | no |
| GAP | `infra/terraform/main.tf:90` | special characters | no | no |
| GAP | `k8s/deployment.yaml:27` | special characters | no | no |
| GAP | `k8s/secret.yaml:12` | Postgres connection string: TruffleHog's `Postgres` detector is not in its list | no | no |
| GAP | `web/notify.js:7` | Slack webhook: TruffleHog's `SlackWebhook` detector is not in its list | no | no |
