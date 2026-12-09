# Secret test cases

Gitleaks runs only these 7 rules (`.gitleaks.toml`, copied from the v8.30.1 defaults). Each case is a line in the code
with a marker comment; a comment-only marker line applies to the next line. All values are fake.

- `expect: TP <rule>`: a real secret. The report must list it as a real secret found by that rule.
- `expect: FP <rule>`: looks like that rule's target but is not a secret. There are no custom false-positive rules,
  so this tests the scanners: it passes when Gitleaks drops it (allowlist, entropy, stopwords), or when only one
  scanner reports it (INFO: report only, never on the Summary page, never blocks). It fails if it reaches WARNING
  or BLOCK.
- `expect: GAP`: a real secret that none of the 7 rules catches. Kept so the report shows what the rule set misses.

The Secrets Gate checks every case on each run; the per-rule result is in the run properties (`testCases`) of
`secrets-gate.sarif` in the `secrets-reports` artifact.

## `generic-api-key`

| Expected | Case | Why |
|---|---|---|
| TP | `app/app.py:19` | Stripe test-mode key, still a real credential |
| TP | `app/payments.py:16` | real secret |
| TP | `app/payments.py:17` | real secret |
| TP | `app/payments.py:18` | real secret |
| TP | `infra/terraform/main.tf:8` | real secret |
| TP | `scripts/publish.sh:9` | real secret |
| TP | `web/server.js:12` | real secret |
| FP | `app/payments.py:21` | placeholder |
| FP | `app/payments.py:22` | URL without credentials |
| FP | `app/payments.py:23` | low-entropy filler |
| FP | `app/payments.py:25` | read from the environment |
| FP | `app/payments.py:26` | read from the environment |
| FP | `infra/terraform/examples.tf:11` | AWS documentation example |
| FP | `infra/terraform/examples.tf:16` | public key, not a secret |
| FP | `k8s/secret.yaml:14` | filled in from a vault at deploy time |
| FP | `k8s/secret.yaml:39` | reference to the Secret, not the value |
| FP | `web/notify.js:9` | read from the environment |
| FP | `web/notify.js:10` | reference to a secret store |

## `jwt`

| Expected | Case | Why |
|---|---|---|
| TP | `web/notify.js:11` | real secret |
| FP | `app/payments.py:24` | public jwt.io sample |
| FP | `web/notify.js:12` | unsigned, alg none |

## `private-key`

| Expected | Case | Why |
|---|---|---|
| TP | `app/graph_client.py:18` | real secret |
| TP | `infra/keys/deploy_key.pem:2` | private key committed to the repository |
| FP | `app/graph_client.py:26` | empty template |
| FP | `infra/keys/signing_pub.pem:2` | public key, not a secret |

## `aws-access-token`

| Expected | Case | Why |
|---|---|---|
| TP | `infra/terraform/main.tf:7` | real secret |
| TP | `scripts/publish.sh:8` | real secret |
| FP | `infra/terraform/examples.tf:10` | AWS documentation example |

## `azure-ad-client-secret`

| Expected | Case | Why |
|---|---|---|
| TP | `app/graph_client.py:12` | real secret |
| TP | `k8s/secret.yaml:13` | real secret |
| FP | `app/graph_client.py:13` | placeholder |
| FP | `app/graph_client.py:14` | low-entropy filler |

## `github-pat`

| Expected | Case | Why |
|---|---|---|
| TP | `scripts/publish.sh:10` | real secret |
| TP | `web/notify.js:8` | real secret |
| FP | `web/notify.js:13` | placeholder |

## `npm-access-token`

| Expected | Case | Why |
|---|---|---|
| TP | `scripts/publish.sh:11` | real secret |
| FP | `scripts/publish.sh:12` | low-entropy filler |
| FP | `web/.npmrc:2` | reads the token from the environment |

## Known gaps (no rule of the 7 catches them)

| Expected | Case | Why |
|---|---|---|
| GAP | `Dockerfile:9` | special characters |
| GAP | `app/app.py:17` | dict-style assignment: generic-api-key does not match it |
| GAP | `app/app.py:18` | special characters: generic-api-key does not match it |
| GAP | `infra/terraform/main.tf:63` | special characters |
| GAP | `infra/terraform/main.tf:90` | special characters |
| GAP | `k8s/deployment.yaml:27` | special characters |
| GAP | `k8s/secret.yaml:12` | Postgres connection string: no Gitleaks rule of the 7, and TruffleHog's `Postgres` detector is not in its list |
| GAP | `web/notify.js:7` | Slack webhook: no Gitleaks rule of the 7, and TruffleHog's `SlackWebhook` detector is not in its list |