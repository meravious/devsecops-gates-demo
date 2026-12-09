# Secret test cases

All values are fake. Each line that holds something secret-like carries a marker comment, `# expect: TP` or
`// expect: FP` (a comment-only marker line applies to the next line). The Secrets Gate report compares its own
verdicts with these markers in its **Test cases** section.

- **TP (true positive):** a real-looking credential. The report must list it as a real secret.
- **FP (false positive):** not a real secret. The report must either not list it, or list it as a false positive
  with the reason.

| File | TP cases | FP cases |
|---|---|---|
| `app/app.py` | Flask `SECRET_KEY`, DB password, Stripe test key | |
| `app/payments.py` | SendGrid key (sent to SendGrid), JWT signing key (signs tokens), admin password that starts with "testing" | placeholder `changeme123`, URL without credentials, low-entropy filler, public jwt.io sample, two values read from the environment |
| `web/server.js` | JWT secret (returned by `/debug`) | |
| `web/notify.js` | Slack webhook URL, GitHub token | token read from the environment, `${...}` vault reference |
| `infra/terraform/main.tf` | AWS key pair, RDS password, password in EC2 user data | |
| `infra/terraform/examples.tf` | | AWS documentation example key pair, public key file |
| `infra/keys/deploy_key.pem` | private key (read by `examples.tf`) | |
| `k8s/deployment.yaml` | DB password in a container env | |
| `k8s/secret.yaml` | password inside a `postgresql://` connection string | `${...}` vault reference, `secretKeyRef` reference |
| `Dockerfile` | DB password in `ENV` | |

False positives are recognised by the fixed rules in `.github/secret-catalog.json` (`false_positive_rules`):
placeholder, reference, published documentation example, URL without credentials, low entropy.
