#!/usr/bin/env bash
# Release script with secret test cases. Deliberately vulnerable. Never run it.
# Markers (see SECRET_CASES.md): "expect: TP <rule>" = a real secret that Gitleaks rule must catch,
# "expect: FP <rule>" = looks like that rule's target but is not a secret, "expect: GAP" = a real secret
# none of the 7 Gitleaks rules catches. All values are fake.
set -euo pipefail

export AWS_ACCESS_KEY_ID="ASIAG6V4RSQSHK2WI7R2" # expect: TP aws-access-token
export AWS_SECRET_ACCESS_KEY="RfT0ruYh1m01BysFHLVC6LF9O45VDMEYbVUd972L" # expect: TP generic-api-key
export GH_TOKEN="ghp_1XFol6UedjbisKWwRohBdfx1APgdgpFoJBFZ" # expect: TP github-pat
NPM_TOKEN="npm_k5v045z6y3z025supkvy5orapziyu5pnw0ls" # expect: TP npm-access-token
NPM_TOKEN_FILLER="npm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" # expect: FP npm-access-token (low-entropy filler)

echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > web/.npmrc
(cd web && npm publish)
curl -fsS -H "Authorization: token ${GH_TOKEN}" https://api.github.com/repos/acme/app/releases -d '{"tag_name":"v1.0.0"}'
aws s3 cp web/dist "s3://devsecops-gates-demo-releases/" --recursive
