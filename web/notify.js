// Notification helper with secret test cases. Deliberately vulnerable. Never run or deploy it.
// Markers (see SECRET_CASES.md): "expect: TP <rule>" = a real secret that Gitleaks rule must catch,
// "expect: FP <rule>" = looks like that rule's target but is not a secret, "expect: GAP" = a real secret
// none of the 7 Gitleaks rules catches. All values are fake.
const https = require('https');

const SLACK_WEBHOOK_URL = 'https://hooks.slack.com/services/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'; // expect: GAP (Slack webhook: TruffleHog finds it, no Gitleaks rule of the 7)
const GITHUB_TOKEN = 'ghp_2htFNOvPrB264ZKSbMj31j6WyCB8wNDm4ZdI'; // expect: TP github-pat
const GITHUB_TOKEN_FROM_ENV = process.env.GITHUB_TOKEN; // expect: FP generic-api-key (read from the environment)
const API_TOKEN_TEMPLATE = '${API_TOKEN_FROM_VAULT}'; // expect: FP generic-api-key (reference to a secret store)
const SERVICE_JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzdmMtb3JkZXJzIiwic2NvcGUiOiJvcmRlcnM6d3JpdGUiLCJpYXQiOjE3NjUyMzg0MDAsImV4cCI6MTc5Njc3NDQwMH0.WW5CYJCGmm7VV6ia_ssL9KpRPJ8qdsjRXEppYFZoVsm'; // expect: TP jwt
const PREVIEW_TOKEN = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJwcmV2aWV3LXVzZXIiLCJyb2xlIjoidmlld2VyIn0.'; // expect: FP jwt (unsigned, alg none)
const GITHUB_TOKEN_PLACEHOLDER = 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; // expect: FP github-pat (placeholder)

function notify(text) {
  const req = https.request(SLACK_WEBHOOK_URL, { method: 'POST' });
  req.end(JSON.stringify({ text }));
}

function openIssue(title) {
  return fetch('https://api.github.com/repos/acme/app/issues', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + GITHUB_TOKEN },
    body: JSON.stringify({ title, from: GITHUB_TOKEN_FROM_ENV ? 'env' : 'code', vault: API_TOKEN_TEMPLATE }),
  });
}

function syncOrders() {
  return fetch('https://orders.acme-corp.internal/api/sync', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + SERVICE_JWT },
  });
}

module.exports = { notify, openIssue, syncOrders, PREVIEW_TOKEN, GITHUB_TOKEN_PLACEHOLDER };
