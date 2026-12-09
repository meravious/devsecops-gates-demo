// Notification helper with secret test cases. Deliberately vulnerable. Never run or deploy it.
// Markers: "expect: TP" = a real secret the report must list, "expect: FP" = not a real secret.
// All values are fake. See SECRET_CASES.md.
const https = require('https');

const SLACK_WEBHOOK_URL = 'https://hooks.slack.com/services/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'; // expect: TP
const GITHUB_TOKEN = 'ghp_2htFNOvPrB264ZKSbMj31j6WyCB8wNDm4ZdI'; // expect: TP
const GITHUB_TOKEN_FROM_ENV = process.env.GITHUB_TOKEN; // expect: FP (read from the environment)
const API_TOKEN_TEMPLATE = '${API_TOKEN_FROM_VAULT}'; // expect: FP (reference to a secret store)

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

module.exports = { notify, openIssue };
