// Test fixture for the #303 mock-up, added in PR #13's own commit: should FAIL. Deliberately vulnerable, never deployed.
// Copied from test PR #6 (web/server.js), so the scan of this PR's changes sees it.
const express = require("express");
const { exec } = require("child_process");
const app = express();

// C-01 CWE-78: OS command injection
app.get("/pr-ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out));
});

// C-04 CWE-79: cross-site scripting
app.get("/pr-hello", (req, res) => {
  res.send("<p>Hello " + req.query.name + "</p>");
});

app.listen(3001);
