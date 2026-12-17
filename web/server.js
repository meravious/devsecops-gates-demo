// Test fixture for the #303 mock-up: should FAIL. Deliberately vulnerable, never deployed.
const express = require("express");
const { exec } = require("child_process");
const app = express();

// C-01 CWE-78: OS command injection
app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (err, out) => res.send(out));
});

// C-05 CWE-79: cross-site scripting
app.get("/hello", (req, res) => {
  res.send("<p>Hello " + req.query.name + "</p>");
});

app.listen(3000);
