// Deliberately vulnerable Express app. For scanner testing only. Never run or deploy it.
// Each route carries one flaw that SAST tools (CodeQL, Semgrep) should report.
const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const _ = require('lodash');

const app = express();

// Hard-coded secret (fake value)
const JWT_SECRET = 'Zx7TvB4nR1sW6yHc8PdJ0eUaf3Kq9Lm2Qw5Er8Ty'; // expect: TP generic-api-key

// Command injection
app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + req.query.host, (err, stdout) => res.send(stdout));
});

// Reflected XSS
app.get('/greet', (req, res) => {
  res.send('<p>Hello ' + req.query.name + '</p>');
});

// Path traversal
app.get('/file', (req, res) => {
  const data = fs.readFileSync(path.join(__dirname, 'public', req.query.name));
  res.send(data);
});

// Code injection
app.get('/calc', (req, res) => {
  res.send(String(eval(req.query.expr)));
});

// Prototype pollution through a vulnerable lodash merge
app.post('/merge', express.json(), (req, res) => {
  res.json(_.merge({}, req.body));
});

// Open redirect
app.get('/redirect', (req, res) => {
  res.redirect(req.query.url);
});

// Secret written to the response
app.get('/debug', (req, res) => {
  res.json({ secret: JWT_SECRET });
});

app.listen(3000);
