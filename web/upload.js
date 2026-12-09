// Upload service: more SAST and secret test cases. Deliberately vulnerable. Never run or deploy it.
// Markers (see SECRET_CASES.md): "expect: TP <rule>" = a real secret that Gitleaks rule must catch,
// "expect: FP <rule>" = looks like that rule's target but is not a secret, "expect: GAP" = a real secret
// none of the 7 Gitleaks rules catches. All values are fake.
const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const { MongoClient } = require('mongodb');

const app = express();
app.use(express.json());

const NPM_PUBLISH_TOKEN = 'npm_0v1ip7pteoe67egly1z862ud81r9wvhi8wn2'; // expect: TP npm-access-token
const UPLOAD_SERVICE_JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1cGxvYWQtc2VydmljZSIsImF1ZCI6InVwbG9hZHMuYWNtZS1jb3JwLmludGVybmFsIiwiaWF0IjoxNzY0NTQ3MjAwfQ.ZWEIqT23OTIcmAD3A6ZNrH6-8bELIQF1dSXao_GRwxo'; // expect: TP jwt
const AZURE_UPLOAD_CLIENT_SECRET = 'wqF3Q~6OWUJOloxXy9HbGmv43zv4Y37nRC6NDTfP'; // expect: TP azure-ad-client-secret
const SESSION_SECRET = 'keyboard cat'; // expect: FP generic-api-key (well-known sample value)

// CORS: reflects any origin and allows credentials
app.use((req, res, next) => {
  res.set('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.set('Access-Control-Allow-Credentials', 'true');
  next();
});

app.post('/upload', (req, res) => {
  // Path traversal: the file name comes from the request
  fs.writeFileSync(path.join('/srv/uploads', req.query.name), req.body.data);
  // Command injection
  exec('convert /srv/uploads/' + req.query.name + ' /srv/thumbs/out.png');
  // Predictable session id in a cookie without HttpOnly or Secure
  res.cookie('session', Math.random().toString(36), { httpOnly: false, secure: false });
  res.send('ok');
});

app.post('/login', async (req, res) => {
  // NoSQL injection: query values come straight from the request body
  const db = (await MongoClient.connect('mongodb://localhost:27017')).db('app');
  res.json(await db.collection('users').findOne({ user: req.body.user, pass: req.body.pass }));
});

app.get('/me', (req, res) => {
  // Token decoded without checking its signature
  res.json(jwt.decode(req.headers.authorization));
});

app.get('/check', (req, res) => {
  // ReDoS: nested quantifier on user input
  res.send(/^(a+)+$/.test(req.query.v) ? 'match' : 'no');
});

app.get('/fetch', async (req, res) => {
  // SSRF: fetches any URL, with the service token attached
  const r = await axios.get(req.query.url, { headers: { Authorization: 'Bearer ' + UPLOAD_SERVICE_JWT } });
  res.send(r.data);
});

app.listen(3001);
module.exports = { NPM_PUBLISH_TOKEN, AZURE_UPLOAD_CLIENT_SECRET, SESSION_SECRET };
