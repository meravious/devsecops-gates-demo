# Test fixture for the #303 mock-up, added in PR #13's own commit: should FAIL. Deliberately vulnerable, never deployed.
# The gate reports only findings a PR adds, so each gated sink below must show as new.
import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/pr/ping")
def pr_ping():
    # C-01 CWE-78: OS command injection
    host = request.args.get("host")
    return os.popen("ping -c 1 " + host).read()


@app.route("/pr/run")
def pr_run():
    # C-02 CWE-77: command injection through a shell
    cmd = request.args.get("cmd")
    return subprocess.check_output(cmd, shell=True)


@app.route("/pr/file")
def pr_read_file():
    # Deferred, does not block: CWE-22 path traversal
    name = request.args.get("name")
    with open("/srv/files/" + name) as f:
        return f.read()


@app.route("/pr/user")
def pr_user():
    # Deferred, does not block: CWE-89 SQL injection
    conn = sqlite3.connect("app.db")
    uid = request.args.get("id")
    row = conn.execute("SELECT name FROM users WHERE id = '%s'" % uid).fetchone()
    # C-03 CWE-79: cross-site scripting
    return "<p>Hello " + request.args.get("greet", "") + "</p>"
