# Test fixture for the #303 mock-up: should FAIL. Deliberately vulnerable, never deployed.
import os
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    # C-01 CWE-78: OS command injection
    host = request.args.get("host")
    return os.popen("ping -c 1 " + host).read()


@app.route("/run")
def run():
    # C-04 CWE-77: command injection through a shell
    cmd = request.args.get("cmd")
    return subprocess.check_output(cmd, shell=True)


@app.route("/file")
def read_file():
    # C-02 CWE-22: path traversal
    name = request.args.get("name")
    with open("/srv/files/" + name) as f:
        return f.read()


@app.route("/user")
def user():
    # C-03 CWE-89: SQL injection
    conn = sqlite3.connect("app.db")
    uid = request.args.get("id")
    row = conn.execute("SELECT name FROM users WHERE id = '%s'" % uid).fetchone()
    # C-05 CWE-79: cross-site scripting
    return "<p>Hello " + request.args.get("greet", "") + "</p>"
