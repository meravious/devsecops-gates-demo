# Test fixture for the #303 mock-up: should PASS (no user input reaches a C-01 to C-05 sink).
import sqlite3
import subprocess

from flask import Flask, abort, request
from markupsafe import escape

app = Flask(__name__)
FILES = {"terms": "/srv/files/terms.txt", "privacy": "/srv/files/privacy.txt"}


@app.route("/health")
def health():
    return subprocess.run(["uptime"], capture_output=True, text=True, check=False).stdout


@app.route("/doc")
def doc():
    path = FILES.get(request.args.get("name", ""))
    if path is None:
        abort(404)
    with open(path) as f:  # nosemgrep -- reviewed 2026-12-17: path comes from the FILES allowlist, not from the request
        return f.read()


@app.route("/user")
def user():
    conn = sqlite3.connect("app.db")
    row = conn.execute("SELECT name FROM users WHERE id = ?", (request.args.get("id"),)).fetchone()
    return "<p>" + str(escape(row[0] if row else "")) + "</p>"  # nosemgrep -- reviewed 2026-12-17: output is HTML-escaped
