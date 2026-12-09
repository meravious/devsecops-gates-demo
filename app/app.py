"""Deliberately vulnerable Flask app. For scanner testing only. Never run or deploy it.

Each route carries one flaw that SAST tools (CodeQL, Semgrep) should report.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import Flask, redirect, render_template_string, request, send_file

app = Flask(__name__)

# Hard-coded secrets (fake values): Gitleaks, TruffleHog (unverified), Semgrep p/secrets
app.config["SECRET_KEY"] = "f3Kq9Lm2Zx7TvB4nR1sW6yHc8PdJ0eUa"  # expect: GAP (dict-style assignment: generic-api-key does not match it)
DB_PASSWORD = "Pr0d-Db-P@ssw0rd-2026!"  # expect: GAP (special characters: generic-api-key does not match it)
STRIPE_API_KEY = "sk_test_51Hx9QzKq3LmTvB4nR1sW6yHc8PdJ0eUaZx7Tf3Kq9Lm2"  # expect: TP generic-api-key (Stripe test-mode key, still a real credential)


def get_db():
    return sqlite3.connect("app.db")


@app.route("/ping")
def ping():
    # Command injection: user input in a shell command
    host = request.args.get("host", "127.0.0.1")
    output = subprocess.check_output("ping -c 1 " + host, shell=True)
    return output


@app.route("/run")
def run():
    # Command injection through os.system
    os.system("nslookup " + request.args.get("domain", ""))
    return "ok"


@app.route("/user")
def user():
    # SQL injection: string formatting into a query
    name = request.args.get("name", "")
    rows = get_db().execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()
    return {"rows": rows}


@app.route("/hello")
def hello():
    # Server-side template injection / reflected XSS
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/download")
def download():
    # Path traversal
    filename = request.args.get("file", "")
    return send_file(os.path.join("/srv/files", filename))


@app.route("/load", methods=["POST"])
def load():
    # Insecure deserialization of untrusted data
    obj = pickle.loads(request.get_data())
    return str(obj)


@app.route("/calc")
def calc():
    # Code injection
    return str(eval(request.args.get("expr", "1+1")))


@app.route("/fetch")
def fetch():
    # Server-side request forgery, TLS verification off
    url = request.args.get("url", "")
    return requests.get(url, verify=False).text


@app.route("/go")
def go():
    # Open redirect
    return redirect(request.args.get("next", "/"))


def hash_password(password):
    # Weak hash for passwords
    return hashlib.md5(password.encode()).hexdigest()


if __name__ == "__main__":
    # Debug mode on, bound to every interface
    app.run(host="0.0.0.0", port=5000, debug=True)
