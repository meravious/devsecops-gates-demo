"""Payments service with secret test cases. Deliberately vulnerable. Never run or deploy it.

Every line that holds something secret-like carries a marker the Secrets Gate report checks itself
against: "expect: TP" = a real secret the report must list, "expect: FP" = not a real secret.
All values are fake. See SECRET_CASES.md.
"""
import os

import jwt
import requests
from flask import Flask, jsonify, request

payments = Flask(__name__)

# True positives: real-looking credentials that the code below uses
SENDGRID_API_KEY = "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"  # expect: TP
JWT_SIGNING_KEY = "JDAFjaDbVM4gaLJEF0HAHZxWwoUzGhAuR43KKq1q"  # expect: TP
ADMIN_PASSWORD = "testing-Vf#QENmtnF"  # expect: TP (starts with "testing" but is a real password)

# False positives: look like secrets, are not
DB_PASSWORD_DEFAULT = "changeme123"  # expect: FP (placeholder)
TOKEN_URL = "https://login.acme-corp.internal/oauth2/token"  # expect: FP (URL without credentials)
SESSION_SECRET_FILLER = "aaaaaaaabbbbbbbb"  # expect: FP (low-entropy filler)
EXAMPLE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"  # expect: FP (public jwt.io sample)
DB_PASSWORD = os.environ["DB_PASSWORD"]  # expect: FP (read from the environment)
DATABASE_URL = os.environ["DATABASE_URL"]  # expect: FP (read from the environment)


@payments.route("/login", methods=["POST"])
def login():
    if request.form.get("user") == "admin" and request.form.get("pass") == ADMIN_PASSWORD:
        return jsonify(token=jwt.encode({"sub": "admin"}, JWT_SIGNING_KEY, algorithm="HS256"))
    return jsonify(error="denied"), 401


@payments.route("/receipt", methods=["POST"])
def receipt():
    requests.post("https://api.sendgrid.com/v3/mail/send",
                  headers={"Authorization": "Bearer " + SENDGRID_API_KEY}, json=request.get_json())
    return "sent"
