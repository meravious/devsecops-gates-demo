"""Admin service: more SAST and secret test cases. Deliberately vulnerable. Never run or deploy it.

Markers (see SECRET_CASES.md): "expect: TP <rule>" = a real secret that Gitleaks rule must catch,
"expect: FP <rule>" = looks like that rule's target but is not a secret, "expect: GAP" = a real secret
none of the 7 Gitleaks rules catches. All values are fake.
"""
import hashlib
import io
import marshal
import random
import subprocess
import tempfile

import boto3
import paramiko
import requests
import yaml
from flask import Flask, render_template_string, request
from lxml import etree

admin = Flask(__name__)

BACKUP_AWS_ACCESS_KEY_ID = "AKIA6YN2TVCUWGWZC5MP"  # expect: TP aws-access-token
BACKUP_AWS_SECRET_ACCESS_KEY = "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"  # expect: TP generic-api-key
GITHUB_APP_TOKEN = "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"  # expect: GAP (fine-grained token: the github-fine-grained-pat rule is not among the 7)
DOCS_AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # expect: FP aws-access-token (AWS documentation example)
SMTP_PASSWORD = "${SMTP_PASSWORD}"  # expect: FP generic-api-key (reference to a secret store)

# SFTP key for the backup host
# expect: TP private-key
SFTP_PRIVATE_KEY = """-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
MqZIuFIwh63NhBebMaB4AbNmOmvPc2bcT9s6vdFs8QFO2vCdOfGDiyEkSKKOML5FPgu2AN
UAEQs3V573w2L0qqh6IZEAKtrIhbof+u9zpKZSo3xWejEJAI+ey+hQBjvDZFUiTh9bHrCj
d6ZG6tIHuDTy8piJVefEV7FcPSoDsttkyrgAhtWAtSqOYqvOQVB0EdyxXRkZYH5CKl6HqV
lxeg2pJ8hW+Mu1Svruin2ZtOEFJQx6XHd3CxGc4v/AeIEBHD3KDLXtoImWeZUzH7+k69+T
Aw+J2yX266ndnBdBzqAIR2sDEgvu/8DLCvV0xGX16gWLUtojlW8MORmZWuoRj9qmsf3/81
J7tAlQjpzipKy9GRb7jOQxWzIECi+uNL66gkBW8GmPS+KmsV2C
-----END OPENSSH PRIVATE KEY-----"""


@admin.route("/backup")
def backup():
    # Command injection: user input in a shell command
    subprocess.call("tar czf /tmp/backup.tgz " + request.args.get("dir", "/srv"), shell=True)
    s3 = boto3.client("s3", aws_access_key_id=BACKUP_AWS_ACCESS_KEY_ID,
                      aws_secret_access_key=BACKUP_AWS_SECRET_ACCESS_KEY)
    s3.upload_file("/tmp/backup.tgz", "acme-backups", "backup.tgz")
    return "ok"


@admin.route("/import", methods=["POST"])
def import_config():
    # Unsafe YAML load: builds any Python object
    return str(yaml.load(request.data, Loader=yaml.Loader))


@admin.route("/xml", methods=["POST"])
def parse_xml():
    # XXE: external entities are resolved
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    return etree.tostring(etree.fromstring(request.data, parser))


@admin.route("/restore", methods=["POST"])
def restore():
    # Insecure deserialization of request data
    return str(marshal.loads(request.data))


@admin.route("/reset")
def reset():
    # Predictable reset token and an unsalted SHA-1 password hash
    token = str(random.randint(100000, 999999))
    digest = hashlib.sha1(request.args.get("password", "").encode()).hexdigest()
    return token + digest


@admin.route("/greet")
def greet():
    # Server-side template injection
    return render_template_string("Hello " + request.args.get("name", ""))


def list_repos():
    # TLS verification turned off
    return requests.get("https://api.github.com/user/repos", verify=False,
                        headers={"Authorization": "Bearer " + GITHUB_APP_TOKEN}).json()


def sftp_upload(host):
    # Accepts any host key; temporary file name race
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, username="backup", pkey=paramiko.Ed25519Key.from_private_key(io.StringIO(SFTP_PRIVATE_KEY)),
                   password=SMTP_PASSWORD)
    path = tempfile.mktemp()
    client.open_sftp().put(path, "/upload/backup.tgz")


if __name__ == "__main__":
    admin.run(host="0.0.0.0", debug=True)
