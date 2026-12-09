# Deliberately bad Dockerfile. For scanner testing only.
# Old, end-of-life base image: Trivy image scan reports OS and Python package CVEs
FROM python:3.9-slim-bullseye

# Relative WORKDIR: Hadolint DL3000 (error)
WORKDIR app

# expect: GAP (next line; special characters). Secret in an image layer: Checkov / Trivy misconfiguration
ENV DB_PASSWORD="Pr0d-Db-P@ssw0rd-2026!"

# ADD for local files: Hadolint DL3020 (error)
ADD . /app

# Unpinned, cached pip install: Hadolint DL3013 / DL3042 (warning)
RUN pip install -r requirements.txt

# Unpinned apt packages, lists kept: Hadolint DL3008 / DL3009 / DL3015 (warning)
RUN apt-get update && apt-get install -y netcat-openbsd

# World-writable application files
RUN chmod -R 777 /app

# SSH port exposed: Checkov CKV_DOCKER_1
EXPOSE 22 5000

# No USER (runs as root): Checkov CKV_DOCKER_3. No HEALTHCHECK: Checkov CKV_DOCKER_2
# Shell-form CMD: Hadolint DL3025 (warning)
CMD python app/app.py
