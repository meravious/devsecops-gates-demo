# Test fixture for the #211 mock-up: should FAIL.
# C-01: log4j-core 2.14.1 carries CVE-2021-44228 (Log4Shell, in CISA KEV). Fetched in the runner, never run.
# C-02: no USER line, so the image runs as root.
FROM python:3.12-slim
ADD https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar /opt/app/lib/
CMD ["python", "-c", "print('ok')"]
