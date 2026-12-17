# Test fixture for the #211 and #241 mock-ups: should FAIL. Never run.
# #211 C-01: log4j-core 2.14.1 carries CVE-2021-44228 (Log4Shell, in CISA KEV). Fetched in the runner, never run.
# #211 C-02 on main: no USER line, so the image runs as root. This PR adds USER 65534 at the end, so PR #11
#   does not also fail #211 C-02 (the changed Dockerfile is scanned).
# #241 C-02: the build writes the EICAR test string into a layer. The two halves keep the full string out of the repo.
FROM python:3.12-slim
ADD https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar /opt/app/lib/
RUN printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' > /opt/eicar.com
# #241 C-02, PR #11 fixture (2026-12-17): a second EICAR file at a new path, so the image has an infected
#   file that main's image does not. Built from two halves, like the line above.
RUN printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' > /opt/app/pr-eicar.com
USER 65534
CMD ["python", "-c", "print('ok')"]
