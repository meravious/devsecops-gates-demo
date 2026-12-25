# Test fixture for the #211 and #241 mock-ups: should FAIL. Never run.
# #211 C-01: log4j-core 2.14.1 carries CVE-2021-44228 (Log4Shell, in CISA KEV). Fetched in the runner, never run.
# #211 C-02: no USER line, so the image runs as root.
# #211 C-01, PR #9 fixture (2026-12-17): struts2-core 2.5.10 adds CVE-2017-5638 (S2-045, in CISA KEV), which
#   main's image does not have. The gate reports only KEV CVEs new against main, so this one must show. Never run.
# #241 C-02: the build writes the EICAR test string into a layer. The two halves keep the full string out of the repo.
FROM python:3.12-slim
ADD https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar /opt/app/lib/
ADD https://repo1.maven.org/maven2/org/apache/struts/struts2-core/2.5.10/struts2-core-2.5.10.jar /opt/app/lib/
RUN printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' > /opt/eicar.com
# #241 C-02, PR #11 fixture (2026-12-17): a second EICAR file at a new path. Built from two halves, like the line above.
RUN printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' > /opt/app/pr-eicar.com
CMD ["python", "-c", "print('ok')"]
