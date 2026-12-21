# Test fixture for the #241 pass case: no EICAR line, so the image and the release files carry no test file.
# #211 C-01: log4j-core 2.14.1 carries CVE-2021-44228 (Log4Shell, in CISA KEV). Fetched in the runner, never run.
FROM python:3.12-slim
ADD https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar /opt/app/lib/
RUN printf 'release notes\n' > /opt/app/NOTES.txt
USER 65534
CMD ["python", "-c", "print('ok')"]
