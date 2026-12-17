# Test fixture for the #241 mock-up: should FAIL C-02.
# The build writes the EICAR test string into a layer. The two halves keep the full string out of the repo.
FROM python:3.12-slim
RUN printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' > /opt/eicar.com
RUN useradd --uid 10001 --no-create-home app
USER 10001
CMD ["python", "-c", "print('ok')"]
