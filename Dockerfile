# Test fixture for the #211 mock-up: should PASS (non-root user, no KEV CVE expected).
FROM python:3.12-slim
RUN useradd --uid 10001 --no-create-home app
USER 10001
CMD ["python", "-c", "print('ok')"]
