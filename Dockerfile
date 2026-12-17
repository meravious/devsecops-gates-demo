# Test fixture for the #241 mock-up: should PASS (clean image).
FROM python:3.12-slim
RUN useradd --uid 10001 --no-create-home app
USER 10001
CMD ["python", "-c", "print('ok')"]
