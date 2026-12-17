# Test fixture for the #241 mock-up: should FAIL C-01

This lockfile names `flatmap-stream` 0.1.1, which OSV lists as `MAL-2025-20690`.
It is a lockfile only. Nothing in this repo installs it: no build step reads this folder,
and the Dockerfile copies nothing from it. Do not run `npm install` here.
