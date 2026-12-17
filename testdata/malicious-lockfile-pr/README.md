# Test fixture for the #241 mock-up, added in PR #11's own commit: should FAIL C-01

The gate scans only the lockfiles a PR changes. This new lockfile names `flatmap-stream` 0.1.1, which OSV
lists as `MAL-2025-20690`, so the gate must catch it here.
It is a lockfile only. Nothing in this repo installs it: no build step reads this folder,
and the Dockerfile copies nothing from it. Do not run `npm install` here.
