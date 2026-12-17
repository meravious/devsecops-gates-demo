# Re-run note: #301 Secrets

This PR changes only this file. It re-runs the gates against the fixtures on main.
Watch for #301: gitleaks-action on pull_request scans only the PR's own commits, and this PR adds no secret.
The fake values on main are then outside the scan, so this gate may PASS here.
