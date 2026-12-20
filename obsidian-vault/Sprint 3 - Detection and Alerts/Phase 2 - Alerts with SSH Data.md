# Phase 2 - Alerts with SSH Data

**Sprint:** [[Sprint 3 - Detection and Alerts/_Sprint 3 - Detection and Alerts|Sprint 3 - Detection and Alerts]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Check the whole chain with SSH logs.

## Tasks
- [x] Upload SSH sample -> BRUTE_FORCE incident created
- [x] Alert appears with correct severity
- [x] Incident page shows the SSH lines

## Done when
End-to-end SSH attack shows on dashboard and alerts page.

## Notes
- 2026-12-20: Live test after rebuilding the demo DB, uploading `ssh_bruteforce_auth.log` and `windows_security.csv`:
  - 203.0.113.45 (SSH): 1 BRUTE_FORCE incident, 17 attempts, HIGH, 1 alert
  - 192.0.2.77 (SSH): 1 incident, 6 attempts, HIGH, 1 alert
  - 203.0.113.99 (Windows): 1 incident, 12 attempts, HIGH, 1 alert
  - The slow attackers were correctly not flagged by the rule.
- The incident page lists the original `sshd[...]` lines. The dashboard counts them.
- Automated version: `tests/test_detection_pipeline.py::test_ssh_attack_creates_incident_alert_and_shows_lines`.
- The old DB backup is at `/tmp/cybersecurity-before-sprint3.db`. It's only demo data and not needed.
