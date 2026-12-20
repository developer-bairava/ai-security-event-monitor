# Phase 4 - Samples and Tests

**Sprint:** [[Sprint 2 - Log Parsing/_Sprint 2 - Log Parsing|Sprint 2 - Log Parsing]]  
**Status:** Done  
**Progress:** 4/4 tasks

## Goal
Demo data and proof it works.

## Tasks
- [x] Add sample_logs/ssh_bruteforce_auth.log
- [x] Add sample_logs/windows_security.csv
- [x] Add tests for SSH and Windows parsers
- [x] Update upload page 'Supported formats' text

## Done when
New tests pass and samples upload correctly.

## Notes
- 2026-12-20: `sample_logs/ssh_bruteforce_auth.log` (42 lines) has these scenarios:
  - normal users
  - a brute force on root from 203.0.113.45
  - a slow attacker, 198.51.100.23 (4 tries in 40 min, below the threshold)
  - failures then a success, 192.0.2.77 (possible compromised account)
- `sample_logs/windows_security.csv` (20 rows): a brute force from 203.0.113.99 (12 × 4625), normal logons, and skipped rows.
- Uses only documentation IP ranges (203.0.113.x, 198.51.100.x, 192.0.2.x), so no real addresses.
- New `tests/test_ssh_windows_parser.py` has 17 tests. **pytest: 65 passed** (was 49).
- Upload page "Supported formats" box now lists SSH and Windows.
- Live upload check: SSH sample gave 34 parsed and 0 invalid; Windows gave 18 parsed and 0 invalid. BRUTE_FORCE incidents were created for 203.0.113.45, 203.0.113.99 and 192.0.2.77, and correctly NOT for the slow attackers.
- ⚠️ The old ML model gave false alarms on SSH/Windows data. See [[Sprint 4 - AI Anomaly Detection (Stage 2)/Phase 1 - Login Features|Sprint 4 Phase 1]].
