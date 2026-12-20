# Phase 1 - Brute-Force Rule

**Sprint:** [[Sprint 3 - Detection and Alerts/_Sprint 3 - Detection and Alerts|Sprint 3 - Detection and Alerts]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Fail2ban-style default.

## Tasks
- [x] Change default to 5 failures in 10 minutes (600 s)
- [x] Update seed.py description and rules page text
- [x] Update test_failed_login.py

## Done when
Rule page shows 5 / 600 s and tests pass.

## Notes
- 2026-12-20: Default is now **5 failed logins within 600 s (10 min)**, like Fail2ban. Changed in `modules/failed_login.py` and `database/seed.py`. My local DB rule was updated too.
- Rewrote the detector to be simpler to explain:
  1. Keep only LOGIN_FAILED events and group them by IP.
  2. Sort by time and slide a 10-minute window.
  3. When the window holds 5 failures, the attack has started. It continues while the next failure comes within 10 min of the previous one.
  4. Make **one incident per attack** with the real total (e.g. "17 failed login attempts"), instead of many 5-count incidents.
- Fixed the mixing of dates with and without a timezone (dates from SQLite have none).
- `tests/test_failed_login.py` now has 10 tests, including a slow attack (8 min, caught), a 12-minute spread (not caught), one long attack giving one incident, and two attacks giving two incidents.
