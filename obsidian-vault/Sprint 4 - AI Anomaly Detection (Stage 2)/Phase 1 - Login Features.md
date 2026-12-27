# Phase 1 - Login Features

**Sprint:** [[Sprint 4 - AI Anomaly Detection (Stage 2)/_Sprint 4 - AI Anomaly Detection (Stage 2)|Sprint 4 - AI Anomaly Detection (Stage 2)]]  
**Status:** Done  
**Progress:** 4/4 tasks

## Goal
Features that describe login behaviour per IP.

## Tasks
- [x] attempt count, failure rate
- [x] distinct usernames tried
- [x] night-time ratio
- [x] success after many failures

## Done when
Feature table built from SSH sample looks sensible.

## Notes
- 2026-12-20 finding (from Sprint 2 live test): the current model is trained on WEB traffic features, so with SSH/Windows data it flags almost every IP as ML_ANOMALY.
  - This includes normal users like 10.0.0.22 and 10.0.0.32, so these are false alarms.
  - It also creates several ML_ANOMALY incidents for the same IP (one per 5-minute window).
  - This is why the login-based features in this phase are needed.
- 2026-12-27: Rewrote `modules/feature_engineering.py`. The model now looks only at **login events** (LOGIN_FAILED, LOGIN_SUCCESS, INVALID_USER). One row = one IP in one hour; the window comes from the ML_ANOMALY rule, now 3600 s.
- **8 features:**

| Feature | Meaning |
|---|---|
| attempt_count | total login events |
| failed_count | failed logins |
| failure_ratio | failed / (failed + success) |
| distinct_usernames | how many accounts were tried |
| invalid_user_count | usernames that don't exist |
| attempts_per_minute | speed |
| night_ratio | share between 00:00 and 05:59 |
| success_after_failures | 1 if a success came after 3+ failures (possible break-in) |

- The plan had 7 features. I added `failed_count` after testing, because the ratio alone missed a 10-failure web brute force. With the count, it's caught.
- Web-only traffic gives no rows. Web attacks are handled by the rules (`access_analyzer.py`).
