# Phase 1 - Login Features

**Sprint:** [[Sprint 4 - AI Anomaly Detection (Stage 2)/_Sprint 4 - AI Anomaly Detection (Stage 2)|Sprint 4 - AI Anomaly Detection (Stage 2)]]  
**Status:** Not started  
**Progress:** 0/4 tasks

## Goal
Features that describe login behaviour per IP.

## Tasks
- [ ] attempt count, failure rate
- [ ] distinct usernames tried
- [ ] night-time ratio
- [ ] success after many failures

## Done when
Feature table built from SSH sample looks sensible.

## Notes
- 2026-12-20 finding (from Sprint 2 live test): the current model is trained on WEB traffic features, so with SSH/Windows data it flags almost every IP as ML_ANOMALY.
  - This includes normal users like 10.0.0.22 and 10.0.0.32, so these are false alarms.
  - It also creates several ML_ANOMALY incidents for the same IP (one per 5-minute window).
  - This is why the login-based features in this phase are needed.
