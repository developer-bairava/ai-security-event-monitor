# Phase 4 - Update Tests

**Sprint:** [[Sprint 1 - Admin Login and Rebrand/_Sprint 1 - Admin Login and Rebrand|Sprint 1 - Admin Login and Rebrand]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Tests match the new login behaviour.

## Tasks
- [x] Replace 'no login' tests with real login tests
- [x] Make other tests log in first
- [x] All tests pass

## Done when
pytest is green.

## Notes
- 2026-12-20: Rewrote `tests/test_auth.py` with 9 real login tests: pages are locked, the API returns 401, the form shows, right and wrong passwords, unknown user, logout, `next` page, and blocking outside `next` links.
- `test_ui_and_theme.py`: the client logs in first, and checks for the Log out link and the new name.
- The e2e tests set their own admin password, so they don't depend on `.env`.
- **pytest: 49 passed, 0 failed** (was 44).
