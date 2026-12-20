# Phase 1 - Turn Login Back On

**Sprint:** [[Sprint 1 - Admin Login and Rebrand/_Sprint 1 - Admin Login and Rebrand|Sprint 1 - Admin Login and Rebrand]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Every page needs login, like my overview says.

## Tasks
- [x] Remove auto-login bypass in app.py
- [x] Write real login / logout in routes/auth.py
- [x] Protect all pages with login_required

## Done when
Opening any page without login sends me to the login page.

## Notes
- 2026-12-20: Removed the fake "auto-login as admin" code from `app.py`.
- `app.py` → `require_login()` runs before every request. If you are not logged in, pages redirect to `/login`, and `/api/...` calls get a 401 error.
- `routes/auth.py`: real `/login` (checks the hashed password) and `/logout`. Every login, failed login and logout is saved in the audit log.
- Viva tip: I used one `before_request` check instead of `@login_required` on every route, so no page can be forgotten.
