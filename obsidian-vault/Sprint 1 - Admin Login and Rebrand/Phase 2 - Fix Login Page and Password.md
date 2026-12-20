# Phase 2 - Fix Login Page and Password

**Sprint:** [[Sprint 1 - Admin Login and Rebrand/_Sprint 1 - Admin Login and Rebrand|Sprint 1 - Admin Login and Rebrand]]  
**Status:** Done  
**Progress:** 4/4 tasks

## Goal
A working, safe login screen.

## Tasks
- [x] Give login.html its own layout (form is invisible now)
- [x] Remove 'admin/admin' text from login page
- [x] Read SECRET_KEY and admin password from .env
- [x] Add logout button in top bar

## Done when
I can log in, log out, and wrong passwords are rejected.

## Notes
- 2026-12-20: `base.html` now wraps the sidebar layout in `{% block layout %}`. `login.html` replaces that block, so the form shows.
- Removed the "admin / admin" demo box.
- `SECRET_KEY` and `ADMIN_PASSWORD` are read from `.env`, which git ignores. With no password set, a random one is generated and printed once.
- My real password is in `.env` on this laptop only. I can change it in Settings (minimum 8 characters).
- Added a **Log out** item to the user menu at the top right.
- Wrong password shows "Invalid username or password." The same message is used for a wrong username, so attackers can't guess which usernames exist.
- After logging in you go back to the page you asked for (`?next=`), but only pages on this site (open-redirect protection).
