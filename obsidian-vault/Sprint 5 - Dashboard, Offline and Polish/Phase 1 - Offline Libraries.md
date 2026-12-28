# Phase 1 - Offline Libraries

**Sprint:** [[Sprint 5 - Dashboard, Offline and Polish/_Sprint 5 - Dashboard, Offline and Polish|Sprint 5 - Dashboard, Offline and Polish]]  
**Status:** Done  
**Progress:** 4/4 tasks

## Goal
No CDN needed.

## Tasks
- [x] Save Bootstrap CSS/JS into static/vendor
- [x] Save Bootstrap Icons into static/vendor
- [x] Save Chart.js into static/vendor
- [x] Test with Wi-Fi off

## Done when
Dashboard and charts work with internet off.

## Notes
- Downloaded the **same versions** the CDN used (Bootstrap 5.3.3, Bootstrap Icons 1.11.3, Chart.js 4.4.2) from the official npm registry and **checked their sha512 checksums**. Saved in `static/vendor/<name>-<version>/` with their LICENSE files (928 KB). Removed source-map comments (no 404s).
- `templates/base.html` now uses `url_for('static', ...)` for all 4 files. No other page had internet links.
- Test with internet blocked (Playwright + Chromium, every non-localhost request aborted): all 10 pages load styles, icons and charts; **0 external requests, 0 console errors**.
- Also fixed: `main.js` asked for the unread-alert count on the login page (401 error) - now it only polls on pages with the badge.
- Only "Explain with AI" needs internet, and it shows a friendly message when offline.
