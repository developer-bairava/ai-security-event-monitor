# Phase 3 - Rebrand

**Sprint:** [[Sprint 1 - Admin Login and Rebrand/_Sprint 1 - Admin Login and Rebrand|Sprint 1 - Admin Login and Rebrand]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Replace 'Aegis SOC' with my project name.

## Tasks
- [x] Change titles in templates (base, login, errors)
- [x] Change names in JS (aegis_theme keys) and PDF report title
- [x] Fix hard-coded 'Python 3.14 (Verified)' on settings page

## Done when
No 'Aegis' text left anywhere (grep check).

## Notes
- 2026-12-20: The name lives in ONE place: `config.py` → `APP_NAME` and `APP_SHORT_NAME` ("AI Security Monitor").
- Templates use `{{ app_name }}` / `{{ app_short_name }}`. The PDF and CSV report titles use `Config.APP_NAME`.
- localStorage keys renamed: `aegis_theme` → `secmon_theme`, `aegis_sidebar_collapsed` → `secmon_sidebar_collapsed`.
- Settings page shows the real Python version (`platform.python_version()`).
- grep check: no "Aegis" left in the code.
