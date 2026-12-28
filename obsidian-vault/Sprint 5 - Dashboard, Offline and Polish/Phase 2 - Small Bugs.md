# Phase 2 - Small Bugs

**Sprint:** [[Sprint 5 - Dashboard, Offline and Polish/_Sprint 5 - Dashboard, Offline and Polish|Sprint 5 - Dashboard, Offline and Polish]]  
**Status:** Done  
**Progress:** 3/3 tasks

## Goal
Clean up small mistakes found while reading.

## Tasks
- [x] Report audit log entity_id is None
- [x] 'Sort by severity' actually sorts by ID
- [x] Pagination shows only first 7 pages

## Done when
Each bug fixed or listed as known limitation.

## Notes
- **Report audit `entity_id` None:** the id was read before saving. Fix: `db.session.flush()` first. Checked live: the audit entry points to report #1.
- **Sort by severity:** sorted by ID, and the option wasn't even in the menu. Fix: SQL `CASE` (CRITICAL 4 > HIGH 3 > MEDIUM 2 > LOW 1), then newest; added "Severity (Critical first)" to the menu.
- **Pagination only pages 1-7:** fixed on Logs, Alerts and Incidents with `iter_pages()` -> `1 ... 5 6 [7] 8 9 ... 20`.
- Found while taking screenshots: Bootstrap's `.text-muted` was dark grey on the dark theme (labels, timestamps unreadable; came from the original project). Mapped `.text-muted` / `.text-dim` to the theme colours in `style.css`.
- `tests/test_polish_fixes.py`: 4 tests. Full suite **107 passed**.
