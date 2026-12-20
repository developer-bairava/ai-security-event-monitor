# Phase 3 - Date Fix

**Sprint:** [[Sprint 2 - Log Parsing/_Sprint 2 - Log Parsing|Sprint 2 - Log Parsing]]  
**Status:** Done  
**Progress:** 2/2 tasks

## Goal
Correct times for every event.

## Tasks
- [x] SSH dates have no year: assume current year (or upload year)
- [x] Unreadable date -> mark line invalid instead of 'now'

## Done when
No event shows year 1900 or a fake 'now' time.

## Notes
- 2026-12-20: `parse_syslog_timestamp()`: "Dec 10 06:55:46" gets the current year. If that is in the future, it uses last year (a Dec 31 line read in January).
- `parse_timestamp()` now returns **None** for an unreadable date instead of "now". The line is marked invalid ("Unreadable date …").
- Added the Windows date formats `12/20/2026 10:15:32 AM` and `20-12-2026 10:15:32`.
