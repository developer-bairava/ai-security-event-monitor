# Phase 2 - Windows 4624 and 4625 Parser

**Sprint:** [[Sprint 2 - Log Parsing/_Sprint 2 - Log Parsing|Sprint 2 - Log Parsing]]  
**Status:** Done  
**Progress:** 2/2 tasks

## Goal
Read exported Windows Security logs.

## Tasks
- [x] Read CSV columns (Event ID, time, account, IP)
- [x] 4625 -> LOGIN_FAILED, 4624 -> LOGIN_SUCCESS

## Done when
A sample Windows CSV shows failed and successful logins.

## Notes
- 2026-12-20: Added `is_windows_csv()` and `parse_windows_csv()`.
- Reads two export styles:
  1. A PowerShell export (TimeCreated, EventID, TargetUserName, IpAddress, LogonType).
  2. An Event Viewer "Save as CSV" export, where the details are inside the long message text and are read with regex.
- 4625 → LOGIN_FAILED, 4624 → LOGIN_SUCCESS. Other event IDs, and rows with no IP (local or service logons), are skipped.
- How to export: `docs/windows-log-export.md`.
