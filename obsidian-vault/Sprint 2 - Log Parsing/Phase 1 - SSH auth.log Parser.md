# Phase 1 - SSH auth.log Parser

**Sprint:** [[Sprint 2 - Log Parsing/_Sprint 2 - Log Parsing|Sprint 2 - Log Parsing]]  
**Status:** Done  
**Progress:** 4/4 tasks

## Goal
Turn SSH lines into events.

## Tasks
- [x] Parse 'Failed password for ... from IP'
- [x] Parse 'Invalid user ... from IP'
- [x] Parse 'Accepted password/publickey for ... from IP'
- [x] Auto-detect auth.log files in parse_file_content

## Done when
Loghub OpenSSH sample parses with almost no invalid lines.

## Notes
- 2026-12-20: Added `LogParser.parse_ssh_line()` in `modules/log_parser.py`.
- `Failed <method> for [invalid user] X from IP` → LOGIN_FAILED.
- `Accepted password/publickey for X from IP` → LOGIN_SUCCESS.
- `Invalid user X from IP` → **INVALID_USER**, not LOGIN_FAILED, because sshd also writes a "Failed password" line for the same try. Counting both would double every attempt.
- `message repeated N times: [ Failed password ... ]` → N failed events.
- Other sshd lines (Connection closed, Received disconnect, pam_unix …) are **skipped**, not counted as invalid.
- **Loghub OpenSSH_2k.log test: 2,000 lines, 0 invalid.** 532 failed, 113 invalid-user, 1 success. Before this sprint it read 0 of 2 lines.
