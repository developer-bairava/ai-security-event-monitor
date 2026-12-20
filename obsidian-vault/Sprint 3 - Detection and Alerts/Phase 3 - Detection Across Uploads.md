# Phase 3 - Detection Across Uploads

**Sprint:** [[Sprint 3 - Detection and Alerts/_Sprint 3 - Detection and Alerts|Sprint 3 - Detection and Alerts]]  
**Status:** Done  
**Progress:** 2/2 tasks

## Goal
Catch attacks split across two files (optional).

## Tasks
- [x] Run rules on recent events from database, not only new file
- [x] Test with two uploaded files

## Done when
Attack split across two files is detected.

## Notes
- 2026-12-20: Added `get_failed_logins_around()` in `routes/logs.py`. For IPs with failed logins in the new file, it fetches their failed logins from the **database** in the range (earliest new time − 10 min) to (latest new time + 10 min).
- Example: 3 failures in file 1 plus 3 in file 2 gives 6 together, so an incident is created. Before, both files were checked separately and nothing was found.
- If an attack continues in a later file, the existing incident is updated (count 5 → 9). No duplicate incident or alert is created, thanks to AlertManager's 10-minute dedup.
- Known limit: uploading the SAME file twice stores its lines twice, so counts double. Could be fixed later by checking a file hash.
- Tests: `test_attack_split_across_two_uploads_is_detected`, `test_continuing_attack_updates_existing_incident`. **pytest: 75 passed.**
