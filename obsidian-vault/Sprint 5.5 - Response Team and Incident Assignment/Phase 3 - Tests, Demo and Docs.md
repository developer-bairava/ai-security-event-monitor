# Phase 3 - Tests, Demo and Docs

**Sprint:** [[Sprint 5.5 - Response Team and Incident Assignment/_Sprint 5.5 - Response Team and Incident Assignment|Sprint 5.5 - Response Team and Incident Assignment]]  
**Status:** Done  
**Progress:** 4/4 tasks

## Tasks
- [x] `tests/test_assignment.py` (26 tests); all 133 tests pass
- [x] Live browser demo on a copy of my database (offline)
- [x] README section 9 + screenshots `team.png`, `my-work.png`
- [x] Vault and tracker updated

## Live demo result (attack_demo.log, 4 team members)
| Incident | Attacker | Assigned to |
|---|---|---|
| Brute force | 203.0.113.200 | sam (System Administrator) |
| ML anomaly | 203.0.113.200 | ana (SOC Analyst) |
| Brute force | 192.0.2.14 | sam (System Administrator) |
| Blacklisted IP | 192.0.2.14 | nina (Network Administrator) |
| Repeated 401/403 | 192.0.2.14 | wes (Web Server Administrator) |
| Request flood + 401/403 | 198.51.100.150 | wes (Web Server Administrator) |
| Scanning | 198.51.100.210 | wes, then reassigned by admin to ana |

- Each member landed on My Work, saw only their own IPs, bell matched (sam 2, nina 1, wes 4, ana 1), and was blocked from /upload.
- sam changed status to Investigating and added a note; both in the audit log.
- After reassigning: wes's bell 4 -> 3 and the incident gives 404 for wes; ana's bell 1 -> 2.
- 0 external requests, 0 console errors.
- **Test note:** tests keep one app context open, so Flask-Login cached the first user in `g`. The test fixture clears it before each request (a real server starts each request fresh).
