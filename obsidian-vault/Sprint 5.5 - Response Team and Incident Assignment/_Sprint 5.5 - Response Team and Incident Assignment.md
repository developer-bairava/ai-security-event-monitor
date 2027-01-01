# Sprint 5.5 - Response Team and Incident Assignment

**Goal:** Each detection goes to the team member whose job it is, who responds to it.  
**Status:** Done (2027-01-01)  
**Progress:** 12/12 tasks (100%)

## Why
Before this, every detection landed on one admin account: nobody was responsible and nobody was told. A real SOC assigns each incident to the right person.

## Decisions (from me)
- Team members are **real login accounts** with a position.
- **Automatic** assignment by detection type; the admin can **reassign**.
- Told **inside the app** only (own alert bell + "My Work"), works offline. No email.
- CRITICAL does **not** also go to the admin. **The admin has no incidents**; they watch and reassign.
- Team members see **only their own** incidents and alerts, and can only use My Work, My incidents, My alerts and their password. Everything else is admin only.

## Phases
| Phase | Tasks done | Status |
|---|---|---|
| [[Sprint 5.5 - Response Team and Incident Assignment/Phase 1 - Data and Assignment Logic\|Phase 1 - Data and Assignment Logic]] | 4/4 | Done |
| [[Sprint 5.5 - Response Team and Incident Assignment/Phase 2 - Permissions and Pages\|Phase 2 - Permissions and Pages]] | 4/4 | Done |
| [[Sprint 5.5 - Response Team and Incident Assignment/Phase 3 - Tests, Demo and Docs\|Phase 3 - Tests, Demo and Docs]] | 4/4 | Done |

Back to [[00 Project Tracker]]
