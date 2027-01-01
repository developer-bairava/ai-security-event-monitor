# Phase 2 - Permissions and Pages

**Sprint:** [[Sprint 5.5 - Response Team and Incident Assignment/_Sprint 5.5 - Response Team and Incident Assignment|Sprint 5.5 - Response Team and Incident Assignment]]  
**Status:** Done  
**Progress:** 4/4 tasks

## Tasks
- [x] Admin-only pages checked in one place (`before_request` in `app.py`)
- [x] Team members see only their own incidents and alerts (others give 404)
- [x] New pages: Team & Assignment (admin), My Work (team member home)
- [x] Incident page: "Responsible Person" + admin Reassign; sidebar per role

## Notes
- **Admin-only:** dashboard, upload/logs, IP management, reports, detection rules, retrain, team, reassign. A team member is sent to My Work with a message; admin APIs return 403.
- **Bell:** team member = own unread alerts. Admin = unread alerts **nobody owns** (need assigning). "Mark as read" only touches alerts you own, so the admin never clears a team member's alerts.
- **Reassign:** moves the incident and its alert to the new person, marks the alert unread (so their bell lights up), writes `INCIDENT_ASSIGNED` in the audit log.
- Old incidents: button "Assign All Unassigned Incidents Now" on the Team page.
