# Phase 1 - Data and Assignment Logic

**Sprint:** [[Sprint 5.5 - Response Team and Incident Assignment/_Sprint 5.5 - Response Team and Incident Assignment|Sprint 5.5 - Response Team and Incident Assignment]]  
**Status:** Done  
**Progress:** 4/4 tasks

## Tasks
- [x] Add `assigned_to_id` to incidents, `user_id` to alerts, new `assignment_rules` table
- [x] Small migration for the existing database (`ensure_schema()`)
- [x] `modules/assignment.py`: rules, pick least-busy person, assign + audit
- [x] Hook into `AlertManager.process_detections`

## Notes
- **Position = `User.role`.** Admin is `Administrator`; team positions: SOC Analyst, System Administrator, Network Administrator, Web Server Administrator.
- **Default rules:** brute force -> System Admin; blacklisted IP -> Network Admin; flood / 401-403 / scanning -> Web Server Admin; ML anomaly / unusual time -> SOC Analyst.
- **Least busy:** among active users with the position, the one with the fewest Open/Investigating incidents (tie: oldest account). Nobody -> Unassigned.
- **Migration:** `db.create_all()` never adds columns to existing tables, so `ensure_schema()` reads `PRAGMA table_info` and runs `ALTER TABLE ... ADD COLUMN`. Tested on the backup of my real database: 22 incidents kept.
- **Bug found in the live demo:** my database already had the attack_demo incidents (uploaded on 2026-12-28, Unassigned). Re-uploading only *updated* them (duplicate control), so they stayed Unassigned. Fix: when a repeat attack updates an incident with no owner, assign it then. Owned incidents keep their owner.
