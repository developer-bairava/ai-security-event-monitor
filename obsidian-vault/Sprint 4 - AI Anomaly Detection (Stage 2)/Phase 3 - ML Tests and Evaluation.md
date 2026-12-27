# Phase 3 - ML Tests and Evaluation

**Sprint:** [[Sprint 4 - AI Anomaly Detection (Stage 2)/_Sprint 4 - AI Anomaly Detection (Stage 2)|Sprint 4 - AI Anomaly Detection (Stage 2)]]  
**Status:** Done  
**Progress:** 2/2 tasks

## Goal
Proof for the report.

## Tasks
- [x] Update test_ml_detector.py
- [x] Record results on Loghub OpenSSH (true/false alarms)

## Done when
Results table ready for the report.

## Notes
- 2026-12-27: `tests/test_ml_detector.py` rewritten with 13 tests: feature values, night ratio, web gives no rows, hourly windows, training mix, flags brute force / credential stuffing / break-in, does NOT flag normal users, one incident per IP, save/load, old model retrained.
- E2E test: uploading the SSH sample gives no ML_ANOMALY for 10.0.0.15 or 10.0.0.22. **pytest: 86 passed** (was 75).
- Evaluation: `python scripts/evaluate_model.py /tmp/loghub/OpenSSH_2k.log`

**Labelled samples** (10.x = normal, others = attackers):

| IP | Truth | Rule | ML | Score |
|---|---|---|---|---|
| 203.0.113.45 (SSH brute force) | attacker | YES | YES | -0.115 |
| 192.0.2.77 (break-in) | attacker | YES | YES | -0.024 |
| 203.0.113.99 (Windows brute force) | attacker | YES | YES | -0.063 |
| 198.51.100.23 (4 fails in 40 min) | attacker | - | - | +0.072 |
| 198.51.100.60 (2 fails in 25 min) | attacker | - | - | +0.103 |
| 10.0.0.15 / .22 / .31 / .32 | normal | - | - | +0.17 to +0.28 |

- **Result:** 3 of 5 attackers caught, **0 false alarms** (before: every normal user was flagged).
- Honest limit: very slow attacks (2–4 tries spread over 25–40 min) look like a user who forgot their password. Both rule and ML miss them.

**Loghub OpenSSH_2k (real log, no labels):** 25 IPs with login events. Rule flagged 11, ML 12, both 7.
- **ML only, 5 IPs:** 103.207.39.16, 103.207.39.212, 104.192.3.34, 195.154.37.122, 52.80.34.196. I checked the raw lines: all are password guessing on several fake usernames (support, uucp, admin, test9, FILTER), with too few tries for the rule. **Real attacks the rule missed.**
- **Rule only, 4 IPs** (e.g. 106.5.5.195, 5.36.59.76): 6 fast failures on root only. The rule catches these; ML scored them just under the line.
- **Viva point:** rule and ML **complement each other**. Using both catches more than either alone.
- Live app after rebuilding the demo DB: ML incidents only for 203.0.113.45, 203.0.113.99, 192.0.2.77 and 192.168.1.99, one each. Total incidents went from 22 to 12 (less noise). DB backup at `/tmp/cybersecurity-before-sprint4.db`.
