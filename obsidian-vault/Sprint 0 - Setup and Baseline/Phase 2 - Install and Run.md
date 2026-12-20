# Phase 2 - Install and Run

**Sprint:** [[Sprint 0 - Setup and Baseline/_Sprint 0 - Setup and Baseline|Sprint 0 - Setup and Baseline]]  
**Status:** Done  
**Progress:** 7/7 tasks

## Goal
Prove the original project works on my laptop.

## Tasks
- [x] Create Python virtual environment (.venv)
- [x] pip install -r requirements.txt
- [x] Run scripts/init_db.py
- [x] Run scripts/train_model.py
- [x] Run scripts/load_sample_data.py
- [x] Start app.py and open http://127.0.0.1:5000
- [x] Run pytest and note how many tests pass / fail

## Done when
App opens in the browser and test results are written down.

## Notes
- 2026-12-20: Python 3.14 in `.venv`. Installed: Flask 3.1.3, pandas 3.1.2, numpy 2.5.5, scikit-learn 1.10.0, reportlab 5.1.3, pytest 9.2.0.
- `init_db.py` created `instance/cybersecurity.db` with the admin user, 7 rules and 3 blocked IPs.
- `train_model.py` saved `ml_models/isolation_forest.joblib`.
- `load_sample_data.py`: 315 logs loaded, 0 invalid, 8 incidents created.
- App runs at http://127.0.0.1:5000. Dashboard, Logs, Alerts, Incidents, Reports and Settings all load (HTTP 200).
- **pytest: 44 passed, 0 failed** (about 11 s). The original README says 32; the real number is 44.
- As expected, there is no login: `/login` just redirects to the dashboard. That is fixed in Sprint 1.
