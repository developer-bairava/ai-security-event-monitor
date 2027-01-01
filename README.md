# AI-Assisted Security Event Monitoring and Threat Detection System

A small **SIEM-style web application** (MCA project). You upload server log files, and the system reads them, finds attacks like password guessing, raises alerts and incidents, and shows everything on a dashboard. It runs on **one laptop** and works **without internet**.

Built with **Python, Flask, SQLite, Bootstrap, Chart.js and scikit-learn**.

> **Credit.** This project is a conversion of [gokulb2637/cyber-threat-monitor](https://github.com/gokulb2637/cyber-threat-monitor). The original project provided the Flask app structure, the dashboard, the web-log rules, incident management and PDF/CSV reports. Credit for that code goes to its author. The original README states that it is released under the MIT License. The changes made for this project are listed in [What this project added](#4-what-this-project-added).

---

## Contents
1. [Problem and aim](#1-problem-and-aim)
2. [Project stages](#2-project-stages)
3. [Features](#3-features)
4. [What this project added](#4-what-this-project-added)
5. [How it works](#5-how-it-works)
6. [Detection rules](#6-detection-rules)
7. [Machine learning (Isolation Forest)](#7-machine-learning-isolation-forest)
8. [Optional: "Explain with AI" button](#8-optional-explain-with-ai-button)
9. [Response team and incident assignment](#9-response-team-and-incident-assignment)
10. [Installation](#10-installation)
11. [Running the app](#11-running-the-app)
12. [Sample logs](#12-sample-logs)
13. [Tests and evaluation](#13-tests-and-evaluation)
14. [Folder structure](#14-folder-structure)
15. [Screenshots](#15-screenshots)
16. [Limitations and future scope](#16-limitations-and-future-scope)

---

## 1. Problem and aim

Servers write thousands of log lines every day. An attacker guessing passwords shows up only as a few lines among many normal ones, so checking logs by hand is slow and easy to get wrong.

**Aim:** build a simple security monitoring system that
- reads **SSH (Linux), Windows and web server logs**,
- detects suspicious activity with **clear rules**,
- adds a **machine learning** check for unusual login behaviour,
- raises **alerts and incidents** an administrator can investigate, and
- produces **reports**.

## 2. Project stages

| Stage | What | Status |
|---|---|---|
| **Stage 1 - Starter (rule-based)** | Login, log upload and parsing (SSH, Windows, web), brute-force rule, alerts, incidents, dashboard | Done |
| **Stage 2 - Enhancements** | Isolation Forest on login behaviour; optional AI explanations (Groq free API); offline mode; response team with automatic incident assignment | Done |
| **Future scope** | Real-time log collection, email alerts, threat intelligence feeds | Not built |

> The system analyses **uploaded log files**. It does not monitor live in real time; that is listed as future scope.

## 3. Features

- **Login** (Flask-Login). Every page needs login; the admin password is set in `.env`.
- **Response team**: the admin creates team accounts (SOC Analyst, System / Network / Web Server Administrator). Each new incident is **assigned automatically** to the responsible person, who sees it in their own alert bell and "My Work" page. See [Response team](#9-response-team-and-incident-assignment).
- **Log upload and parsing**
  - Linux **SSH `auth.log`**: failed passwords, invalid users, accepted logins, "message repeated N times".
  - **Windows Security** CSV exports: Event ID **4625** (failed logon) and **4624** (successful logon). How to export: [`docs/windows-log-export.md`](docs/windows-log-export.md).
  - **Web server** logs (Apache/Nginx) and simple CSV logs.
- **Rule-based detection** (brute force, blacklisted IPs, request floods, repeated 401/403, scanning). See [Detection rules](#6-detection-rules).
- **Machine learning**: Isolation Forest flags unusual login behaviour per IP.
- **Alerts and incidents**: severity levels (Critical, High, Medium, Low), status workflow (Open, Investigating, Resolved, False Positive), analyst notes, and the matching log lines for each incident.
- **Dashboard** with charts (Chart.js).
- **Detection rules page**: turn rules on/off and change thresholds without editing code.
- **IP blacklist** management.
- **Reports** in PDF and CSV.
- **Audit log** of admin actions.
- **Optional "Explain with AI"** button for incidents (off by default).
- **Works offline**: Bootstrap, icons and Chart.js are stored in `static/vendor/`.

## 4. What this project added

Changes made on top of the original project:

| Area | Change |
|---|---|
| Login | Turned the admin login back on for every page; password from `.env` (no default `admin` password); safe redirects; change-password checks |
| Branding | Renamed to *AI-Assisted Security Event Monitoring and Threat Detection System* |
| Parsing | New **SSH `auth.log`** parser and **Windows 4624/4625** CSV parser; correct year handling for syslog dates |
| Detection | Brute-force rule changed to **5 failures in 10 minutes** (like Fail2ban), **one incident per attack**, and attacks split across two uploads are still caught |
| Machine learning | Isolation Forest rebuilt for **login behaviour** (8 features per IP per hour); no more false alarms on normal users; evaluation script |
| AI explanations | Optional **"Explain with AI"** button using a free LLM API, with a privacy filter |
| Offline | All CSS/JS libraries stored locally |
| Response team | Team accounts with positions, automatic assignment by detection type, least-busy selection, admin reassignment, per-person alerts and "My Work" page, admin-only pages |
| Fixes | "Sort by severity" really sorts by severity; page numbers reach every page; report audit entries link to the report |
| Tests | 133 automated tests (pytest) |

## 5. How it works

```
 Upload log file
       |
       v
 Parser (SSH / Windows / web / CSV)  ->  normalised events saved in SQLite
       |
       v
 Detection
   - Rules (brute force, blacklist, floods, 401/403, scanning)
   - Isolation Forest (unusual login behaviour)
       |
       v
 Severity + correlation (two related attack types from one IP -> CRITICAL)
       |
       v
 Incidents and alerts  ->  assigned to the responsible team member
                              |     (their bell + "My Work"; they update status and add notes)
                              |
                              +-> dashboard, incident page, reports (admin)
                              +-> optional "Explain with AI" (masked summary -> Groq)
```

An architecture diagram is in [`docs/architecture.eraser`](docs/architecture.eraser).

## 6. Detection rules

Default rules (all can be changed on the **Detection Rules** page):

| Rule | Default | Severity |
|---|---|---|
| Brute-force login | 5 or more failed logins from one IP within 10 minutes (SSH, Windows, web) | High |
| Blacklisted IP | Any activity from an IP on the blacklist | High |
| Excessive request rate | More than 100 requests per minute from one IP | High |
| Repeated unauthorised access | 5 or more HTTP 401/403 within 2 minutes | Medium |
| Resource enumeration (scanning) | More than 20 different URLs within 60 seconds | Medium |
| Unusual access time | Activity outside 08:00-18:00 UTC (**off by default**) | Low |
| Machine learning anomaly | Isolation Forest, per IP per hour (see below) | Medium |

**Escalation:** if one IP triggers two related attack types (brute force + blacklisted IP, brute force + request flood, or request flood + repeated 401/403), the incident becomes **Critical**.

**Duplicate control:** the same alert for the same IP is not repeated within 10 minutes.

## 7. Machine learning (Isolation Forest)

- **Why Isolation Forest?** It learns what normal looks like without needing labelled attack data, and it is fast enough for a laptop.
- **What it looks at:** login events only (SSH, Windows, web logins), grouped **per IP per 60 minutes**.
- **8 features:**

| Feature | Meaning |
|---|---|
| `attempt_count` | total login events |
| `failed_count` | failed logins |
| `failure_ratio` | failed / total |
| `distinct_usernames` | how many different accounts were tried |
| `invalid_user_count` | tries with usernames that don't exist |
| `attempts_per_minute` | speed |
| `night_ratio` | share of attempts between 00:00 and 05:59 |
| `success_after_failures` | 1 if a success came after 3+ failures (possible break-in) |

- **Training:** 2,500 synthetic rows: 98% normal logins, 2% attack-like rows. The model is never told which rows are attacks (unsupervised). `contamination=0.02`, `n_estimators=200`, seed 42. Retrain any time from **Settings** or with `python scripts/train_model.py`.
- **Output:** at most **one ML incident per IP per upload**, with a plain-English description. An anomaly score **below 0 means unusual**.
- **Rules and ML work together:** on a real public SSH log (Loghub OpenSSH_2k), the model found 5 attackers the rule missed (they tried many usernames, a few times each). The rule found 4 fast attacks the model missed.

## 8. Optional: "Explain with AI" button

Each incident page can show an **Explain with AI** button. It sends a short summary of the incident to a free LLM API (**Groq**, model `openai/gpt-oss-20b`) and saves the answer as a note labelled **"AI-generated - verify before acting"**.

- **Explanation only.** Detection never uses the LLM; it stays local.
- **Off by default.** The rest of the app works fully without it, including offline.
- **Privacy:** before sending, internal IPs (10.x, 172.16-31.x, 192.168.x, 127.x, 169.254.x) and **all usernames** are replaced with placeholders like `[internal-ip-1]` and `[user-1]`. Raw log lines and host names are never sent, only up to 10 summarised events. Groq's services agreement says it does not use API data for training.
- **Errors** (no key, no internet, free limit reached) show a friendly message.

**To turn it on:**
1. Create a free key at https://console.groq.com/keys (no credit card needed).
2. Add to `.env` (never commit or share the key):
   ```ini
   AI_EXPLAIN_ENABLED=true
   AI_API_KEY=your-key-here
   ```
3. Restart the app and open any incident.

Any OpenAI-compatible provider can be used by changing `AI_API_BASE_URL` and `AI_MODEL`. Code: [`modules/ai_explainer.py`](modules/ai_explainer.py).

## 9. Response team and incident assignment

A detection should reach the person whose job it is, like in a real security operations centre (SOC).

**Who is who**

| Account | Position | What they can do |
|---|---|---|
| Admin | Administrator | Everything: upload logs, rules, IP blacklist, reports, team. **Watches and reassigns** incidents but is never assigned any. |
| Team member | SOC Analyst, System Administrator, Network Administrator or Web Server Administrator | Sees **only their own** incidents and alerts; updates status, adds notes, uses "Explain with AI"; changes own password. Admin pages are blocked. |

**Who handles what** (default rules, changeable on the **Team & Assignment** page)

| Detection | Responsible position |
|---|---|
| Brute force (SSH, Windows, web login) | System Administrator |
| Blacklisted IP | Network Administrator |
| Request flood, repeated 401/403, scanning | Web Server Administrator |
| ML anomaly, unusual access time | SOC Analyst |

**How it works**
1. When a new incident is created, the system looks up the rule for its type.
2. Among the **active** team members with that position, it picks the one with the **fewest open incidents**, so work is shared fairly.
3. The alert goes to that person's **bell** and the incident appears on their **My Work** page.
4. If nobody has that position, the incident stays **Unassigned**; the admin's bell counts these, and the admin assigns them on the incident page.
5. A repeated attack updates the existing incident and keeps its owner. An unassigned one is assigned at that moment.
6. Every assignment, reassignment, status change and note is written to the audit log.

Code: [`modules/assignment.py`](modules/assignment.py), [`routes/team.py`](routes/team.py). Older databases get the two new columns automatically on start (`ensure_schema()` in [`database/db.py`](database/db.py)).

## 10. Installation

**Needs:** Python 3.12 or newer (tested on 3.14). No GPU, and no internet after installing.

```bash
# 1. Open the project folder
cd ai-security-event-monitor

# 2. Create a virtual environment
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 3. Install the packages
pip install -r requirements.txt

# 4. Create your settings file
cp .env.example .env               # Windows: copy .env.example .env
```

Then open `.env` and set at least:

```ini
SECRET_KEY=<a long random value>     # python -c "import secrets; print(secrets.token_hex(32))"
ADMIN_USERNAME=admin
ADMIN_PASSWORD=<choose a strong password>
```

If `ADMIN_PASSWORD` is empty, a random password is created and printed **once** in the terminal the first time the database is set up.

## 11. Running the app

```bash
# Optional: load demo data (300+ sample events and their incidents)
python scripts/load_sample_data.py

# Start the web app
python app.py
```

Open **http://127.0.0.1:5000** and log in with the username and password from `.env`.

**Try it:** go to **Upload Logs**, upload `sample_logs/ssh_bruteforce_auth.log` or `sample_logs/windows_security.csv`, then open **Incidents**.

The database is created automatically in `instance/cybersecurity.db`. To start fresh, stop the app, delete that file and run it again.

## 12. Sample logs

All in `sample_logs/`. All data is **simulated** and uses documentation IP ranges (203.0.113.x, 198.51.100.x, 192.0.2.x) or private ranges.

| File | What it contains |
|---|---|
| `ssh_bruteforce_auth.log` | Linux SSH: normal users, a fast brute-force attack on several usernames, a break-in (failures then success), a slow attacker |
| `windows_security.csv` | Windows Security export: 4624/4625 events with a brute-force attack |
| `mixed_server_logs.csv` | 300+ mixed web events (used by `load_sample_data.py`) |
| `normal_activity.log` | Normal web traffic |
| `brute_force_attack.log` | Web login brute force |
| `suspicious_ip.log` | Requests from blacklisted IPs |
| `unusual_access.log` | Request flood and directory scanning |

## 13. Tests and evaluation

```bash
python -m pytest -q                 # 133 tests, no internet or API key needed
python scripts/evaluate_model.py    # rule vs. machine learning on the sample logs
```

Evaluation on the labelled sample logs: the rule and the model each caught 3 of 5 attackers, with **0 false alarms** on normal users.

## 14. Folder structure

```
app.py                    Flask app: login check, blueprints, error pages
config.py                 settings (read from .env)
database/                 models (SQLAlchemy), database setup, default rules
modules/
  log_parser.py           SSH, Windows, web and CSV parsing
  failed_login.py         brute-force rule (5 failures / 10 minutes)
  ip_analyzer.py          blacklisted IP rule
  access_analyzer.py      request flood, 401/403, scanning, unusual time rules
  feature_engineering.py  login features for the ML model
  ml_detector.py          Isolation Forest (train, save, predict)
  severity.py             severity levels and escalation
  alert_manager.py        creates incidents and alerts (with duplicate control)
  assignment.py           hands each incident to the responsible team member
  ai_explainer.py         optional AI explanations with privacy filter
  report_generator.py     PDF and CSV reports
routes/                   web pages and APIs (dashboard, logs, incidents, alerts, team, ...)
templates/                HTML pages (Jinja2)
static/                   CSS, JavaScript, and vendor/ (offline Bootstrap, icons, Chart.js)
scripts/                  init_db, load_sample_data, train_model, evaluate_model
sample_logs/              simulated log files
tests/                    pytest tests
docs/                     architecture diagram, Windows export guide, screenshots
```

## 15. Screenshots

| | |
|---|---|
| ![Login](docs/screenshots/login.png) Login | ![Dashboard](docs/screenshots/dashboard.png) Dashboard |
| ![Upload](docs/screenshots/upload.png) Upload logs | ![Logs](docs/screenshots/logs.png) Parsed logs |
| ![Alerts](docs/screenshots/alerts.png) Alerts | ![Incidents](docs/screenshots/incidents.png) Incidents |
| ![Incident detail](docs/screenshots/incident-detail.png) Incident with AI explanation | ![Detection rules](docs/screenshots/detection-rules.png) Detection rules |
| ![Reports](docs/screenshots/reports.png) Reports | ![Settings](docs/screenshots/settings.png) Settings |
| ![Team](docs/screenshots/team.png) Team & assignment rules | ![My Work](docs/screenshots/my-work.png) A team member's "My Work" page |

## 16. Limitations and future scope

**Known limitations**
- Logs are **uploaded**, not collected live.
- **Very slow attacks** (2-4 tries spread over 25-40 minutes) look like a user who forgot their password, so both the rule and the model miss them.
- The ML model is trained on **synthetic** data; a real deployment would retrain on its own normal traffic.
- AI explanations can be worded wrongly, so they are always labelled "verify before acting".
- Team members are told **inside the app** only (no email or chat message), and only while logged in.
- The app is meant for a local machine or lab network (no HTTPS setup).

**Future scope**
- Real-time log collection (for example from syslog or Windows Event Forwarding).
- Email or chat alerts for the assigned person.
- Threat intelligence feeds for the IP blacklist.
- Mapping incidents to MITRE ATT&CK techniques.
