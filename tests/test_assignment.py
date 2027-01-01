"""Sprint 5.5: incidents are handed to the responsible team member."""
import io
import sqlite3

import pytest
from flask import g

from app import create_app
from database.db import db, ensure_schema
from database.models import Alert, AssignmentRule, AuditLog, Incident, User
from database.seed import seed_database
from modules.alert_manager import AlertManager
from modules.assignment import pick_assignee

PASSWORD = "team-pass-123"


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "admin")
    app = create_app("testing")
    app.config["UPLOAD_FOLDER"] = tmp_path / "uploads"
    app.config["ML_MODEL_PATH"] = tmp_path / "model.joblib"

    # The test keeps one app context open, so Flask-Login would remember the first
    # logged-in user in `g` for every client. Forget it before each request
    # (a real server starts every request fresh).
    def forget_cached_user():
        g.pop("_login_user", None)
    app.before_request_funcs.setdefault(None, []).insert(0, forget_cached_user)

    with app.app_context():
        db.create_all()
        seed_database()
        yield app
        db.session.remove()
        db.drop_all()


def add_user(username, role, active=True):
    user = User(username=username, role=role, is_active=active)
    user.set_password(PASSWORD)
    db.session.add(user)
    db.session.commit()
    return user


@pytest.fixture
def team(app):
    return {
        "sysadmin": add_user("sam", "System Administrator"),
        "netadmin": add_user("nina", "Network Administrator"),
        "webadmin": add_user("wes", "Web Server Administrator"),
        "analyst": add_user("ana", "SOC Analyst"),
    }


def login(app, username, password=PASSWORD):
    client = app.test_client()
    client.post("/login", data={"username": username, "password": password})
    return client


def detection(itype, ip, severity="HIGH"):
    return {
        "incident_type": itype,
        "source_ip": ip,
        "severity": severity,
        "detection_method": "RULE_BASED",
        "description": f"{itype} from {ip}",
    }


def ssh_failures(ip, count=7):
    return "".join(
        f"Dec 18 09:10:{10 + k:02d} web01 sshd[{100 + k}]: Failed password for root from {ip} port {40000 + k} ssh2\n"
        for k in range(count)
    )


# ---------- automatic assignment ----------

def test_new_incident_goes_to_the_right_position(app, team):
    created = AlertManager.process_detections([
        detection("BRUTE_FORCE", "203.0.113.1"),
        detection("EXCESSIVE_RESOURCES", "198.51.100.2", "MEDIUM"),
        detection("ML_ANOMALY", "192.0.2.3", "MEDIUM"),
    ])
    owners = {inc.incident_type: inc.assigned_to.username for inc in created}
    assert owners == {"BRUTE_FORCE": "sam", "EXCESSIVE_RESOURCES": "wes", "ML_ANOMALY": "ana"}
    # The alert is for the same person
    for inc in created:
        assert inc.alerts.first().user_id == inc.assigned_to_id


def test_least_busy_team_member_is_chosen(app, team):
    sam2 = add_user("sam2", "System Administrator")
    created = AlertManager.process_detections([
        detection("BRUTE_FORCE", "203.0.113.1"),
        detection("BRUTE_FORCE", "203.0.113.2"),
        detection("BRUTE_FORCE", "203.0.113.3"),
    ])
    owners = [inc.assigned_to.username for inc in created]
    assert sorted(owners) == ["sam", "sam", "sam2"]   # work is shared, not all to one person
    assert pick_assignee("BRUTE_FORCE").id == sam2.id  # sam2 now has fewer open incidents


def test_no_one_with_the_position_means_unassigned(app):
    add_user("old", "System Administrator", active=False)   # inactive users get nothing
    inc = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.9")])[0]
    assert inc.assigned_to_id is None
    assert inc.alerts.first().user_id is None


def test_admin_never_gets_incidents(app, team):
    rule = AssignmentRule.query.filter_by(incident_type="BRUTE_FORCE").first()
    rule.position = "Administrator"   # even a bad rule must not assign to the admin
    db.session.commit()
    inc = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.9")])[0]
    assert inc.assigned_to_id is None


def test_updated_incident_keeps_its_owner(app, team):
    first = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.5")])[0]
    add_user("sam2", "System Administrator")   # now a less busy sysadmin exists
    AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.5")])   # same attack again
    assert Incident.query.count() == 1
    assert db.session.get(Incident, first.id).assigned_to.username == "sam"


def test_repeat_detection_assigns_an_unowned_incident(app):
    first = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.5")])[0]
    assert first.assigned_to_id is None          # found before the team existed
    add_user("sam", "System Administrator")
    AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.5")])   # attack seen again
    inc = db.session.get(Incident, first.id)
    assert Incident.query.count() == 1
    assert inc.assigned_to.username == "sam"
    assert inc.alerts.first().user_id == inc.assigned_to_id


def test_upload_assigns_incident_end_to_end(app, team):
    admin = login(app, "admin", "admin")
    admin.post("/upload", data={"log_file": (io.BytesIO(ssh_failures("203.0.113.45").encode()), "auth.log")},
               content_type="multipart/form-data")
    inc = Incident.query.filter_by(incident_type="BRUTE_FORCE").one()
    assert inc.assigned_to.username == "sam"
    audit = AuditLog.query.filter_by(action="SECURITY_ALERT_GENERATED", entity_id=inc.id).one()
    assert "assigned to sam (System Administrator)" in audit.details


# ---------- what team members can see and do ----------

def test_team_member_sees_only_own_incidents(app, team):
    mine, other = AlertManager.process_detections([
        detection("BRUTE_FORCE", "203.0.113.1"),
        detection("BLACKLISTED_IP", "198.51.100.45"),
    ])
    client = login(app, "sam")
    page = client.get("/incidents").get_data(as_text=True)
    assert "203.0.113.1" in page and "198.51.100.45" not in page

    assert client.get(f"/incidents/{mine.id}").status_code == 200
    assert client.get(f"/incidents/{other.id}").status_code == 404
    # Cannot change or comment on someone else's incident
    assert client.post(f"/incidents/{other.id}/status", data={"status": "Resolved"}).status_code == 404
    assert client.post(f"/incidents/{other.id}/notes", data={"note": "x"}).status_code == 404
    assert db.session.get(Incident, other.id).status == "Open"


def test_team_member_can_respond_to_own_incident(app, team):
    inc = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.1")])[0]
    client = login(app, "sam")
    client.post(f"/incidents/{inc.id}/status", data={"status": "Investigating"})
    client.post(f"/incidents/{inc.id}/notes", data={"note": "Blocked the IP on the firewall"})
    assert db.session.get(Incident, inc.id).status == "Investigating"
    assert AuditLog.query.filter_by(action="INCIDENT_STATUS_UPDATED", username="sam").count() == 1
    assert "Blocked the IP" in client.get(f"/incidents/{inc.id}").get_data(as_text=True)


@pytest.mark.parametrize("path", ["/dashboard", "/upload", "/logs", "/team", "/reports",
                                  "/detection-rules", "/ip-management"])
def test_team_member_is_kept_out_of_admin_pages(app, team, path):
    client = login(app, "sam")
    res = client.get(path)
    assert res.status_code == 302
    assert res.headers["Location"].endswith("/my-work")


def test_team_member_gets_403_on_admin_api(app, team):
    client = login(app, "sam")
    assert client.get("/api/statistics").status_code == 403
    assert client.get("/api/alerts/unread-count").status_code == 200   # own bell still works


def test_login_sends_each_role_to_its_home(app, team):
    admin = app.test_client()
    res = admin.post("/login", data={"username": "admin", "password": "admin"})
    assert res.headers["Location"].endswith("/dashboard")
    member = app.test_client()
    res = member.post("/login", data={"username": "sam", "password": PASSWORD})
    assert res.headers["Location"].endswith("/my-work")
    page = member.get("/my-work").get_data(as_text=True)
    assert "My Response Work" in page and "Upload Logs" not in page


# ---------- alerts bell ----------

def test_each_person_sees_only_their_own_alert_count(app, team):
    AlertManager.process_detections([
        detection("BRUTE_FORCE", "203.0.113.1"),
        detection("BRUTE_FORCE", "203.0.113.2"),
        detection("BLACKLISTED_IP", "198.51.100.45"),
    ])
    assert login(app, "sam").get("/api/alerts/unread-count").get_json()["unread_count"] == 2
    assert login(app, "nina").get("/api/alerts/unread-count").get_json()["unread_count"] == 1
    assert login(app, "ana").get("/api/alerts/unread-count").get_json()["unread_count"] == 0
    # The admin's bell counts only alerts nobody owns
    assert login(app, "admin", "admin").get("/api/alerts/unread-count").get_json()["unread_count"] == 0


def test_mark_all_read_only_touches_own_alerts(app, team):
    AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.1"),
                                     detection("BLACKLISTED_IP", "198.51.100.45")])
    login(app, "sam").post("/api/alerts/mark-all-read")
    login(app, "admin", "admin").post("/api/alerts/mark-all-read")
    nina_alert = Alert.query.filter_by(user_id=team["netadmin"].id).one()
    assert nina_alert.is_read is False
    assert Alert.query.filter_by(user_id=team["sysadmin"].id).one().is_read is True


# ---------- admin controls ----------

def test_admin_reassign_moves_incident_and_alert(app, team):
    inc = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.1")])[0]
    login(app, "sam").post("/api/alerts/mark-all-read")
    admin = login(app, "admin", "admin")
    admin.post(f"/incidents/{inc.id}/reassign", data={"user_id": team["analyst"].id})

    inc = db.session.get(Incident, inc.id)
    assert inc.assigned_to.username == "ana"
    alert = inc.alerts.first()
    assert alert.user_id == team["analyst"].id and alert.is_read is False   # new owner is told
    assert AuditLog.query.filter_by(action="INCIDENT_ASSIGNED", entity_id=inc.id).count() == 1
    assert login(app, "sam").get(f"/incidents/{inc.id}").status_code == 404


def test_team_member_cannot_reassign(app, team):
    inc = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.1")])[0]
    login(app, "sam").post(f"/incidents/{inc.id}/reassign", data={"user_id": team["analyst"].id})
    assert db.session.get(Incident, inc.id).assigned_to.username == "sam"


def test_admin_creates_team_member_and_changes_rules(app):
    admin = login(app, "admin", "admin")
    admin.post("/team/users", data={"username": "newbie", "password": "short", "position": "SOC Analyst"})
    assert User.query.filter_by(username="newbie").first() is None   # password too short
    admin.post("/team/users", data={"username": "newbie", "password": PASSWORD, "position": "SOC Analyst"})
    assert User.query.filter_by(username="newbie").one().role == "SOC Analyst"

    admin.post("/team/rules", data={"rule_BRUTE_FORCE": "SOC Analyst"})
    assert AssignmentRule.query.filter_by(incident_type="BRUTE_FORCE").one().position == "SOC Analyst"
    inc = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.7")])[0]
    assert inc.assigned_to.username == "newbie"


def test_admin_cannot_deactivate_self(app):
    admin_user = User.query.filter_by(username="admin").one()
    login(app, "admin", "admin").post(f"/team/users/{admin_user.id}/toggle")
    assert db.session.get(User, admin_user.id).is_active is True


def test_assign_all_unassigned_for_old_incidents(app):
    inc = AlertManager.process_detections([detection("BRUTE_FORCE", "203.0.113.1")])[0]
    assert inc.assigned_to_id is None        # no team yet
    add_user("sam", "System Administrator")
    login(app, "admin", "admin").post("/team/assign-unassigned")
    assert db.session.get(Incident, inc.id).assigned_to.username == "sam"


# ---------- old database ----------

def test_ensure_schema_adds_columns_to_an_old_database(tmp_path, monkeypatch):
    old_db = tmp_path / "old.db"
    con = sqlite3.connect(old_db)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY)")
    con.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY, source_ip TEXT)")
    con.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, title TEXT)")
    con.execute("INSERT INTO incidents (source_ip) VALUES ('203.0.113.1')")
    con.commit()
    con.close()

    from flask import Flask
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{old_db}"
    db.init_app(app)
    with app.app_context():
        ensure_schema()
        ensure_schema()   # running twice is safe

    con = sqlite3.connect(old_db)
    assert "assigned_to_id" in [r[1] for r in con.execute("PRAGMA table_info(incidents)")]
    assert "user_id" in [r[1] for r in con.execute("PRAGMA table_info(alerts)")]
    assert con.execute("SELECT source_ip, assigned_to_id FROM incidents").fetchall() == [("203.0.113.1", None)]
    con.close()
