"""End-to-end checks: upload SSH logs -> incident -> alert -> incident page."""
import io
import pytest
from app import create_app
from database.db import db
from database.models import Alert, Incident, User
from database.seed import seed_database


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "admin")
    app = create_app("testing")
    app.config["UPLOAD_FOLDER"] = tmp_path / "uploads"
    app.config["ML_MODEL_PATH"] = tmp_path / "model.joblib"
    with app.app_context():
        db.create_all()
        seed_database()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": "admin"})
    return client


def ssh_failures(ip, start_minute, count, gap_seconds=20):
    lines = []
    for k in range(count):
        total = start_minute * 60 + k * gap_seconds
        lines.append(f"Dec 18 09:{total // 60:02d}:{total % 60:02d} web01 sshd[{100 + k}]: "
                     f"Failed password for root from {ip} port {40000 + k} ssh2")
    return "\n".join(lines) + "\n"


def upload(client, name, text):
    return client.post("/upload", data={"log_file": (io.BytesIO(text.encode()), name)},
                       content_type="multipart/form-data", follow_redirects=True)


def brute_force_incidents(ip):
    return Incident.query.filter_by(source_ip=ip, incident_type="BRUTE_FORCE").all()


def test_ssh_attack_creates_incident_alert_and_shows_lines(client, app):
    res = upload(client, "auth.log", ssh_failures("203.0.113.45", 10, 7))
    assert res.status_code == 200

    with app.app_context():
        incidents = brute_force_incidents("203.0.113.45")
        assert len(incidents) == 1
        incident = incidents[0]
        assert incident.severity == "HIGH"
        assert incident.observed_value == "7"
        alert = Alert.query.filter_by(incident_id=incident.id).one()
        assert alert.severity == "HIGH"
        incident_id = incident.id

    # Alerts page and incident page show it, with the original SSH lines
    assert b"203.0.113.45" in client.get("/alerts").data
    page = client.get(f"/incidents/{incident_id}").data.decode()
    assert "Failed password for root from 203.0.113.45" in page


def test_attack_split_across_two_uploads_is_detected(client, app):
    # 3 failures in the first file, 3 in the second, 2 minutes later.
    # Neither file alone reaches 5, but together they do.
    upload(client, "auth_part1.log", ssh_failures("198.51.100.9", 10, 3))
    with app.app_context():
        assert brute_force_incidents("198.51.100.9") == []

    upload(client, "auth_part2.log", ssh_failures("198.51.100.9", 12, 3))
    with app.app_context():
        incidents = brute_force_incidents("198.51.100.9")
        assert len(incidents) == 1
        assert incidents[0].observed_value == "6"


def test_continuing_attack_updates_existing_incident(client, app):
    upload(client, "a.log", ssh_failures("192.0.2.50", 10, 5))
    upload(client, "b.log", ssh_failures("192.0.2.50", 13, 4))
    with app.app_context():
        incidents = brute_force_incidents("192.0.2.50")
        assert len(incidents) == 1            # no duplicate incident
        assert incidents[0].observed_value == "9"
        assert Alert.query.filter_by(incident_id=incidents[0].id).count() == 1


def test_ml_does_not_flag_normal_users_in_ssh_sample(client, app):
    """Sprint 4: the login-behaviour model must not raise false alarms on normal users."""
    from pathlib import Path
    sample = Path(__file__).resolve().parent.parent / "sample_logs" / "ssh_bruteforce_auth.log"
    upload(client, "ssh_bruteforce_auth.log", sample.read_text())
    with app.app_context():
        ml_ips = {i.source_ip for i in Incident.query.filter_by(incident_type="ML_ANOMALY").all()}
        assert "10.0.0.15" not in ml_ips
        assert "10.0.0.22" not in ml_ips
        assert "203.0.113.45" in ml_ips          # the big attack is flagged
        # at most one ML incident per IP
        assert Incident.query.filter_by(incident_type="ML_ANOMALY", source_ip="203.0.113.45").count() == 1
