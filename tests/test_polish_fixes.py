"""Sprint 5 bug fixes: report audit id, sort by severity, pagination beyond page 7."""
import re
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from database.db import db
from database.models import Alert, AuditLog, Incident, Log, ReportHistory, User

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def app(tmp_path):
    app = create_app("testing")
    app.config["REPORT_FOLDER"] = tmp_path / "reports"
    with app.app_context():
        db.create_all()
        user = User(username="admin", role="Administrator")
        user.set_password("admin")
        db.session.add(user)
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": "admin"})
    return client


def add_incident(severity, minutes_ago, ip="203.0.113.1"):
    db.session.add(Incident(
        incident_type="BRUTE_FORCE", source_ip=ip, severity=severity, detection_method="RULE_BASED",
        description=f"{severity} test", first_detected=NOW - timedelta(minutes=minutes_ago),
        last_detected=NOW - timedelta(minutes=minutes_ago), status="Open",
    ))


def test_report_audit_entry_points_to_the_report(client):
    res = client.post("/reports/generate", data={"report_type": "CSV"}, follow_redirects=True)
    assert res.status_code == 200
    report = ReportHistory.query.one()
    audit = AuditLog.query.filter_by(action="REPORT_GENERATED").one()
    assert audit.entity_id is not None
    assert audit.entity_id == report.id


def test_sort_by_severity_puts_critical_first(client):
    # Inserted in a mixed order, newest = LOW
    for severity, minutes_ago in [("MEDIUM", 40), ("CRITICAL", 30), ("LOW", 1), ("HIGH", 20), ("CRITICAL", 5)]:
        add_incident(severity, minutes_ago)
    db.session.commit()

    html = client.get("/incidents?sort_by=severity").get_data(as_text=True)
    found = re.findall(r"(CRITICAL|HIGH|MEDIUM|LOW) test", html)
    # each description appears twice per row (text + tooltip), so remove repeats next to each other
    order = found[::2]
    assert len(found) == 10
    assert order == ["CRITICAL", "CRITICAL", "HIGH", "MEDIUM", "LOW"]


def page_links(html, endpoint):
    return sorted({int(n) for n in re.findall(rf'href="/{endpoint}\?[^"]*page=(\d+)', html)})


def test_pagination_reaches_pages_after_7(client):
    # 20 pages of incidents (15 per page)
    for i in range(300):
        add_incident("LOW", i, ip=f"203.0.113.{i % 250}")
    db.session.commit()

    first = client.get("/incidents").get_data(as_text=True)
    assert 20 in page_links(first, "incidents")  # last page is reachable
    assert "&hellip;" in first

    middle = client.get("/incidents?page=10").get_data(as_text=True)
    links = page_links(middle, "incidents")
    assert {1, 9, 11, 20} <= set(links)


def test_logs_and_alerts_pagination_also_reach_the_last_page(client):
    for i in range(500):
        db.session.add(Log(timestamp=NOW - timedelta(seconds=i), source_ip="203.0.113.5",
                           event_type="LOGIN_FAILED", raw_message=f"line {i}"))
        db.session.add(Alert(title=f"Alert {i}", message="m", severity="LOW", source_ip="203.0.113.5"))
    db.session.commit()

    for endpoint in ["logs", "alerts"]:
        html = client.get(f"/{endpoint}").get_data(as_text=True)
        links = page_links(html, endpoint)
        assert max(links) > 7, endpoint
