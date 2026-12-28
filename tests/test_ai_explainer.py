"""
Tests for the optional "Explain with AI" feature.
The real AI service is never called: post_chat_completion is replaced with a fake.
"""
import io
import urllib.error
from datetime import datetime, timedelta

import pytest

from app import create_app
from database.db import db
from database.models import AuditLog, Incident, IncidentNote, Log, User
from modules import ai_explainer
from modules.ai_explainer import (
    AI_AUTHOR_NAME,
    AIExplanationError,
    PrivacyMasker,
    build_incident_summary,
    explain_incident,
)

START = datetime(2026, 12, 20, 9, 0, 0)
ENABLED_CONFIG = {
    "AI_EXPLAIN_ENABLED": True,
    "AI_API_KEY": "test-key",
    "AI_API_BASE_URL": "https://example.invalid/v1",
    "AI_MODEL": "test-model",
    "AI_TIMEOUT_SECONDS": 5,
}


def fake_reply(text):
    return {"choices": [{"message": {"content": text}}]}


def make_incident(source_ip="203.0.113.45"):
    return Incident(
        incident_type="BRUTE_FORCE",
        source_ip=source_ip,
        severity="HIGH",
        detection_method="RULE_BASED",
        description=f"6 failed logins from {source_ip} for user root within 10 minutes; server 10.0.0.5",
        observed_value="6",
        threshold_value="5",
        first_detected=START,
        last_detected=START + timedelta(minutes=2),
        status="Open",
    )


def make_logs(source_ip="203.0.113.45"):
    logs = []
    for i, user in enumerate(["root", "root", "alice", "admin"]):
        logs.append(Log(
            timestamp=START + timedelta(seconds=20 * i),
            source_ip=source_ip,
            username=user,
            event_type="LOGIN_FAILED",
            raw_message=f"Dec 20 09:00:0{i} web-prod-01 sshd[1]: Failed password for {user} from {source_ip}",
        ))
    return logs


# ---------- privacy filter ----------

def test_masker_hides_internal_ips_and_keeps_public_ones():
    masker = PrivacyMasker()
    text = masker.mask("from 10.0.0.15 and 192.168.1.9 and 172.20.3.4 to 203.0.113.45, again 10.0.0.15")
    assert "10.0.0.15" not in text and "192.168.1.9" not in text and "172.20.3.4" not in text
    assert "203.0.113.45" in text
    # the same IP always gets the same placeholder
    assert text.count("[internal-ip-1]") == 2
    # 172.32.x is NOT in the private 172.16-31 range
    assert "172.32.0.1" in PrivacyMasker().mask("172.32.0.1")


def test_masker_hides_usernames_as_whole_words():
    masker = PrivacyMasker(usernames=["root", "admin", None])
    text = masker.mask("user=root user=admin path=/administrator /admin/login admin.php rooted. Users: root, admin.")
    assert "user=[user-" in text
    assert "root " not in text and "admin " not in text and "admin." not in text.replace("admin.php", "")
    assert "/administrator" in text and "/admin/login" in text and "admin.php" in text and "rooted" in text


def test_summary_sent_to_ai_contains_no_private_data():
    summary = build_incident_summary(make_incident(), make_logs())
    for secret in ["root", "alice", "admin", "10.0.0.5", "web-prod-01", "sshd"]:
        assert secret not in summary
    assert "203.0.113.45" in summary
    assert "BRUTE_FORCE" in summary
    assert "[user-" in summary


def test_usernames_only_in_description_or_older_logs_are_hidden():
    incident = make_incident()
    incident.description += ". Target username(s): oracle, ubuntu."
    # 15 logs: "postgres" only appears in the 12th, which is not listed
    logs = make_logs() * 2 + make_logs()[:3]
    logs.insert(11, Log(timestamp=START, source_ip="203.0.113.45", username="postgres", event_type="LOGIN_FAILED"))
    incident.description += " Also saw postgres."
    summary = build_incident_summary(incident, logs)
    for secret in ["oracle", "ubuntu", "postgres", "root"]:
        assert secret not in summary
    assert summary.count("\n- ") == 10  # only 10 log lines are sent


def test_ml_contamination_is_not_called_a_threshold():
    incident = make_incident()
    incident.detection_method = "MACHINE_LEARNING"
    incident.threshold_value = "Contamination: 0.02"
    summary = build_incident_summary(incident, [])
    assert "Model setting: Contamination: 0.02 (not a score threshold)" in summary
    assert "Rule threshold" not in summary


def test_internal_attacker_ip_is_hidden_too():
    summary = build_incident_summary(make_incident("192.168.1.99"), make_logs("192.168.1.99"))
    assert "192.168.1.99" not in summary
    assert "[internal-ip-1]" in summary


# ---------- calling the AI ----------

def test_explain_incident_returns_text_and_sends_masked_prompt(monkeypatch):
    sent = {}

    def fake_post(base_url, api_key, payload, timeout):
        sent.update(base_url=base_url, api_key=api_key, payload=payload)
        return fake_reply("<think>hidden</think>  Someone tried to guess passwords.  ")

    monkeypatch.setattr(ai_explainer, "post_chat_completion", fake_post)
    answer = explain_incident(make_incident(), make_logs(), ENABLED_CONFIG)

    assert answer == "Someone tried to guess passwords."
    assert sent["api_key"] == "test-key"
    assert sent["payload"]["model"] == "test-model"
    user_message = sent["payload"]["messages"][1]["content"]
    assert "root" not in user_message and "10.0.0.5" not in user_message


def test_turned_off_or_no_key_gives_friendly_error(monkeypatch):
    monkeypatch.setattr(ai_explainer, "post_chat_completion", lambda *a: pytest.fail("must not call the API"))
    with pytest.raises(AIExplanationError, match="turned off"):
        explain_incident(make_incident(), [], {**ENABLED_CONFIG, "AI_EXPLAIN_ENABLED": False})
    with pytest.raises(AIExplanationError, match="No AI API key"):
        explain_incident(make_incident(), [], {**ENABLED_CONFIG, "AI_API_KEY": ""})


@pytest.mark.parametrize("error, expected", [
    (urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO()), "rejected the API key"),
    (urllib.error.HTTPError("u", 429, "Too Many", {}, io.BytesIO()), "free AI limit"),
    (urllib.error.HTTPError("u", 500, "Server", {}, io.BytesIO()), "HTTP 500"),
    (urllib.error.URLError("no route"), "internet"),
    (TimeoutError(), "internet"),
])
def test_network_problems_give_friendly_errors(monkeypatch, error, expected):
    def fake_post(*args):
        raise error

    monkeypatch.setattr(ai_explainer, "post_chat_completion", fake_post)
    with pytest.raises(AIExplanationError, match=expected):
        explain_incident(make_incident(), [], ENABLED_CONFIG)


def test_empty_answer_is_an_error(monkeypatch):
    monkeypatch.setattr(ai_explainer, "post_chat_completion", lambda *a: fake_reply("   "))
    with pytest.raises(AIExplanationError, match="empty"):
        explain_incident(make_incident(), [], ENABLED_CONFIG)


# ---------- the button in the web app ----------

@pytest.fixture
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        user = User(username="admin", role="Administrator")
        user.set_password("admin")
        db.session.add(user)
        db.session.add(make_incident())
        db.session.add_all(make_logs())
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    client = app.test_client()
    client.post("/login", data={"username": "admin", "password": "admin"})
    return client


def test_button_hidden_when_feature_is_off(client):
    page = client.get("/incidents/1").get_data(as_text=True)
    assert "Explain with AI" in page  # the hint text
    assert "/incidents/1/explain" not in page


def test_button_saves_ai_note_and_audit(client, app, monkeypatch):
    app.config.update(ENABLED_CONFIG)
    monkeypatch.setattr(ai_explainer, "post_chat_completion",
                        lambda *a: fake_reply("An outside computer tried many passwords. Block it."))

    page = client.get("/incidents/1").get_data(as_text=True)
    assert "/incidents/1/explain" in page

    res = client.post("/incidents/1/explain", follow_redirects=True)
    html = res.get_data(as_text=True)
    assert res.status_code == 200
    assert "AI-generated" in html
    assert "An outside computer tried many passwords." in html

    note = IncidentNote.query.filter_by(incident_id=1).one()
    assert note.author_username == AI_AUTHOR_NAME
    assert note.note.startswith("[AI-generated - verify before acting]")
    assert AuditLog.query.filter_by(action="AI_EXPLANATION_ADDED").count() == 1


def test_button_failure_shows_message_and_saves_nothing(client, app, monkeypatch):
    app.config.update(ENABLED_CONFIG)

    def fake_post(*args):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(ai_explainer, "post_chat_completion", fake_post)
    res = client.post("/incidents/1/explain", follow_redirects=True)
    assert res.status_code == 200
    assert "AI explanation unavailable" in res.get_data(as_text=True)
    assert IncidentNote.query.count() == 0
