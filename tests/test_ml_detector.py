"""Tests for the login-behaviour features and the Isolation Forest model."""
from datetime import datetime, timedelta, timezone

import joblib
import pytest

from modules.feature_engineering import (
    FEATURE_COLUMNS,
    extract_login_features,
    generate_training_data,
)
from modules.ml_detector import MLAnomalyDetector

BASE = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)


def event(ip, seconds, event_type, username="alice"):
    return {"timestamp": BASE + timedelta(seconds=seconds), "source_ip": ip,
            "event_type": event_type, "username": username}


@pytest.fixture(scope="module")
def detector(tmp_path_factory):
    return MLAnomalyDetector(model_path=tmp_path_factory.mktemp("ml") / "model.joblib")


# ---------------------------------------------------------------- features

def test_feature_values():
    logs = [
        event("1.2.3.4", 0, "LOGIN_FAILED", "root"),
        event("1.2.3.4", 10, "LOGIN_FAILED", "admin"),
        event("1.2.3.4", 20, "INVALID_USER", "test"),
        event("1.2.3.4", 30, "LOGIN_FAILED", "test"),
        event("1.2.3.4", 120, "LOGIN_SUCCESS", "root"),
    ]
    df, meta = extract_login_features(logs)
    assert len(df) == 1
    row = df.iloc[0]
    assert row["attempt_count"] == 5
    assert row["failed_count"] == 3
    assert row["failure_ratio"] == 0.75          # 3 failed / (3 failed + 1 success)
    assert row["distinct_usernames"] == 3        # root, admin, test
    assert row["invalid_user_count"] == 1
    assert row["attempts_per_minute"] == 2.5     # 5 attempts in 2 minutes
    assert row["night_ratio"] == 0.0
    assert row["success_after_failures"] == 1    # success after 3 failures
    assert meta[0]["source_ip"] == "1.2.3.4"


def test_night_ratio():
    night = [{"timestamp": datetime(2026, 12, 18, 3, 0, tzinfo=timezone.utc), "source_ip": "5.5.5.5",
              "event_type": "LOGIN_FAILED", "username": "root"}]
    df, _ = extract_login_features(night)
    assert df.iloc[0]["night_ratio"] == 1.0


def test_web_traffic_gives_no_rows():
    web = [{"timestamp": BASE, "source_ip": "10.0.0.1", "event_type": "HTTP_REQUEST", "username": None}]
    df, meta = extract_login_features(web)
    assert df.empty and meta == []


def test_one_row_per_ip_per_hour():
    logs = [event("9.9.9.9", 0, "LOGIN_FAILED"), event("9.9.9.9", 7200, "LOGIN_FAILED")]
    df, _ = extract_login_features(logs, window_minutes=60)
    assert len(df) == 2


def test_training_data_has_2_percent_attacks():
    df = generate_training_data(num_samples=1000, attack_share=0.02)
    assert list(df.columns) == FEATURE_COLUMNS
    assert len(df) == 1000
    # Only the attack-like rows can have a success after failures
    assert 0 < (df["success_after_failures"] == 1).sum() <= 20


# ---------------------------------------------------------------- model

def flagged_ips(detector, logs):
    return {inc["source_ip"] for inc in detector.analyze_logs(logs)}


def test_flags_fast_brute_force(detector):
    logs = [event("203.0.113.1", i * 5, "LOGIN_FAILED", "root") for i in range(30)]
    assert "203.0.113.1" in flagged_ips(detector, logs)


def test_flags_credential_stuffing(detector):
    names = ["admin", "test", "oracle", "ubuntu", "guest", "support", "pi", "user"]
    logs = []
    for i, name in enumerate(names):
        logs.append(event("203.0.113.2", i * 20, "INVALID_USER", name))
        logs.append(event("203.0.113.2", i * 20 + 2, "LOGIN_FAILED", name))
    assert "203.0.113.2" in flagged_ips(detector, logs)


def test_flags_success_after_many_failures(detector):
    logs = [event("192.0.2.9", i * 15, "LOGIN_FAILED", "deploy") for i in range(8)]
    logs.append(event("192.0.2.9", 130, "LOGIN_SUCCESS", "deploy"))
    assert "192.0.2.9" in flagged_ips(detector, logs)


def test_does_not_flag_normal_users(detector):
    logs = [
        # one typo, then success a few seconds later
        event("10.0.0.22", 0, "LOGIN_FAILED", "bob"),
        event("10.0.0.22", 9, "LOGIN_SUCCESS", "bob"),
        # a normal morning login
        event("10.0.0.15", 0, "LOGIN_SUCCESS", "alice"),
        # a few successful logins spread over the hour
        event("10.0.0.40", 0, "LOGIN_SUCCESS", "carol"),
        event("10.0.0.40", 1500, "LOGIN_SUCCESS", "carol"),
        event("10.0.0.40", 3000, "LOGIN_SUCCESS", "carol"),
    ]
    assert flagged_ips(detector, logs) == set()


def test_one_incident_per_ip(detector):
    # Two separate attack bursts, 3 hours apart = two anomalous windows, but ONE incident
    logs = [event("203.0.113.3", i * 3, "LOGIN_FAILED", "root") for i in range(40)]
    logs += [event("203.0.113.3", 10800 + i * 3, "LOGIN_FAILED", "root") for i in range(40)]
    incidents = [i for i in detector.analyze_logs(logs) if i["source_ip"] == "203.0.113.3"]
    assert len(incidents) == 1
    assert incidents[0]["incident_type"] == "ML_ANOMALY"
    assert "login attempts" in incidents[0]["description"]


def test_save_and_load(tmp_path):
    path = tmp_path / "model.joblib"
    MLAnomalyDetector(model_path=path)
    bundle = joblib.load(path)
    assert bundle["features"] == FEATURE_COLUMNS and bundle["version"] == 2
    assert MLAnomalyDetector(model_path=path).model is not None


def test_old_model_file_is_retrained(tmp_path):
    """A model saved by the old web-traffic version must not crash the app."""
    path = tmp_path / "model.joblib"
    joblib.dump({"model": None, "features": ["total_request_count", "http_error_ratio"]}, path)
    detector = MLAnomalyDetector(model_path=path)
    assert joblib.load(path)["features"] == FEATURE_COLUMNS
    assert detector.analyze_logs([event("1.1.1.1", 0, "LOGIN_SUCCESS")]) == []
