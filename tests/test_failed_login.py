from datetime import datetime, timezone, timedelta
from modules.failed_login import FailedLoginDetector

BASE = datetime(2026, 2, 24, 12, 0, 0, tzinfo=timezone.utc)


def failures(ip, seconds_list, username="admin"):
    """Makes failed-login records at BASE + each number of seconds."""
    return [
        {"timestamp": BASE + timedelta(seconds=s), "source_ip": ip, "username": username, "event_type": "LOGIN_FAILED"}
        for s in seconds_list
    ]


def test_default_rule_is_5_failures_in_10_minutes():
    detector = FailedLoginDetector()
    assert detector.threshold == 5
    assert detector.time_window == timedelta(seconds=600)


def test_failed_login_brute_force_detected():
    detector = FailedLoginDetector(threshold=5, time_window_seconds=60)
    logs = [
        {"timestamp": BASE + timedelta(seconds=i * 5), "source_ip": "192.168.1.100",
         "username": f"user_{i}", "event_type": "LOGIN_FAILED"}
        for i in range(6)
    ]
    incidents = detector.analyze(logs)
    assert len(incidents) == 1
    assert incidents[0]["source_ip"] == "192.168.1.100"
    assert incidents[0]["incident_type"] == "BRUTE_FORCE"
    assert incidents[0]["severity"] == "HIGH"
    assert int(incidents[0]["observed_value"]) == 6


def test_failed_login_below_threshold():
    detector = FailedLoginDetector()
    assert detector.analyze(failures("192.168.1.100", [0, 5, 10])) == []


def test_slow_attack_inside_10_minutes_is_detected():
    # 5 failures, 2 minutes apart = 8 minutes total. Missed by the old 60 s rule, caught by 600 s.
    logs = failures("203.0.113.5", [0, 120, 240, 360, 480])
    assert FailedLoginDetector(time_window_seconds=60).analyze(logs) == []
    assert len(FailedLoginDetector().analyze(logs)) == 1


def test_failures_spread_over_more_than_10_minutes_not_detected():
    # 5 failures, 3 minutes apart = 12 minutes. Never 5 inside one 10-minute window.
    logs = failures("198.51.100.23", [0, 180, 360, 540, 720])
    assert FailedLoginDetector().analyze(logs) == []


def test_one_long_attack_gives_one_incident():
    # 20 failures, 6 seconds apart: one attack, so one incident with all 20 counted
    incidents = FailedLoginDetector().analyze(failures("203.0.113.45", range(0, 120, 6)))
    assert len(incidents) == 1
    assert incidents[0]["observed_value"] == "20"


def test_two_attacks_with_a_long_gap_give_two_incidents():
    first = list(range(0, 50, 10))                 # 5 failures in the first minute
    second = [3600 + s for s in range(0, 50, 10)]  # 5 more one hour later
    incidents = FailedLoginDetector().analyze(failures("203.0.113.45", first + second))
    assert len(incidents) == 2


def test_each_ip_is_counted_separately():
    logs = failures("10.0.0.1", [0, 10, 20]) + failures("10.0.0.2", [0, 10, 20])
    assert FailedLoginDetector().analyze(logs) == []


def test_dates_with_and_without_timezone_can_be_mixed():
    # Dates read back from SQLite have no timezone; new records do. Both must work together.
    naive = [{"timestamp": (BASE + timedelta(seconds=s)).replace(tzinfo=None), "source_ip": "10.9.9.9",
              "username": "root", "event_type": "LOGIN_FAILED"} for s in (0, 10, 20)]
    aware = failures("10.9.9.9", [30, 40], username="root")
    assert len(FailedLoginDetector().analyze(naive + aware)) == 1


def test_usernames_listed_in_description():
    logs = failures("10.1.1.1", [0, 5, 10], "root") + failures("10.1.1.1", [15, 20], "oracle")
    desc = FailedLoginDetector().analyze(logs)[0]["description"]
    assert "oracle, root" in desc
    assert "5 failures within 600s" in desc
