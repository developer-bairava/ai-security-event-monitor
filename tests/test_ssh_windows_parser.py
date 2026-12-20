"""Tests for the SSH auth.log parser, the Windows 4624/4625 parser and the date fix."""
from datetime import datetime, timezone
from pathlib import Path

from modules.log_parser import LogParser, parse_syslog_timestamp, parse_timestamp

SAMPLES = Path(__file__).resolve().parent.parent / "sample_logs"


# ---------------------------------------------------------------- SSH

def test_ssh_failed_password():
    line = "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 173.234.31.186 port 38926 ssh2"
    records = LogParser.parse_ssh_line(line)
    assert len(records) == 1
    r = records[0]
    assert r["event_type"] == "LOGIN_FAILED"
    assert r["event_category"] == "AUTHENTICATION"
    assert r["source_ip"] == "173.234.31.186"
    assert r["username"] == "root"
    assert r["timestamp"].month == 12 and r["timestamp"].day == 10
    assert r["timestamp"].year != 1900


def test_ssh_failed_password_for_invalid_user():
    line = "Dec 10 07:02:47 LabSZ sshd[24203]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2"
    r = LogParser.parse_ssh_line(line)[0]
    assert r["event_type"] == "LOGIN_FAILED"
    assert r["username"] == "webmaster"


def test_ssh_invalid_user():
    line = "Dec 10 06:55:48 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186"
    r = LogParser.parse_ssh_line(line)[0]
    # Not counted as LOGIN_FAILED, because sshd also logs a "Failed password" line for the same try
    assert r["event_type"] == "INVALID_USER"
    assert r["username"] == "webmaster"


def test_ssh_accepted_password_and_publickey():
    pw = LogParser.parse_ssh_line("Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2")[0]
    assert pw["event_type"] == "LOGIN_SUCCESS" and pw["username"] == "fztu"

    key = LogParser.parse_ssh_line(
        "Dec 18 08:58:10 web01 sshd[3101]: Accepted publickey for alice from 10.0.0.15 port 51522 ssh2: RSA SHA256:abc"
    )[0]
    assert key["event_type"] == "LOGIN_SUCCESS" and key["source_ip"] == "10.0.0.15"


def test_ssh_message_repeated_counts_every_try():
    line = "Dec 10 10:00:00 LabSZ sshd[1]: message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]"
    records = LogParser.parse_ssh_line(line)
    assert len(records) == 5
    assert all(r["event_type"] == "LOGIN_FAILED" for r in records)


def test_ssh_unimportant_lines_are_skipped_not_invalid():
    line = "Dec 10 06:55:48 LabSZ sshd[24200]: Connection closed by 173.234.31.186 [preauth]"
    assert LogParser.parse_ssh_line(line) == []


def test_non_ssh_line_returns_none():
    assert LogParser.parse_ssh_line('10.0.0.1 - - [24/Feb/2026:18:21:40 +0000] "GET / HTTP/1.1" 200 12') is None


def test_ssh_iso_timestamp():
    line = "2026-12-18T09:15:02.123456+05:30 web01 sshd[3120]: Failed password for root from 203.0.113.45 port 40100 ssh2"
    r = LogParser.parse_ssh_line(line)[0]
    assert r["timestamp"].year == 2026 and r["timestamp"].hour == 9


def test_ssh_sample_file():
    content = (SAMPLES / "ssh_bruteforce_auth.log").read_text()
    records, errors, total, parsed, invalid = LogParser.parse_file_content(content, "ssh_bruteforce_auth.log")
    assert invalid == 0 and errors == []
    failed_from_attacker = [r for r in records if r["event_type"] == "LOGIN_FAILED" and r["source_ip"] == "203.0.113.45"]
    assert len(failed_from_attacker) == 17   # 10 single lines + "repeated 3 times" + 4 invalid users
    assert any(r["event_type"] == "LOGIN_SUCCESS" and r["username"] == "deploy" for r in records)


# ---------------------------------------------------------------- Windows

def test_windows_powershell_csv():
    content = (
        "TimeCreated,EventID,TargetUserName,IpAddress,LogonType\n"
        "2026-12-18 13:05:00,4625,Administrator,203.0.113.99,10\n"
        "2026-12-18 13:05:11,4624,priya,10.0.0.31,3\n"
        "2026-12-18 13:06:00,4672,priya,-,\n"        # other event id -> skipped
        "2026-12-18 13:07:00,4624,SYSTEM,-,5\n"       # no network address -> skipped
    )
    records, errors, total, parsed, invalid = LogParser.parse_file_content(content, "windows.csv")
    assert total == 4 and parsed == 2 and invalid == 0
    assert records[0]["event_type"] == "LOGIN_FAILED"
    assert records[0]["username"] == "Administrator"
    assert records[0]["source_ip"] == "203.0.113.99"
    assert "Windows Event 4625" in records[0]["raw_message"]
    assert "logon type 10" in records[0]["raw_message"]
    assert records[1]["event_type"] == "LOGIN_SUCCESS"


def test_windows_event_viewer_csv_with_message_text():
    """Event Viewer "Save as CSV": the details are inside a long message column with no header."""
    message = (
        "An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\n\n"
        "Logon Type:\t\t\t3\n\nAccount For Which Logon Failed:\n\tSecurity ID:\t\tNULL SID\n"
        "\tAccount Name:\t\tadministrator\n\tAccount Domain:\t\tWIN-PC\n\n"
        "Network Information:\n\tWorkstation Name:\tKALI\n\tSource Network Address:\t198.51.100.7\n\tSource Port:\t\t0"
    )
    content = (
        "Keywords,Date and Time,Source,Event ID,Task Category\n"
        f'Audit Failure,12/20/2026 10:15:32 AM,Microsoft-Windows-Security-Auditing,4625,Logon,"{message}"\n'
    )
    records, errors, total, parsed, invalid = LogParser.parse_file_content(content, "Security.csv")
    assert parsed == 1 and errors == []
    r = records[0]
    assert r["event_type"] == "LOGIN_FAILED"
    assert r["username"] == "administrator"
    assert r["source_ip"] == "198.51.100.7"
    assert r["timestamp"] == datetime(2026, 12, 20, 10, 15, 32, tzinfo=timezone.utc)


def test_windows_sample_file():
    content = (SAMPLES / "windows_security.csv").read_text()
    records, errors, total, parsed, invalid = LogParser.parse_file_content(content, "windows_security.csv")
    assert invalid == 0
    failed = [r for r in records if r["event_type"] == "LOGIN_FAILED" and r["source_ip"] == "203.0.113.99"]
    assert len(failed) == 12


# ---------------------------------------------------------------- Date fix

def test_syslog_date_gets_current_year():
    now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    assert parse_syslog_timestamp("Dec 10 06:55:46", now=now).year == 2026


def test_syslog_date_in_future_means_last_year():
    # A "Dec 31" line read on 2 January belongs to the previous year
    now = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)
    assert parse_syslog_timestamp("Dec 31 23:59:00", now=now).year == 2026


def test_unreadable_date_returns_none():
    assert parse_timestamp("not a date") is None
    assert parse_timestamp("") is None
    assert parse_timestamp(None) is None


def test_line_with_bad_date_is_invalid():
    content = "timestamp,source_ip,username,event_type\nyesterday-ish,10.0.0.1,bob,LOGIN_FAILED\n"
    records, errors, total, parsed, invalid = LogParser.parse_file_content(content, "bad.csv")
    assert parsed == 0 and invalid == 1
    assert "Unreadable date" in errors[0]
