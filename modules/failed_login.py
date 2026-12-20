"""Brute-force login detection (rule-based).

Rule (same idea as Fail2ban's default): if one IP address has
`threshold` failed logins within `time_window_seconds`, raise an incident.

Default: 5 failed logins within 600 seconds (10 minutes).
"""
from collections import defaultdict
from datetime import timedelta, timezone


def _get(item, field):
    """Reads a field from a dict (newly parsed record) or a Log database object."""
    if isinstance(item, dict):
        return item.get(field)
    return getattr(item, field, None)


def _as_utc(dt):
    """SQLite gives back dates without a timezone. Treat those as UTC so all dates can be compared."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class FailedLoginDetector:
    """Detects brute-force login attacks with a sliding time window."""

    def __init__(self, threshold=5, time_window_seconds=600, severity="HIGH"):
        self.threshold = int(threshold)
        self.time_window = timedelta(seconds=int(time_window_seconds))
        self.severity = severity

    def analyze(self, log_records):
        """Returns a list of BRUTE_FORCE incident dicts (one per attack, per IP)."""
        # Step 1: keep only failed logins, grouped by source IP
        failures_by_ip = defaultdict(list)
        for log in log_records:
            if _get(log, "event_type") == "LOGIN_FAILED" and _get(log, "source_ip") and _get(log, "timestamp"):
                failures_by_ip[_get(log, "source_ip")].append(log)

        incidents = []
        for ip, failures in failures_by_ip.items():
            failures.sort(key=lambda item: _as_utc(_get(item, "timestamp")))
            incidents.extend(self._find_attacks(ip, failures))
        return incidents

    def _find_attacks(self, ip, failures):
        """Step 2: slide a time window over one IP's failures (already sorted by time)."""
        times = [_as_utc(_get(item, "timestamp")) for item in failures]
        incidents = []
        start = 0
        i = 0
        while i < len(times):
            # Move the window start forward until the window is no longer than time_window
            while times[i] - times[start] > self.time_window:
                start += 1

            if i - start + 1 >= self.threshold:
                # Threshold reached. The attack continues while the next failure
                # comes within time_window of the previous one; count all of them
                # as ONE attack so we raise one incident, not many.
                end = i
                while end + 1 < len(times) and times[end + 1] - times[end] <= self.time_window:
                    end += 1
                incidents.append(self._make_incident(ip, failures[start:end + 1], times[start], times[end]))
                start = i = end + 1
                continue
            i += 1
        return incidents

    def _make_incident(self, ip, attempts, first_time, last_time):
        usernames = sorted({_get(item, "username") for item in attempts if _get(item, "username")})
        targets = f" Target username(s): {', '.join(usernames)}." if usernames else ""
        window_secs = int(self.time_window.total_seconds())
        return {
            "source_ip": ip,
            "incident_type": "BRUTE_FORCE",
            "severity": self.severity,
            "detection_method": "RULE_BASED",
            "description": (
                f"Possible brute-force login attack detected from {ip}. "
                f"{len(attempts)} failed login attempts between "
                f"{first_time:%Y-%m-%d %H:%M:%S} and {last_time:%H:%M:%S} "
                f"(rule: {self.threshold} failures within {window_secs}s).{targets}"
            ),
            "observed_value": str(len(attempts)),
            "threshold_value": str(self.threshold),
            "first_detected": first_time,
            "last_detected": last_time,
        }
