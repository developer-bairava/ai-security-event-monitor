"""Turns login events into numbers (features) for the Isolation Forest model.

One row = one source IP during one time window (default 60 minutes).
Only login events are used. Web attacks are handled by the rules in access_analyzer.py.
"""
from collections import defaultdict
from datetime import timedelta

import numpy as np
import pandas as pd

from modules.failed_login import _as_utc, _get

# Event types that describe a login attempt
LOGIN_EVENT_TYPES = {"LOGIN_FAILED", "LOGIN_SUCCESS", "INVALID_USER"}

# The 7 features the model looks at (order matters: the model is trained with this order)
FEATURE_COLUMNS = [
    "attempt_count",           # total login events
    "failed_count",            # failed logins
    "failure_ratio",           # failed / (failed + success)
    "distinct_usernames",      # how many different accounts were tried
    "invalid_user_count",      # tries with usernames that do not exist
    "attempts_per_minute",     # speed
    "night_ratio",             # share of attempts between 00:00 and 05:59 (log's own clock)
    "success_after_failures",  # 1 if a success came after 3+ failures (possible break-in)
]

NIGHT_HOURS = range(0, 6)
FAILURES_BEFORE_SUCCESS = 3


def _window_features(events):
    """Computes the 7 features for one IP's events inside one window (events sorted by time)."""
    failed = sum(1 for e in events if e["event_type"] == "LOGIN_FAILED")
    success = sum(1 for e in events if e["event_type"] == "LOGIN_SUCCESS")
    invalid = sum(1 for e in events if e["event_type"] == "INVALID_USER")
    attempts = len(events)

    minutes = (events[-1]["timestamp"] - events[0]["timestamp"]).total_seconds() / 60.0
    usernames = {e["username"] for e in events if e["username"]}
    night = sum(1 for e in events if e["timestamp"].hour in NIGHT_HOURS)

    # Did a success come after 3 or more failures (counted since the last success)?
    success_after_failures = 0
    failures_in_a_row = 0
    for e in events:
        if e["event_type"] == "LOGIN_FAILED":
            failures_in_a_row += 1
        elif e["event_type"] == "LOGIN_SUCCESS":
            if failures_in_a_row >= FAILURES_BEFORE_SUCCESS:
                success_after_failures = 1
            failures_in_a_row = 0

    return {
        "attempt_count": float(attempts),
        "failed_count": float(failed),
        "failure_ratio": round(failed / (failed + success), 4) if (failed + success) else 0.0,
        "distinct_usernames": float(len(usernames)),
        "invalid_user_count": float(invalid),
        # At least 1 minute, so a burst in the same second does not give "infinite" speed
        "attempts_per_minute": round(attempts / max(1.0, minutes), 2),
        "night_ratio": round(night / attempts, 4),
        "success_after_failures": float(success_after_failures),
    }, {"failed": failed, "success": success, "invalid": invalid, "usernames": sorted(usernames)}


def extract_login_features(log_records, window_minutes=60):
    """Groups login events by IP and time window and returns (feature_df, metadata_list).

    metadata_list[i] describes row i: source_ip, first_detected, last_detected, plus counts.
    """
    events_by_ip = defaultdict(list)
    for log in log_records:
        event_type = _get(log, "event_type")
        ip = _get(log, "source_ip")
        ts = _get(log, "timestamp")
        if event_type in LOGIN_EVENT_TYPES and ip and ts:
            events_by_ip[ip].append({
                "timestamp": _as_utc(ts),
                "event_type": event_type,
                "username": _get(log, "username"),
            })

    window = timedelta(minutes=float(window_minutes))
    rows, metadata = [], []
    for ip, events in events_by_ip.items():
        events.sort(key=lambda e: e["timestamp"])
        # Fixed windows starting at the IP's first event: [start, start + window)
        start = 0
        while start < len(events):
            window_end = events[start]["timestamp"] + window
            end = start
            while end < len(events) and events[end]["timestamp"] < window_end:
                end += 1
            chunk = events[start:end]
            features, counts = _window_features(chunk)
            rows.append(features)
            metadata.append({
                "source_ip": ip,
                "first_detected": chunk[0]["timestamp"],
                "last_detected": chunk[-1]["timestamp"],
                **counts,
            })
            start = end

    return pd.DataFrame(rows, columns=FEATURE_COLUMNS).fillna(0.0), metadata


def generate_synthetic_normal_logins(num_samples=2500, random_seed=42):
    """Makes training data that looks like NORMAL login behaviour (one row = one IP-hour).

    Normal people:
      - 1-6 login attempts in an hour
      - usually no failure; sometimes 1-2 typos, retried quickly (seconds to a few minutes)
      - a few give up after 1-2 failed tries (forgot password)
      - 1 account (sometimes 2), almost never an invalid username
      - mostly daytime; about 8% at night (on-call admins, backups)
      - never 3+ failures followed by a success
    """
    rng = np.random.default_rng(random_seed)
    n = num_samples

    attempts = rng.integers(1, 7, size=n)                                     # 1..6
    typos = rng.choice([0, 1, 2], size=n, p=[0.80, 0.15, 0.05])
    failed = np.minimum(typos, attempts - 1)                                  # keep at least 1 success
    gave_up = rng.random(n) < 0.03                                            # forgot password
    attempts = np.where(gave_up, rng.integers(1, 3, size=n), attempts)
    failed = np.where(gave_up, attempts, failed)
    success = attempts - failed

    # Time between first and last attempt: 0 for a single attempt,
    # a few minutes for typo retries, anything up to an hour otherwise.
    span = np.where(attempts == 1, 0.0,
                    np.where(failed > 0, rng.uniform(0, 3, size=n), rng.uniform(0, 60, size=n)))
    speed = attempts / np.maximum(1.0, span)

    usernames = rng.choice([1, 2], size=n, p=[0.92, 0.08])
    invalid = rng.choice([0, 1], size=n, p=[0.98, 0.02])
    night = np.where(rng.random(n) < 0.08, 1.0, 0.0)

    data = {
        "attempt_count": attempts.astype(float),
        "failed_count": failed.astype(float),
        "failure_ratio": np.round(failed / np.maximum(1, failed + success), 4),
        "distinct_usernames": usernames.astype(float),
        "invalid_user_count": invalid.astype(float),
        "attempts_per_minute": np.round(speed, 2),
        "night_ratio": night,
        "success_after_failures": np.zeros(n),
    }
    return pd.DataFrame(data, columns=FEATURE_COLUMNS)


def generate_synthetic_attack_logins(num_samples, random_seed=7):
    """Makes a few varied ATTACK-like rows. Real logs always contain some attacks,
    so the training data includes a small share of them (see generate_training_data).

    Four kinds, equal share: brute force, credential stuffing, break-in, low-and-slow.
    """
    rng = np.random.default_rng(random_seed)
    kinds = rng.integers(0, 4, size=num_samples)
    rows = []
    for kind in kinds:
        if kind == 0:    # brute force: many fast tries on 1-3 accounts
            attempts = rng.integers(10, 200)
            row = [attempts, rng.uniform(0.9, 1.0), rng.integers(1, 4), rng.integers(0, 6), rng.uniform(2, 60), 0]
        elif kind == 1:  # credential stuffing: many different usernames
            attempts = rng.integers(5, 80)
            users = rng.integers(5, max(6, min(40, attempts)))
            row = [attempts, rng.uniform(0.9, 1.0), users, rng.integers(3, users + 1), rng.uniform(1, 30), 0]
        elif kind == 2:  # break-in: several failures, then a success
            attempts = rng.integers(4, 30)
            row = [attempts, rng.uniform(0.6, 0.97), rng.integers(1, 3), rng.integers(0, 3), rng.uniform(0.5, 20), 1]
        else:            # low-and-slow: a few failures spread over the hour (below rule thresholds)
            attempts = rng.integers(4, 13)
            row = [attempts, 1.0, rng.integers(1, 4), rng.integers(0, 3), rng.uniform(0.05, 0.3), 0]
        night = float(rng.random() < 0.4)
        rows.append({
            "attempt_count": float(row[0]),
            "failed_count": float(round(row[0] * row[1])),
            "failure_ratio": round(float(row[1]), 4),
            "distinct_usernames": float(row[2]),
            "invalid_user_count": float(row[3]),
            "attempts_per_minute": round(float(row[4]), 2),
            "night_ratio": night,
            "success_after_failures": float(row[5]),
        })
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS)


def generate_training_data(num_samples=2500, attack_share=0.02, random_seed=42):
    """Training data = mostly normal behaviour + a small share of attack-like rows.

    The model never sees which rows are attacks (no labels) - it is still unsupervised.
    `attack_share` should match the model's `contamination` setting.
    """
    n_attack = int(round(num_samples * attack_share))
    normal = generate_synthetic_normal_logins(num_samples - n_attack, random_seed=random_seed)
    attacks = generate_synthetic_attack_logins(n_attack, random_seed=random_seed + 1)
    return pd.concat([normal, attacks], ignore_index=True)
