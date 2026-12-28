"""
AI explanations for incidents (Stage 2 enhancement, Sprint 4.5).

What this does:
    Takes ONE incident plus a few of its log lines, hides private data,
    and asks a free LLM API (Groq by default) to explain it in plain English.

What this does NOT do:
    It does not detect anything. Detection stays local (rules + Isolation Forest).
    The AI only writes an explanation, and the user must verify it.

Privacy:
    Before anything is sent, internal IP addresses (10.x, 172.16-31.x, 192.168.x,
    127.x, 169.254.x) and usernames are replaced with placeholders such as
    [internal-ip-1] and [user-1]. Raw log lines and host names are never sent,
    only a short summary (time, event type, masked user, status, path).

The API is "OpenAI-compatible", so another provider can be used by changing
AI_API_BASE_URL and AI_MODEL in .env. No extra Python package is needed:
we use urllib from the standard library.
"""

import ipaddress
import json
import re
import urllib.error
import urllib.request

AI_AUTHOR_NAME = "AI Assistant"
AI_NOTE_LABEL = "AI-generated - verify before acting"
MAX_LOG_LINES = 10

INTERNAL_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
]

IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# The brute-force rule writes "Target username(s): admin, root." in its description
TARGET_USERS_REGEX = re.compile(r"Target username\(s\):\s*([^\n]+?)\.?\s*$", re.MULTILINE)

SYSTEM_PROMPT = (
    "You are a friendly security analyst helping a junior system administrator. "
    "Explain the security incident below in plain, simple English in 3 or 4 short sentences: "
    "1) what happened, 2) why it looks suspicious, 3) what the admin should check or do next. "
    "Use only the facts given. Do not invent numbers, names or events. "
    "Private details are hidden as placeholders like [internal-ip-1] or [user-1]; "
    "keep using those placeholders. For MACHINE_LEARNING detections, an anomaly score below 0 "
    "means unusual; contamination is a training setting, not a score threshold. "
    "Do not use markdown headings or bullet points."
)


class AIExplanationError(Exception):
    """A friendly error message that can be shown to the user as it is."""


def is_internal_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in network for network in INTERNAL_NETWORKS)


class PrivacyMasker:
    """Replaces internal IPs and usernames with stable placeholders."""

    def __init__(self, usernames=()):
        self.ip_map = {}
        self.user_map = {}
        # Longest names first so "admin2" is replaced before "admin"
        for name in sorted({u for u in usernames if u}, key=len, reverse=True):
            self.user_map[name] = f"[user-{len(self.user_map) + 1}]"

    def _ip_placeholder(self, match):
        value = match.group(0)
        if not is_internal_ip(value):
            return value  # public attacker IPs are kept, they are not secret
        if value not in self.ip_map:
            self.ip_map[value] = f"[internal-ip-{len(self.ip_map) + 1}]"
        return self.ip_map[value]

    def mask(self, text):
        if not text:
            return text
        text = IPV4_REGEX.sub(self._ip_placeholder, str(text))
        for name, placeholder in self.user_map.items():
            # Whole words only: "root" is hidden, but not "rooted", "/admin/login" or "admin.php"
            text = re.sub(rf"(?<![\w./-]){re.escape(name)}(?![\w/-]|\.\w)", placeholder, text)
        return text


def _format_time(value):
    return value.strftime("%Y-%m-%d %H:%M:%S") if value else "-"


def usernames_to_hide(incident, logs):
    """Every username we know about for this incident: from its logs and its description."""
    names = {getattr(log, "username", None) for log in logs}
    for match in TARGET_USERS_REGEX.finditer(incident.description or ""):
        names.update(name.strip() for name in match.group(1).split(","))
    return {name for name in names if name}


def build_incident_summary(incident, logs):
    """
    Build the text that will be sent to the AI, with private data masked.
    `logs` should be oldest first. All of them are used to learn which usernames
    to hide, but only the first MAX_LOG_LINES are listed.
    Returns the masked text (so tests and the report can show exactly what is sent).
    """
    logs = list(logs)
    masker = PrivacyMasker(usernames=usernames_to_hide(incident, logs))
    if incident.detection_method == "MACHINE_LEARNING":
        threshold_line = f"Model setting: {incident.threshold_value or 'N/A'} (not a score threshold)"
    else:
        threshold_line = f"Rule threshold: {incident.threshold_value or 'N/A'}"

    lines = [
        f"Incident type: {incident.incident_type}",
        f"Severity: {incident.severity}",
        f"Detected by: {incident.detection_method}",
        f"Source IP: {incident.source_ip}",
        f"Description: {incident.description}",
        f"Observed value: {incident.observed_value or 'N/A'}",
        threshold_line,
        f"First seen: {_format_time(incident.first_detected)}, last seen: {_format_time(incident.last_detected)}",
        "",
        f"Sample log events (up to {MAX_LOG_LINES}):",
    ]
    if not logs:
        lines.append("- none available")
    for log in logs[:MAX_LOG_LINES]:
        parts = [_format_time(log.timestamp), log.event_type]
        if log.username:
            parts.append(f"user={log.username}")
        if log.http_method or log.requested_resource:
            parts.append(f"{log.http_method or ''} {(log.requested_resource or '')[:80]}".strip())
        if log.status_code:
            parts.append(f"status={log.status_code}")
        lines.append("- " + " | ".join(parts))

    return masker.mask("\n".join(lines))


def post_chat_completion(base_url, api_key, payload, timeout):
    """Send one request to an OpenAI-compatible /chat/completions endpoint."""
    request = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "ai-security-monitor/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def _clean_answer(text):
    # Some models write their hidden thinking in <think> tags; remove it.
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.DOTALL)
    return text.strip()


def explain_incident(incident, logs, config):
    """
    Ask the AI to explain an incident. Returns the explanation text.
    Raises AIExplanationError with a friendly message if anything goes wrong.
    """
    if not config.get("AI_EXPLAIN_ENABLED"):
        raise AIExplanationError("AI explanations are turned off. Set AI_EXPLAIN_ENABLED=true in .env.")
    api_key = config.get("AI_API_KEY")
    if not api_key:
        raise AIExplanationError("No AI API key found. Add AI_API_KEY to the .env file.")

    payload = {
        "model": config.get("AI_MODEL"),
        "temperature": 0.2,
        "max_tokens": 700,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_incident_summary(incident, logs)},
        ],
    }

    try:
        data = post_chat_completion(
            config.get("AI_API_BASE_URL"), api_key, payload, config.get("AI_TIMEOUT_SECONDS", 30)
        )
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            raise AIExplanationError("The AI service rejected the API key. Check AI_API_KEY in .env.")
        if error.code == 429:
            raise AIExplanationError("The free AI limit was reached. Please wait a minute and try again.")
        raise AIExplanationError(f"The AI service returned an error (HTTP {error.code}). Try again later.")
    except (urllib.error.URLError, TimeoutError, OSError):
        raise AIExplanationError("Could not reach the AI service. Check the internet connection.")
    except ValueError:
        raise AIExplanationError("The AI service sent a reply that could not be read.")

    try:
        answer = _clean_answer(data["choices"][0]["message"]["content"])
    except (KeyError, IndexError, TypeError):
        answer = ""
    if not answer:
        raise AIExplanationError("The AI service returned an empty answer. Try again.")
    return answer
