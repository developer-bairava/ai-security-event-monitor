import re
import csv
import io
import ipaddress
from datetime import datetime, timedelta, timezone


# Regex for Apache / Nginx Common and Combined Log Formats
# Example: 192.168.1.10 - frank [24/Feb/2026:18:21:40 +0000] "GET /index.html HTTP/1.1" 200 2326 "http://example.com" "Mozilla/5.0..."
APACHE_COMBINED_REGEX = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s*(?P<proto>[^"]+)?"\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)

# Custom log format regex or comma-separated log format
# Example: 2026-02-24 18:21:40, 192.168.1.50, admin, LOGIN_FAILED, "Failed password for admin", 401
CUSTOM_LOG_REGEX = re.compile(
    r'^(?P<time>[\d\-]+[\sT][\d:\.]+Z?)[,\s|]+(?P<ip>[\d\.:a-fA-F]+)[,\s|]+(?:user=(?P<user>\S+)|(?P<user_raw>[^,\|\s]+))?[,\s|]*(?P<event>[A-Z_]+)?[,\s|]*(?:"(?P<msg>[^"]*)"|(?P<msg_raw>[^,\|]*))?(?:[,\s|]+(?P<status>\d{3}))?'
)


# ---------------------------------------------------------------------------
# Linux SSH logs (/var/log/auth.log or /var/log/secure)
# Example: Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 173.234.31.186 port 38926 ssh2
# ---------------------------------------------------------------------------
SSH_LINE_REGEX = re.compile(
    r"^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)"  # date
    r"\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"                          # host, sshd[pid]: message
)
# "message repeated 3 times: [ Failed password for root from 1.2.3.4 port 22 ssh2]"
SSH_REPEATED_REGEX = re.compile(r"^message repeated (?P<count>\d+) times: \[\s*(?P<msg>.*?)\s*\]$")
# The three SSH messages we turn into security events
SSH_FAILED_REGEX = re.compile(
    r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>.*?) from (?P<ip>\S+) port \d+"
)
SSH_INVALID_USER_REGEX = re.compile(r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)")
SSH_ACCEPTED_REGEX = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+")

# ---------------------------------------------------------------------------
# Windows Security log, exported as CSV
#   4624 = "An account was successfully logged on"
#   4625 = "An account failed to log on"
# ---------------------------------------------------------------------------
WINDOWS_EVENT_TYPES = {
    "4624": ("LOGIN_SUCCESS", "Logon success"),
    "4625": ("LOGIN_FAILED", "Logon failed"),
}
# Used to read values out of the long "Message" text of an Event Viewer export
WIN_ACCOUNT_NAME_REGEX = re.compile(r"(?<!Network )Account Name:\s*(\S+)")
WIN_SOURCE_IP_REGEX = re.compile(r"Source Network Address:\s*(\S+)")
WIN_LOGON_TYPE_REGEX = re.compile(r"Logon Type:\s*(\d+)")


def is_valid_ip(ip_str):
    """Validates IPv4 or IPv6 address using Python's ipaddress module."""
    if not ip_str or ip_str == "-":
        return False
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


# Date formats we can read (tried in this order)
TIMESTAMP_FORMATS = [
    "%d/%b/%Y:%H:%M:%S %z",       # Apache/Nginx standard
    "%d/%b/%Y:%H:%M:%S",          # Apache/Nginx without tz
    "%Y-%m-%d %H:%M:%S",          # ISO-like
    "%Y-%m-%d %H:%M:%S.%f",       # ISO-like with ms
    "%Y-%m-%dT%H:%M:%S",          # ISO-T
    "%Y-%m-%dT%H:%M:%S.%f",       # ISO-T with ms
    "%Y-%m-%dT%H:%M:%SZ",         # ISO-T Zulu
    "%Y-%m-%dT%H:%M:%S%z",        # ISO-T with offset (also rsyslog high-precision)
    "%Y-%m-%dT%H:%M:%S.%f%z",     # ISO-T with ms and offset
    "%Y/%m/%d %H:%M:%S",          # Slash date
    "%m/%d/%Y %I:%M:%S %p",       # Windows Event Viewer (US), e.g. 12/20/2026 10:15:32 AM
    "%d-%m-%Y %H:%M:%S",          # Windows Event Viewer (India), e.g. 20-12-2026 10:15:32
]

# Syslog / SSH auth.log dates have NO year, e.g. "Dec 10 06:55:46"
SYSLOG_DATE_REGEX = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})$")


def parse_syslog_timestamp(time_str, now=None):
    """Reads a syslog date like "Dec 10 06:55:46" and adds the missing year.

    We use the current year. If that puts the date in the future
    (e.g. a "Dec 31" line read on 1 January), it must be from last year.
    """
    match = SYSLOG_DATE_REGEX.match(time_str.strip())
    if not match:
        return None
    now = now or datetime.now(timezone.utc)
    text = f"{match['mon']} {int(match['day'])} {match['time']}"
    for year in (now.year, now.year - 1):
        try:
            dt = datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:          # e.g. "Feb 29" in a non-leap year
            continue
        if dt <= now + timedelta(days=1):
            return dt
    return None


def parse_timestamp(time_str):
    """Reads a date/time string in any of the known formats.

    Returns a timezone-aware datetime, or None if the date cannot be read.
    (Returning None lets the parser mark the line as invalid, instead of
    silently using the current time, which would give wrong results.)
    """
    if not time_str or time_str.strip() in ("", "-"):
        return None

    cleaned = time_str.strip().strip("[]'\"")

    for fmt in TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt

    return parse_syslog_timestamp(cleaned)


def categorize_event(http_method, resource, status_code, event_hint, raw_message):
    """Categorizes an event into standard types and categories."""
    raw_lower = (raw_message or "").lower()
    hint_upper = (event_hint or "").upper()

    # Explicit event hints
    if "LOGIN_FAIL" in hint_upper or "failed login" in raw_lower or "authentication failure" in raw_lower or "failed password" in raw_lower:
        return "LOGIN_FAILED", "AUTHENTICATION"

    if "LOGIN_SUCCESS" in hint_upper or "accepted password" in raw_lower or "login successful" in raw_lower or "session opened" in raw_lower:
        return "LOGIN_SUCCESS", "AUTHENTICATION"

    if "ACCESS_DENIED" in hint_upper or "forbidden" in raw_lower or "permission denied" in raw_lower or "access denied" in raw_lower:
        return "ACCESS_DENIED", "ACCESS_CONTROL"

    if "ACCESS_GRANTED" in hint_upper or "access granted" in raw_lower:
        return "ACCESS_GRANTED", "ACCESS_CONTROL"

    if "SUSPICIOUS" in hint_upper or "attack" in raw_lower or "exploit" in raw_lower or "sqli" in raw_lower or "xss" in raw_lower:
        return "SUSPICIOUS_ACTIVITY", "SECURITY"

    # Status-code based categorization
    if status_code is not None:
        if status_code in (401, 403):
            if resource and any(auth_kw in resource.lower() for auth_kw in ["/login", "/auth", "/signin", "/session"]):
                return "LOGIN_FAILED", "AUTHENTICATION"
            return "ACCESS_DENIED", "ACCESS_CONTROL"
        elif 200 <= status_code < 400:
            if resource and any(auth_kw in resource.lower() for auth_kw in ["/login", "/auth", "/signin"]):
                if http_method == "POST":
                    return "LOGIN_SUCCESS", "AUTHENTICATION"
            return "HTTP_REQUEST", "WEB_TRAFFIC"
        elif 400 <= status_code < 500:
            return "HTTP_REQUEST", "CLIENT_ERROR"
        elif status_code >= 500:
            return "HTTP_REQUEST", "SERVER_ERROR"

    if http_method:
        return "HTTP_REQUEST", "WEB_TRAFFIC"

    return "UNKNOWN", "GENERAL"


class LogParser:
    """Multi-format log parser with sanitization and error tracking."""

    @staticmethod
    def parse_csv(content_str):
        """Parses CSV formatted logs."""
        records = []
        errors = []
        reader = csv.DictReader(io.StringIO(content_str))

        # Check required columns
        fieldnames = [f.strip().lower() for f in (reader.fieldnames or [])]
        
        # Mapping helpers
        def find_field(row, possible_names):
            for name in possible_names:
                for k, v in row.items():
                    if k and k.strip().lower() == name:
                        return v.strip() if v else None
            return None

        line_num = 1
        for row in reader:
            line_num += 1
            try:
                ip = find_field(row, ["source_ip", "ip", "client_ip", "ip_address", "host"])
                if not ip or not is_valid_ip(ip):
                    errors.append(f"Line {line_num}: Invalid or missing IP '{ip}'")
                    continue

                time_val = find_field(row, ["timestamp", "time", "datetime", "date"])
                dt = parse_timestamp(time_val)
                if dt is None:
                    errors.append(f"Line {line_num}: Unreadable date '{time_val}'")
                    continue

                user = find_field(row, ["username", "user", "account", "login"])
                if user == "-":
                    user = None

                method = find_field(row, ["http_method", "method", "verb"])
                resource = find_field(row, ["requested_resource", "resource", "uri", "url", "path"])
                status_raw = find_field(row, ["status_code", "status", "http_status", "code"])
                status_code = int(status_raw) if status_raw and status_raw.isdigit() else None
                event_hint = find_field(row, ["event_type", "event", "action", "type"])
                user_agent = find_field(row, ["user_agent", "agent"])
                raw_msg = find_field(row, ["raw_message", "message", "log", "msg"]) or str(dict(row))

                event_type, event_cat = categorize_event(method, resource, status_code, event_hint, raw_msg)

                records.append({
                    "timestamp": dt,
                    "source_ip": ip,
                    "username": user,
                    "http_method": method,
                    "requested_resource": resource,
                    "status_code": status_code,
                    "event_type": event_type,
                    "event_category": event_cat,
                    "user_agent": user_agent,
                    "raw_message": raw_msg,
                    "parsing_status": "SUCCESS",
                })
            except Exception as e:
                errors.append(f"Line {line_num}: Parsing exception - {str(e)}")

        return records, errors

    @staticmethod
    def parse_web_log_line(line):
        """Attempts to parse an Apache/Nginx line."""
        match = APACHE_COMBINED_REGEX.match(line.strip())
        if not match:
            return None

        data = match.groupdict()
        ip = data.get("ip")
        if not is_valid_ip(ip):
            return None

        dt = parse_timestamp(data.get("time"))
        if dt is None:
            return None
        user = data.get("user")
        if user == "-":
            user = None

        method = data.get("method")
        resource = data.get("uri")
        status_code = int(data.get("status")) if data.get("status") and data.get("status").isdigit() else None
        user_agent = data.get("agent")
        if user_agent == "-":
            user_agent = None

        event_type, event_cat = categorize_event(method, resource, status_code, None, line)

        return {
            "timestamp": dt,
            "source_ip": ip,
            "username": user,
            "http_method": method,
            "requested_resource": resource,
            "status_code": status_code,
            "event_type": event_type,
            "event_category": event_cat,
            "user_agent": user_agent,
            "raw_message": line.strip(),
            "parsing_status": "SUCCESS",
        }

    @staticmethod
    def parse_custom_log_line(line):
        """Attempts to parse custom comma/pipe separated lines or key-value syslog entries."""
        parts = [p.strip() for p in line.split(",") if p.strip()]
        if len(parts) >= 3:
            # Common pattern: timestamp, ip, user, event_type, message, status_code
            # Try to identify which part is IP
            ip_idx = -1
            for idx, p in enumerate(parts):
                clean_p = p.strip('"\' ')
                if is_valid_ip(clean_p):
                    ip_idx = idx
                    break

            if ip_idx != -1:
                ip = parts[ip_idx].strip('"\' ')
                dt = parse_timestamp(parts[0] if ip_idx > 0 else "")
                if dt is None:
                    return None
                
                # Check for remaining parts
                user = None
                event_hint = None
                raw_msg = line.strip()
                status_code = None
                method = None
                resource = None

                for idx, p in enumerate(parts):
                    if idx == ip_idx:
                        continue
                    p_clean = p.strip('"\' ')
                    if p_clean.isdigit() and len(p_clean) == 3:
                        status_code = int(p_clean)
                    elif p_clean in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
                        method = p_clean
                    elif p_clean.startswith("/"):
                        resource = p_clean
                    elif p_clean.upper() in ("LOGIN_SUCCESS", "LOGIN_FAILED", "ACCESS_GRANTED", "ACCESS_DENIED", "HTTP_REQUEST", "SUSPICIOUS_ACTIVITY"):
                        event_hint = p_clean.upper()
                    elif not user and len(p_clean) < 32 and not any(ch in p_clean for ch in " /:"):
                        user = p_clean

                event_type, event_cat = categorize_event(method, resource, status_code, event_hint, raw_msg)

                return {
                    "timestamp": dt,
                    "source_ip": ip,
                    "username": user,
                    "http_method": method,
                    "requested_resource": resource,
                    "status_code": status_code,
                    "event_type": event_type,
                    "event_category": event_cat,
                    "user_agent": None,
                    "raw_message": raw_msg,
                    "parsing_status": "SUCCESS",
                }

        # Regex fallback
        match = CUSTOM_LOG_REGEX.match(line.strip())
        if match:
            data = match.groupdict()
            ip = data.get("ip")
            dt = parse_timestamp(data.get("time"))
            if is_valid_ip(ip) and dt is not None:
                user = data.get("user") or data.get("user_raw")
                if user == "-":
                    user = None
                event_hint = data.get("event")
                msg = data.get("msg") or data.get("msg_raw") or line.strip()
                status_code = int(data.get("status")) if data.get("status") and data.get("status").isdigit() else None

                event_type, event_cat = categorize_event(None, None, status_code, event_hint, msg)

                return {
                    "timestamp": dt,
                    "source_ip": ip,
                    "username": user,
                    "http_method": None,
                    "requested_resource": None,
                    "status_code": status_code,
                    "event_type": event_type,
                    "event_category": event_cat,
                    "user_agent": None,
                    "raw_message": line.strip(),
                    "parsing_status": "SUCCESS",
                }

        return None

    @staticmethod
    def parse_ssh_line(line):
        """Parses one line of a Linux SSH log (auth.log).

        Returns:
          None  -> this is not an sshd line (let another parser try it)
          []    -> an sshd line we do not need (e.g. "Connection closed"), skip it
          [...] -> a list of event records (normally 1; more for "message repeated N times")
        """
        match = SSH_LINE_REGEX.match(line.strip())
        if not match:
            return None

        dt = parse_timestamp(match["time"])
        if dt is None:
            return None

        message = match["msg"]
        repeat_count = 1
        repeated = SSH_REPEATED_REGEX.match(message)
        if repeated:
            repeat_count = int(repeated["count"])
            message = repeated["msg"]

        if m := SSH_FAILED_REGEX.match(message):
            event_type = "LOGIN_FAILED"
        elif m := SSH_ACCEPTED_REGEX.match(message):
            event_type = "LOGIN_SUCCESS"
        elif m := SSH_INVALID_USER_REGEX.match(message):
            # Someone tried a username that does not exist. sshd logs a
            # "Failed password ..." line for the same try, so we do not count
            # this one as a failed login (that would count every try twice).
            event_type = "INVALID_USER"
        else:
            return []

        ip = m["ip"]
        if not is_valid_ip(ip):
            return []

        record = {
            "timestamp": dt,
            "source_ip": ip,
            "username": m["user"].strip() or None,
            "http_method": None,
            "requested_resource": None,
            "status_code": None,
            "event_type": event_type,
            "event_category": "AUTHENTICATION",
            "user_agent": None,
            "raw_message": line.strip(),
            "parsing_status": "SUCCESS",
        }
        return [dict(record) for _ in range(repeat_count)]

    @staticmethod
    def is_windows_csv(header_line):
        """True if the CSV header looks like a Windows Security log export."""
        header = header_line.lower().replace('"', "")
        columns = [c.strip() for c in header.split(",")]
        has_event_id = any(c in ("event id", "eventid", "id") for c in columns)
        has_windows_field = any(
            c in ("targetusername", "ipaddress", "timecreated", "keywords", "task category")
            for c in columns
        )
        return has_event_id and has_windows_field

    @staticmethod
    def parse_windows_csv(content_str):
        """Parses a Windows Security log CSV. Keeps only events 4624 and 4625.

        Works with two kinds of export:
          1. PowerShell (see docs): TimeCreated, EventID, TargetUserName, IpAddress, LogonType
          2. Event Viewer "Save as CSV": Keywords, Date and Time, Source, Event ID,
             Task Category, then the full message text (no column name)
        Returns (records, errors, total_rows).
        """
        records, errors = [], []
        reader = csv.DictReader(io.StringIO(content_str))
        total_rows = 0

        for row_num, row in enumerate(reader, start=2):
            total_rows += 1
            # Lower-case column names; the unnamed message column is stored under None
            fields = {(k or "").strip().lower(): v for k, v in row.items()}
            extra = fields.pop("", None)
            message = fields.get("message") or (" ".join(extra) if isinstance(extra, list) else "") or ""

            def get(*names):
                for name in names:
                    value = fields.get(name)
                    if isinstance(value, str) and value.strip():
                        return value.strip()
                return None

            event_id = get("eventid", "event id", "id")
            if event_id not in WINDOWS_EVENT_TYPES:
                continue  # not a logon event, skip it

            time_val = get("timecreated", "date and time", "timestamp", "time")
            dt = parse_timestamp(time_val)
            if dt is None:
                errors.append(f"Row {row_num}: Unreadable date '{time_val}'")
                continue

            # Username: from its own column, or from the message text
            user = get("targetusername", "account name", "account", "username")
            if not user:
                names = [n for n in WIN_ACCOUNT_NAME_REGEX.findall(message) if n != "-"]
                user = names[-1] if names else None

            ip = get("ipaddress", "source network address", "source_ip", "ip")
            if not ip and (m := WIN_SOURCE_IP_REGEX.search(message)):
                ip = m.group(1)
            if not ip or not is_valid_ip(ip):
                continue  # local logon with no network address, skip it

            logon_type = get("logontype", "logon type")
            if not logon_type and (m := WIN_LOGON_TYPE_REGEX.search(message)):
                logon_type = m.group(1)

            event_type, label = WINDOWS_EVENT_TYPES[event_id]
            raw = f"Windows Event {event_id}: {label} for {user or '-'} from {ip}"
            if logon_type:
                raw += f" (logon type {logon_type})"

            records.append({
                "timestamp": dt,
                "source_ip": ip,
                "username": user,
                "http_method": None,
                "requested_resource": None,
                "status_code": None,
                "event_type": event_type,
                "event_category": "AUTHENTICATION",
                "user_agent": None,
                "raw_message": raw,
                "parsing_status": "SUCCESS",
            })

        return records, errors, total_rows

    @classmethod
    def parse_file_content(cls, content_str, filename=""):
        """Main entry point. Detects the file type and parses it.

        Returns (records, errors, total, parsed, invalid):
          total   = lines (or CSV rows) in the file
          parsed  = lines that became security events
          invalid = lines we could not read
          (total - parsed - invalid = lines we read but skipped on purpose,
           e.g. comments, "Connection closed" SSH lines, Windows events other than 4624/4625)
        """
        if not content_str or not content_str.strip():
            return [], ["Empty log file"], 0, 0, 0

        lines = [line for line in content_str.splitlines() if line.strip()]
        total_lines = len(lines)
        records = []
        errors = []

        first_line = lines[0].lower()

        # 1. Windows Security log CSV
        if cls.is_windows_csv(first_line):
            win_records, win_errors, total_rows = cls.parse_windows_csv(content_str)
            parsed_count = len(win_records)
            return win_records, win_errors, total_rows, parsed_count, len(win_errors)

        # 2. Structured CSV (our own column names)
        if filename.endswith(".csv") or ("source_ip" in first_line or "timestamp" in first_line and "," in first_line):
            csv_records, csv_errors = cls.parse_csv(content_str)
            # data rows count is total_lines minus header
            csv_total = max(0, total_lines - 1)
            parsed_count = len(csv_records)
            invalid_count = max(0, csv_total - parsed_count)
            return csv_records, csv_errors, csv_total, parsed_count, invalid_count

        # 3. Line-by-line: SSH, Apache/Nginx, or custom comma format
        parsed_lines = 0
        for idx, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str or line_str.startswith("#"):
                continue

            ssh_records = cls.parse_ssh_line(line_str)
            if ssh_records is not None:
                records.extend(ssh_records)
                if ssh_records:
                    parsed_lines += 1
                continue

            record = cls.parse_web_log_line(line_str) or cls.parse_custom_log_line(line_str)
            if record:
                records.append(record)
                parsed_lines += 1
            else:
                errors.append(f"Line {idx}: Unrecognized or malformed log format: '{line_str[:80]}...'")

        return records, errors, total_lines, parsed_lines, len(errors)
