import os
import secrets
from database.db import db
from database.models import User, DetectionRule, BlockedIP, AuditLog
from modules.assignment import seed_assignment_rules


def seed_database():
    """Seeds the database with admin user, default detection rules, and sample blocked IPs."""
    # 1. Admin User
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")
    admin = User.query.filter_by(username=admin_username).first()
    if not admin:
        # The password comes from .env. If it is missing, make a random one
        # and print it once, so there is never a weak default like "admin".
        admin_password = os.environ.get("ADMIN_PASSWORD")
        if not admin_password:
            admin_password = secrets.token_urlsafe(9)
            print(f"[!] ADMIN_PASSWORD not set in .env. Generated password for "
                  f"'{admin_username}': {admin_password}  (change it in Settings)")
        admin = User(
            username=admin_username,
            role="Administrator",
            is_active=True,
        )
        admin.set_password(admin_password)
        db.session.add(admin)

    # 2. Default Detection Rules
    default_rules = [
        {
            "rule_name": "Brute Force Login Detection",
            "rule_type": "FAILED_LOGIN",
            "threshold": 5.0,
            "time_window": 600,
            "severity": "HIGH",
            "is_enabled": True,
            "description": "Flags IPs with 5 or more failed login attempts within 10 minutes (600 s), like Fail2ban's default (SSH, Windows and web logins)",
        },
        {
            "rule_name": "Blacklisted IP Activity",
            "rule_type": "SUSPICIOUS_IP",
            "threshold": 1.0,
            "time_window": 0,
            "severity": "HIGH",
            "is_enabled": True,
            "description": "Generates alerts when requests originate from known malicious or blacklisted IPs",
        },
        {
            "rule_name": "Excessive Request Rate (DoS/Flood)",
            "rule_type": "EXCESSIVE_REQUESTS",
            "threshold": 100.0,
            "time_window": 60,
            "severity": "HIGH",
            "is_enabled": True,
            "description": "Flags source IPs exceeding 100 requests per minute",
        },
        {
            "rule_name": "Repeated Unauthorized Access (401/403)",
            "rule_type": "REPEATED_ACCESS_DENIED",
            "threshold": 5.0,
            "time_window": 120,
            "severity": "MEDIUM",
            "is_enabled": True,
            "description": "Flags repeated HTTP 401/403 or ACCESS_DENIED events within 2 minutes",
        },
        {
            "rule_name": "Unusual Access Time",
            "rule_type": "UNUSUAL_ACCESS_TIME",
            "threshold": 0.0,
            "time_window": 0,
            "severity": "LOW",
            "is_enabled": False,  # Configurable, disabled by default per prompt
            "description": "Flags access occurring outside normal operating hours (e.g. outside 08:00 - 18:00 UTC)",
        },
        {
            "rule_name": "Excessive Distinct Resource Enumeration",
            "rule_type": "EXCESSIVE_RESOURCES",
            "threshold": 20.0,
            "time_window": 60,
            "severity": "MEDIUM",
            "is_enabled": True,
            "description": "Detects scanning/enumeration when an IP touches more than 20 distinct URIs in 60s",
        },
        {
            "rule_name": "Machine Learning Anomaly Detection",
            "rule_type": "ML_ANOMALY",
            "threshold": 0.0,
            "time_window": 3600,
            "severity": "MEDIUM",
            "is_enabled": True,
            "description": "Isolation Forest (scikit-learn) on login behaviour per IP per hour: attempts, failures, usernames tried, invalid users, speed, night share, success after failures",
        },
    ]

    for rule_data in default_rules:
        existing = DetectionRule.query.filter_by(rule_type=rule_data["rule_type"]).first()
        if not existing:
            rule = DetectionRule(**rule_data)
            db.session.add(rule)

    # 3. Seed Sample Blocked IPs (Simulated threat indicators)
    sample_blocked = [
        {"ip_address": "198.51.100.45", "reason": "Simulated external vulnerability scanner"},
        {"ip_address": "203.0.113.88", "reason": "Simulated credential stuffing bot"},
        {"ip_address": "192.0.2.14", "reason": "Simulated botnet C2 probe node"},
    ]
    for b_ip in sample_blocked:
        existing = BlockedIP.query.filter_by(ip_address=b_ip["ip_address"]).first()
        if not existing:
            blocked = BlockedIP(
                ip_address=b_ip["ip_address"],
                reason=b_ip["reason"],
                added_by="System Seed",
            )
            db.session.add(blocked)

    # 4. Who handles each detection type (incident assignment)
    seed_assignment_rules()

    db.session.commit()
