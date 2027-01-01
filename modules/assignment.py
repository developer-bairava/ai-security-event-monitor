"""Incident assignment: hand each detection to the team member whose job it is.

How it works:
  1. Each detection type is mapped to a team position (AssignmentRule table),
     e.g. BRUTE_FORCE -> System Administrator.
  2. When a new incident is created, we find the active users with that position
     and pick the one with the fewest open incidents (so work is shared fairly).
  3. If nobody has that position, the incident stays Unassigned and the admin assigns it by hand.
"""
from sqlalchemy import func

from database.db import db
from database.models import ADMIN_ROLE, Alert, AssignmentRule, AuditLog, Incident, User

# Team positions (the admin is not a team position and never gets incidents)
POSITIONS = [
    "SOC Analyst",
    "System Administrator",
    "Network Administrator",
    "Web Server Administrator",
]

# Default "who handles what"; the admin can change these on the Team page
DEFAULT_RULES = {
    "BRUTE_FORCE": "System Administrator",
    "BLACKLISTED_IP": "Network Administrator",
    "EXCESSIVE_REQUESTS": "Web Server Administrator",
    "REPEATED_ACCESS_DENIED": "Web Server Administrator",
    "EXCESSIVE_RESOURCES": "Web Server Administrator",
    "UNUSUAL_ACCESS_TIME": "SOC Analyst",
    "ML_ANOMALY": "SOC Analyst",
}

ACTIVE_STATUSES = ["Open", "Investigating"]


def seed_assignment_rules():
    """Add the default rules for any detection type that has no rule yet."""
    for incident_type, position in DEFAULT_RULES.items():
        if not AssignmentRule.query.filter_by(incident_type=incident_type).first():
            db.session.add(AssignmentRule(incident_type=incident_type, position=position))


def position_for(incident_type):
    """The team position that handles this detection type (None if no rule)."""
    rule = AssignmentRule.query.filter_by(incident_type=incident_type).first()
    if rule:
        return rule.position
    return DEFAULT_RULES.get(incident_type)


def team_members(position=None):
    """Active non-admin users, optionally only one position."""
    query = User.query.filter(User.is_active.is_(True), User.role != ADMIN_ROLE)
    if position:
        query = query.filter(User.role == position)
    return query.order_by(User.id).all()


def open_incident_count(user_id):
    """How many Open/Investigating incidents this user is working on."""
    return Incident.query.filter(
        Incident.assigned_to_id == user_id,
        Incident.status.in_(ACTIVE_STATUSES),
    ).count()


def pick_assignee(incident_type):
    """Choose the least busy active team member with the right position, or None."""
    candidates = team_members(position_for(incident_type))
    if not candidates:
        return None
    # Fewest open incidents first; if equal, the user created first
    return min(candidates, key=lambda user: (open_incident_count(user.id), user.id))


def assign_incident(incident, user, by_username="System"):
    """Give an incident (and its alerts) to a user, or unassign it when user is None.

    The alerts move with the incident and become unread, so the new owner's bell lights up.
    """
    old_owner = incident.assigned_to.username if incident.assigned_to else "Unassigned"
    incident.assigned_to_id = user.id if user else None
    incident.assigned_to = user
    for alert in incident.alerts:
        alert.user_id = user.id if user else None
        alert.is_read = False

    new_owner = f"{user.username} ({user.role})" if user else "Unassigned"
    how = "automatically" if by_username == "System" else f"by {by_username}"
    db.session.add(AuditLog(
        username=by_username,
        action="INCIDENT_ASSIGNED",
        entity_type="Incident",
        entity_id=incident.id,
        details=f"Incident #{incident.id} assigned {how}: {old_owner} -> {new_owner}",
    ))


def assign_unassigned(by_username):
    """Try to auto-assign every open incident that has no owner (e.g. old data). Returns how many."""
    count = 0
    unassigned = Incident.query.filter(
        Incident.assigned_to_id.is_(None),
        Incident.status.in_(ACTIVE_STATUSES),
    ).order_by(Incident.id).all()
    for incident in unassigned:
        user = pick_assignee(incident.incident_type)
        if user:
            assign_incident(incident, user, by_username)
            db.session.flush()  # so the next pick sees this user's new workload
            count += 1
    return count


def workload_by_user():
    """{user_id: open incident count} for the Team page."""
    rows = (
        db.session.query(Incident.assigned_to_id, func.count(Incident.id))
        .filter(Incident.assigned_to_id.isnot(None), Incident.status.in_(ACTIVE_STATUSES))
        .group_by(Incident.assigned_to_id)
        .all()
    )
    return dict(rows)
