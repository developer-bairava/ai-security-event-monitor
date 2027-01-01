from datetime import datetime, timezone, timedelta
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, current_app
from flask_login import current_user
from sqlalchemy import case

from database.db import db
from database.models import Incident, IncidentNote, Log, AuditLog, User
from modules.severity import SeverityClassifier
from modules.assignment import ACTIVE_STATUSES, assign_incident, position_for, team_members
from modules.ai_explainer import AI_AUTHOR_NAME, AI_NOTE_LABEL, AIExplanationError, explain_incident

incidents_bp = Blueprint("incidents", __name__)


def visible_incidents():
    """Incidents the logged-in user may see: the admin sees all, a team member only their own."""
    if current_user.is_admin:
        return Incident.query
    return Incident.query.filter(Incident.assigned_to_id == current_user.id)


def get_visible_incident_or_404(incident_id):
    """Open one incident, or show 'not found' if it belongs to someone else."""
    return visible_incidents().filter(Incident.id == incident_id).first_or_404()


@incidents_bp.route("/my-work")
def my_work():
    """A team member's home page: counts and open incidents assigned to them."""
    mine = Incident.query.filter(Incident.assigned_to_id == current_user.id)
    counts = {
        status: mine.filter(Incident.status == status).count()
        for status in ["Open", "Investigating", "Resolved", "False Positive"]
    }
    open_incidents = (
        mine.filter(Incident.status.in_(ACTIVE_STATUSES))
        .order_by(Incident.last_detected.desc())
        .all()
    )
    return render_template("my_work.html", counts=counts, open_incidents=open_incidents)


@incidents_bp.route("/incidents")
def incidents_view():
    page = request.args.get("page", 1, type=int)
    status = request.args.get("status", "").strip()
    severity = request.args.get("severity", "").strip()
    search = request.args.get("search", "").strip()
    sort_by = request.args.get("sort_by", "last_detected")
    assigned = request.args.get("assigned", "").strip()   # admin filter: "" all, "none", or a user id

    query = visible_incidents()

    if current_user.is_admin and assigned == "none":
        query = query.filter(Incident.assigned_to_id.is_(None))
    elif current_user.is_admin and assigned.isdigit():
        query = query.filter(Incident.assigned_to_id == int(assigned))
    if status:
        query = query.filter_by(status=status)
    if severity:
        query = query.filter_by(severity=severity.upper())
    if search:
        query = query.filter(
            (Incident.source_ip.contains(search))
            | (Incident.incident_type.contains(search))
            | (Incident.description.contains(search))
        )

    if sort_by == "first_detected":
        query = query.order_by(Incident.first_detected.desc())
    elif sort_by == "severity":
        # Most serious first: CRITICAL, HIGH, MEDIUM, LOW, then newest first
        severity_rank = case(
            (Incident.severity == "CRITICAL", 4),
            (Incident.severity == "HIGH", 3),
            (Incident.severity == "MEDIUM", 2),
            (Incident.severity == "LOW", 1),
            else_=0,
        )
        query = query.order_by(severity_rank.desc(), Incident.last_detected.desc())
    else:
        query = query.order_by(Incident.last_detected.desc())

    pagination = query.paginate(page=page, per_page=15, error_out=False)

    return render_template(
        "incidents.html",
        incidents=pagination.items,
        pagination=pagination,
        selected_status=status,
        selected_severity=severity,
        search=search,
        sort_by=sort_by,
        assigned=assigned,
        team=team_members() if current_user.is_admin else [],
    )


def get_incident_logs(incident, limit=100):
    """Logs from the incident's IP within the incident window (+/- 5 minutes), newest first."""
    window_start = incident.first_detected - timedelta(minutes=5)
    window_end = incident.last_detected + timedelta(minutes=5)

    if hasattr(window_start, "tzinfo") and window_start.tzinfo is not None:
        window_start = window_start.replace(tzinfo=None)
    if hasattr(window_end, "tzinfo") and window_end.tzinfo is not None:
        window_end = window_end.replace(tzinfo=None)
    
    associated_logs = (
        Log.query.filter(
            Log.source_ip == incident.source_ip,
            Log.timestamp >= window_start,
            Log.timestamp <= window_end,
        )
        .order_by(Log.timestamp.desc())
        .limit(limit)
        .all()
    )
    return associated_logs


@incidents_bp.route("/incidents/<int:incident_id>")
def incident_detail(incident_id):
    incident = get_visible_incident_or_404(incident_id)
    associated_logs = get_incident_logs(incident)
    notes = incident.notes.all()

    return render_template(
        "incident_detail.html",
        incident=incident,
        associated_logs=associated_logs,
        notes=notes,
        ai_enabled=current_app.config.get("AI_EXPLAIN_ENABLED", False),
        ai_author=AI_AUTHOR_NAME,
        team=team_members() if current_user.is_admin else [],
        suggested_position=position_for(incident.incident_type),
    )


@incidents_bp.route("/incidents/<int:incident_id>/reassign", methods=["POST"])
def reassign(incident_id):
    """Admin only (checked in app.py): give the incident to another team member."""
    incident = db.get_or_404(Incident, incident_id)
    user_id = request.form.get("user_id", "").strip()

    new_owner = None
    if user_id:
        new_owner = db.session.get(User, int(user_id)) if user_id.isdigit() else None
        if new_owner is None or new_owner.is_admin or not new_owner.is_active:
            flash("Please choose an active team member.", "danger")
            return redirect(url_for("incidents.incident_detail", incident_id=incident_id))

    if new_owner and new_owner.id == incident.assigned_to_id:
        flash("The incident is already assigned to that person.", "info")
        return redirect(url_for("incidents.incident_detail", incident_id=incident_id))

    assign_incident(incident, new_owner, by_username=current_user.username)
    db.session.commit()
    who = f"{new_owner.username} ({new_owner.role})" if new_owner else "nobody (Unassigned)"
    flash(f"Incident #{incident.id} is now assigned to {who}.", "success")
    return redirect(url_for("incidents.incident_detail", incident_id=incident_id))


@incidents_bp.route("/incidents/<int:incident_id>/status", methods=["POST"])
def update_status(incident_id):
    incident = get_visible_incident_or_404(incident_id)
    new_status = request.form.get("status", "").strip()

    valid_statuses = ["Open", "Investigating", "Resolved", "False Positive"]
    if new_status not in valid_statuses:
        flash("Invalid incident status specified.", "danger")
        return redirect(url_for("incidents.incident_detail", incident_id=incident_id))

    old_status = incident.status
    incident.status = new_status
    incident.updated_at = datetime.now(timezone.utc)

    # Add audit log
    uid = getattr(current_user, 'id', 1) or 1
    uname = getattr(current_user, 'username', 'admin') or 'admin'
    audit = AuditLog(
        user_id=uid,
        username=uname,
        action="INCIDENT_STATUS_UPDATED",
        entity_type="Incident",
        entity_id=incident.id,
        details=f"Status for Incident #{incident.id} changed from '{old_status}' to '{new_status}' by {uname}.",
    )
    db.session.add(audit)
    db.session.commit()

    flash(f"Incident #{incident.id} status successfully changed to '{new_status}'.", "success")
    return redirect(url_for("incidents.incident_detail", incident_id=incident_id))


@incidents_bp.route("/incidents/<int:incident_id>/notes", methods=["POST"])
def add_note(incident_id):
    incident = get_visible_incident_or_404(incident_id)
    note_text = request.form.get("note", "").strip()

    if not note_text:
        flash("Investigation note cannot be empty.", "warning")
        return redirect(url_for("incidents.incident_detail", incident_id=incident_id))

    uid = getattr(current_user, 'id', 1) or 1
    uname = getattr(current_user, 'username', 'admin') or 'admin'
    note = IncidentNote(
        incident_id=incident.id,
        user_id=uid,
        author_username=uname,
        note=note_text,
    )
    db.session.add(note)

    audit = AuditLog(
        user_id=uid,
        username=uname,
        action="INCIDENT_NOTE_ADDED",
        entity_type="Incident",
        entity_id=incident.id,
        details=f"Note added by {uname}: {note_text[:80]}...",
    )
    db.session.add(audit)
    db.session.commit()

    flash("Investigation note added successfully.", "success")
    return redirect(url_for("incidents.incident_detail", incident_id=incident_id))


@incidents_bp.route("/incidents/<int:incident_id>/explain", methods=["POST"])
def explain_with_ai(incident_id):
    """Ask the AI to explain this incident and save the answer as a note."""
    incident = get_visible_incident_or_404(incident_id)

    # Oldest first, so the AI reads the events in order.
    # All of them are used to find usernames to hide; only the first 10 are sent.
    logs = list(reversed(get_incident_logs(incident)))
    try:
        explanation = explain_incident(incident, logs, current_app.config)
    except AIExplanationError as error:
        flash(f"AI explanation unavailable: {error}", "warning")
        return redirect(url_for("incidents.incident_detail", incident_id=incident_id))

    uid = getattr(current_user, "id", None)
    uname = getattr(current_user, "username", "admin") or "admin"
    note = IncidentNote(
        incident_id=incident.id,
        user_id=uid,
        author_username=AI_AUTHOR_NAME,
        note=f"[{AI_NOTE_LABEL}]\n{explanation}",
    )
    db.session.add(note)
    db.session.add(AuditLog(
        user_id=uid,
        username=uname,
        action="AI_EXPLANATION_ADDED",
        entity_type="Incident",
        entity_id=incident.id,
        details=f"{uname} asked the AI ({current_app.config.get('AI_MODEL')}) to explain Incident #{incident.id}.",
    ))
    db.session.commit()

    flash("AI explanation added to the notes. Please verify it before acting.", "success")
    return redirect(url_for("incidents.incident_detail", incident_id=incident_id))
