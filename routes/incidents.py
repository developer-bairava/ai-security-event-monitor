from datetime import datetime, timezone, timedelta
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, current_app
from flask_login import current_user
from sqlalchemy import case

from database.db import db
from database.models import Incident, IncidentNote, Log, AuditLog
from modules.severity import SeverityClassifier
from modules.ai_explainer import AI_AUTHOR_NAME, AI_NOTE_LABEL, AIExplanationError, explain_incident

incidents_bp = Blueprint("incidents", __name__)


@incidents_bp.route("/incidents")
def incidents_view():
    page = request.args.get("page", 1, type=int)
    status = request.args.get("status", "").strip()
    severity = request.args.get("severity", "").strip()
    search = request.args.get("search", "").strip()
    sort_by = request.args.get("sort_by", "last_detected")

    query = Incident.query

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
    incident = db.get_or_404(Incident, incident_id)
    associated_logs = get_incident_logs(incident)
    notes = incident.notes.all()

    return render_template(
        "incident_detail.html",
        incident=incident,
        associated_logs=associated_logs,
        notes=notes,
        ai_enabled=current_app.config.get("AI_EXPLAIN_ENABLED", False),
        ai_author=AI_AUTHOR_NAME,
    )


@incidents_bp.route("/incidents/<int:incident_id>/status", methods=["POST"])
def update_status(incident_id):
    incident = db.get_or_404(Incident, incident_id)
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
    incident = db.get_or_404(Incident, incident_id)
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
    incident = db.get_or_404(Incident, incident_id)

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
