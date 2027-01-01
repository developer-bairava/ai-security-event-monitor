"""Team & Assignment page (admin only, checked in app.py).

The admin creates team accounts with a position and decides which position
handles each detection type. New incidents are then assigned automatically.
"""
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user

from database.db import db
from database.models import ADMIN_ROLE, AssignmentRule, AuditLog, User
from modules.assignment import DEFAULT_RULES, POSITIONS, assign_unassigned, workload_by_user

team_bp = Blueprint("team", __name__)

MIN_PASSWORD_LENGTH = 8


def audit(action, details, entity_id=None, entity_type="User"):
    db.session.add(AuditLog(
        user_id=current_user.id,
        username=current_user.username,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        details=details,
    ))


@team_bp.route("/team")
def team_view():
    users = User.query.order_by(User.role != ADMIN_ROLE, User.role, User.username).all()
    rules = {rule.incident_type: rule.position for rule in AssignmentRule.query.all()}
    # Show every known detection type, in a fixed order
    rule_rows = [(itype, rules.get(itype, default)) for itype, default in DEFAULT_RULES.items()]
    active_positions = {u.role for u in users if u.is_active and not u.is_admin}
    return render_template(
        "team.html",
        users=users,
        positions=POSITIONS,
        rule_rows=rule_rows,
        workload=workload_by_user(),
        missing_positions=[p for p in POSITIONS if p not in active_positions],
    )


@team_bp.route("/team/users", methods=["POST"])
def create_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    position = request.form.get("position", "").strip()

    if not username or len(username) > 64 or not username.replace("_", "").replace(".", "").isalnum():
        flash("Username must be letters, numbers, dots or underscores (max 64).", "danger")
    elif User.query.filter_by(username=username).first():
        flash(f"The username '{username}' is already taken.", "danger")
    elif position not in POSITIONS:
        flash("Please choose a position.", "danger")
    elif len(password) < MIN_PASSWORD_LENGTH:
        flash(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.", "danger")
    else:
        user = User(username=username, role=position, is_active=True)
        user.set_password(password)
        db.session.add(user)
        db.session.flush()
        audit("USER_CREATED", f"Team member '{username}' created as {position}.", user.id)
        db.session.commit()
        flash(f"Team member '{username}' ({position}) created.", "success")
    return redirect(url_for("team.team_view"))


@team_bp.route("/team/users/<int:user_id>/toggle", methods=["POST"])
def toggle_user(user_id):
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You cannot deactivate your own account.", "danger")
        return redirect(url_for("team.team_view"))

    user.is_active = not user.is_active
    state = "activated" if user.is_active else "deactivated"
    audit("USER_ACTIVATED" if user.is_active else "USER_DEACTIVATED", f"User '{user.username}' {state}.", user.id)
    db.session.commit()
    note = "" if user.is_active else " Their open incidents stay with them until you reassign them."
    flash(f"User '{user.username}' {state}.{note}", "success")
    return redirect(url_for("team.team_view"))


@team_bp.route("/team/rules", methods=["POST"])
def save_rules():
    changed = []
    for itype in DEFAULT_RULES:
        position = request.form.get(f"rule_{itype}", "").strip()
        if position not in POSITIONS:
            continue
        rule = AssignmentRule.query.filter_by(incident_type=itype).first()
        if rule is None:
            rule = AssignmentRule(incident_type=itype, position=position)
            db.session.add(rule)
            changed.append(f"{itype} -> {position}")
        elif rule.position != position:
            changed.append(f"{itype}: {rule.position} -> {position}")
            rule.position = position

    if changed:
        audit("ASSIGNMENT_RULES_UPDATED", "; ".join(changed), entity_type="AssignmentRule")
        db.session.commit()
        flash(f"Assignment rules saved ({len(changed)} changed). They apply to new incidents.", "success")
    else:
        flash("No changes to save.", "info")
    return redirect(url_for("team.team_view"))


@team_bp.route("/team/assign-unassigned", methods=["POST"])
def assign_all_unassigned():
    count = assign_unassigned(current_user.username)
    db.session.commit()
    if count:
        flash(f"{count} unassigned incident(s) handed to the team.", "success")
    else:
        flash("Nothing to assign: no open unassigned incidents, or no team member has the right position.", "info")
    return redirect(url_for("team.team_view"))
