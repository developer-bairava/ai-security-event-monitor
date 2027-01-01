from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from database.db import db
from database.models import AuditLog, User

auth_bp = Blueprint("auth", __name__)


def is_safe_next_url(target):
    """Only allow redirects to pages on this site (e.g. "/alerts"), never to another website."""
    return bool(target) and target.startswith("/") and not target.startswith("//")


def home_url(user):
    """Admin starts on the SOC dashboard; team members start on their own work list."""
    return url_for("dashboard.dashboard_view") if user.is_admin else url_for("incidents.my_work")


def write_audit(action, username, user_id=None, details=None):
    """Save a login/logout event in the audit log table."""
    db.session.add(AuditLog(
        user_id=user_id,
        username=username,
        action=action,
        entity_type="User",
        entity_id=user_id,
        details=details,
    ))
    db.session.commit()


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Show the login form (GET) or check the username and password (POST)."""
    if current_user.is_authenticated:
        return redirect(home_url(current_user))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"

        user = User.query.filter_by(username=username).first()

        if user and user.is_active and user.check_password(password):
            login_user(user, remember=remember)
            write_audit("LOGIN_SUCCESS", user.username, user.id)
            next_url = request.args.get("next")
            if is_safe_next_url(next_url):
                return redirect(next_url)
            return redirect(home_url(user))

        # Same message for "wrong username" and "wrong password",
        # so an attacker cannot learn which usernames exist.
        write_audit("LOGIN_FAILED", username or "(empty)",
                    details=f"Failed login from {request.remote_addr}")
        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@auth_bp.route("/logout")
@login_required
def logout():
    """Log the user out and go back to the login page."""
    write_audit("LOGOUT", current_user.username, current_user.id)
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
