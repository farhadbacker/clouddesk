"""Web page views for authentication, password setup, and password reset."""

from __future__ import annotations

from flask import (
    Blueprint,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from app.security.sessions import _clear_invalid_session
from app.services.session_lifecycle import invalidate_user_sessions

views_auth_blueprint = Blueprint("views_auth", __name__)


@views_auth_blueprint.route("/")
def index():
    if getattr(g, "current_user", None) is not None:
        roles = getattr(g, "current_user_roles", frozenset())
        if "administrator" in roles or "agent" in roles:
            return redirect("/agent/queue")
        return redirect("/tickets")
    return redirect(url_for("views_auth.login"))


@views_auth_blueprint.route("/login")
def login():
    if getattr(g, "current_user", None) is not None:
        return redirect("/tickets")
    return render_template("auth/login.html")


@views_auth_blueprint.route("/password-setup")
@views_auth_blueprint.route("/setup-password")
def setup_password():
    if getattr(g, "current_user", None) is not None:
        return redirect("/tickets")
    token = request.args.get("token", "").strip()
    return render_template("auth/setup_password.html", token=token)


@views_auth_blueprint.route("/password-reset")
@views_auth_blueprint.route("/reset-password")
def reset_password_request():
    if getattr(g, "current_user", None) is not None:
        return redirect("/tickets")
    token = request.args.get("token", "").strip()
    if token:
        return render_template("auth/reset_confirm.html", token=token)
    return render_template("auth/reset_request.html")


@views_auth_blueprint.route("/password-reset/confirm")
@views_auth_blueprint.route("/reset-password/confirm")
def reset_password_confirm():
    if getattr(g, "current_user", None) is not None:
        return redirect("/tickets")
    token = request.args.get("token", "").strip()
    return render_template("auth/reset_confirm.html", token=token)


@views_auth_blueprint.route("/logout")
def logout():
    user = getattr(g, "current_user", None)
    if user is not None:
        try:
            invalidate_user_sessions(user.user_id)
        except Exception:
            pass
    _clear_invalid_session()
    return redirect(url_for("views_auth.login"))

