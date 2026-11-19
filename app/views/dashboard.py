"""Web page views for operational helpdesk metrics and summary reports."""

from __future__ import annotations

from flask import Blueprint, abort, g, redirect, render_template, url_for

from app.security.authorization import roles_required
from app.security.sessions import current_user_roles, login_required
from app.services.dashboard import get_dashboard_metrics

views_dashboard_blueprint = Blueprint("views_dashboard", __name__, url_prefix="/dashboard")


@views_dashboard_blueprint.route("")
def dashboard_view():
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("views_auth.login", next="/dashboard"))

    roles = current_user_roles()
    if not ({"agent", "administrator"} & roles):
        abort(403)

    metrics = get_dashboard_metrics()

    return render_template("dashboard/index.html", metrics=metrics)
