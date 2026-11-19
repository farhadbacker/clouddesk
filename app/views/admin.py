"""Web page views for administrator console and account governance."""

from __future__ import annotations

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from app.security.authorization import roles_required
from app.security.sessions import current_user_roles, login_required
from app.services import users as users_service
from app.services.users import InvalidUserDataError

views_admin_blueprint = Blueprint("views_admin", __name__, url_prefix="/admin")


@views_admin_blueprint.route("")
@views_admin_blueprint.route("/users")
def user_management():
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("views_auth.login", next="/admin/users"))

    roles = current_user_roles()
    if "administrator" not in roles:
        abort(403)

    raw_page = request.args.get("page", "1")
    try:
        page = max(1, int(raw_page)) if raw_page.isdigit() else 1
    except (ValueError, TypeError):
        page = 1

    is_active_filter: bool | None = None
    raw_active = request.args.get("is_active")
    if raw_active == "true":
        is_active_filter = True
    elif raw_active == "false":
        is_active_filter = False

    try:
        result = users_service.list_users(
            is_active=is_active_filter, page=page, per_page=20
        )
    except InvalidUserDataError:
        result = users_service.list_users(page=1, per_page=20)

    all_roles = users_service.list_roles()

    return render_template(
        "admin/users.html",
        page_result=result,
        roles=all_roles,
        active_filter=raw_active,
    )


@views_admin_blueprint.route("/audit")
def audit_log():
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("views_auth.login", next="/admin/audit"))

    roles = current_user_roles()
    if "administrator" not in roles:
        abort(403)

    raw_page = request.args.get("page", "1")
    try:
        page = max(1, int(raw_page)) if raw_page.isdigit() else 1
    except (ValueError, TypeError):
        page = 1

    try:
        result = users_service.list_audit_logs(page=page, per_page=20)
    except InvalidUserDataError:
        result = users_service.list_audit_logs(page=1, per_page=20)

    return render_template("admin/audit.html", page_result=result)
