"""Web page views for IT support staff triage and incident resolution."""

from __future__ import annotations

from uuid import UUID

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from app.security.authorization import roles_required
from app.security.sessions import current_user_roles, login_required
from app.services import tickets
from app.services import users as users_service
from app.services.tickets import (
    InvalidTicketInputError,
    TicketNotFoundError,
    TicketPermissionDeniedError,
)

views_agent_blueprint = Blueprint("views_agent", __name__, url_prefix="/agent")


@views_agent_blueprint.route("")
@views_agent_blueprint.route("/queue")
def support_queue():
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("views_auth.login", next="/agent/queue"))
    
    roles = current_user_roles()
    if not ({"agent", "administrator"} & roles):
        abort(403)

    raw_page = request.args.get("page", "1")
    try:
        page = max(1, int(raw_page)) if raw_page.isdigit() else 1
    except (ValueError, TypeError):
        page = 1

    filters: dict[str, object] = {}
    for key in ("status", "priority", "category"):
        val = request.args.get(key)
        if val:
            filters[key] = val

    assignee_id_str = request.args.get("assignee_id")
    if assignee_id_str:
        try:
            filters["assignee_id"] = str(UUID(assignee_id_str))
        except (ValueError, TypeError):
            pass

    try:
        result = tickets.list_support_queue(filters=filters, page=page, per_page=20)
    except InvalidTicketInputError:
        result = tickets.list_support_queue(filters={}, page=1, per_page=20)

    agents = users_service.list_support_agents()

    return render_template(
        "agent/queue.html",
        page_result=result,
        agents=agents,
        active_filters=filters,
    )


@views_agent_blueprint.route("/tickets/<ticket_id>")
def ticket_detail(ticket_id: str):
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("views_auth.login", next=f"/agent/tickets/{ticket_id}"))

    roles = current_user_roles()
    if not ({"agent", "administrator"} & roles):
        abort(403)

    try:
        uuid_obj = UUID(ticket_id)
    except (ValueError, TypeError):
        abort(404)

    try:
        ticket = tickets.get_ticket(uuid_obj)
        comments = tickets.list_ticket_comments(uuid_obj, per_page=100)
        activity = tickets.list_ticket_activity(uuid_obj, per_page=100)
    except TicketNotFoundError:
        abort(404)
    except TicketPermissionDeniedError:
        abort(403)

    agents = users_service.list_support_agents()

    return render_template(
        "agent/detail.html",
        ticket=ticket,
        comments=comments.items,
        activity=activity.items,
        agents=agents,
    )
