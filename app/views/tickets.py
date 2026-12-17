"""Web page views for ticket management and requester workflows."""

from __future__ import annotations

from uuid import UUID

from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from app.security.authorization import has_permission
from app.security.sessions import current_user_roles, login_required
from app.services import tickets
from app.services.tickets import (
    InvalidTicketInputError,
    TicketNotFoundError,
    TicketPermissionDeniedError,
)

views_tickets_blueprint = Blueprint("views_tickets", __name__, url_prefix="/tickets")


@views_tickets_blueprint.route("")
def list_tickets():
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("views_auth.login", next="/tickets"))

    current_user_roles()
    raw_page = request.args.get("page", "1")
    try:
        page = max(1, int(raw_page)) if raw_page.isdigit() else 1
    except (ValueError, TypeError):
        page = 1

    try:
        result = tickets.list_my_tickets(page=page)
    except InvalidTicketInputError:
        result = tickets.list_my_tickets(page=1)

    return render_template("tickets/list.html", page_result=result)


@views_tickets_blueprint.route("/new")
def new_ticket():
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("views_auth.login", next="/tickets/new"))
    if not has_permission(current_user_roles(), "ticket.create"):
        abort(403)

    return render_template("tickets/create.html")


@views_tickets_blueprint.route("/<ticket_id>")
def ticket_detail(ticket_id: str):
    if getattr(g, "current_user", None) is None:
        return redirect(url_for("views_auth.login", next=f"/tickets/{ticket_id}"))

    try:
        uuid_obj = UUID(ticket_id)
    except (ValueError, TypeError):
        abort(404)

    try:
        current_user_roles()
        ticket = tickets.get_ticket(uuid_obj)
        comments = tickets.list_ticket_comments(uuid_obj, per_page=100)
        activity = tickets.list_ticket_activity(uuid_obj, per_page=100)
    except TicketNotFoundError:
        abort(404)
    except TicketPermissionDeniedError:
        abort(403)

    return render_template(
        "tickets/detail.html",
        ticket=ticket,
        comments=comments.items,
        activity=activity.items,
    )

