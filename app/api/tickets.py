"""Versioned REST endpoints for ticket operations."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from flask import Blueprint, jsonify, request
from flask.typing import ResponseReturnValue
from flask_wtf.csrf import CSRFError
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.exceptions import HTTPException

from app.models.ticket import TICKET_CATEGORIES, TICKET_PRIORITIES, TICKET_STATUSES
from app.security.authorization import has_permission
from app.security.sessions import current_user_roles, login_required
from app.services import tickets
from app.services.tickets import (
    InvalidTicketInputError,
    MAX_PAGE_NUMBER,
    TicketActivityResult,
    TicketAuthenticationRequiredError,
    TicketCommentResult,
    TicketConflictError,
    TicketDetail,
    TicketNotFoundError,
    TicketPermissionDeniedError,
    TicketServiceError,
    TicketServiceUnavailableError,
    TicketSummary,
)

tickets_blueprint = Blueprint(
    "tickets_api", __name__, url_prefix="/api/v1/tickets"
)


class _InvalidRequest(Exception):
    """Internal marker for safe request validation failures."""


def _error(code: str, message: str, status: int) -> tuple[ResponseReturnValue, int]:
    return jsonify(error={"code": code, "message": message}), status


@tickets_blueprint.errorhandler(TicketServiceError)
def _service_error(error: TicketServiceError) -> tuple[ResponseReturnValue, int]:
    if isinstance(error, InvalidTicketInputError):
        return _error("invalid_request", "The request is invalid.", 400)
    if isinstance(error, TicketAuthenticationRequiredError):
        return _error("authentication_required", "Authentication is required.", 401)
    if isinstance(error, TicketPermissionDeniedError):
        return _error(
            "permission_denied", "You are not allowed to perform this action.", 403
        )
    if isinstance(error, TicketNotFoundError):
        return _error("resource_not_found", "The requested resource was not found.", 404)
    if isinstance(error, TicketConflictError):
        return _error(
            "ticket_conflict", "The requested operation conflicts with ticket state.", 409
        )
    if isinstance(error, TicketServiceUnavailableError):
        return _error("service_unavailable", "The service is temporarily unavailable.", 503)
    return _error("request_failed", "The request could not be completed.", 500)


@tickets_blueprint.errorhandler(_InvalidRequest)
def _invalid_request(_error_value: _InvalidRequest) -> tuple[ResponseReturnValue, int]:
    return _error("invalid_request", "The request is invalid.", 400)


@tickets_blueprint.errorhandler(HTTPException)
def _http_error(error: HTTPException) -> tuple[ResponseReturnValue, int]:
    if isinstance(error, CSRFError):
        return _error("csrf_failed", "A valid CSRF token is required.", 400)
    status = error.code or 500
    known = {
        401: ("authentication_required", "Authentication is required."),
        403: ("permission_denied", "You are not allowed to perform this action."),
        404: ("resource_not_found", "The requested resource was not found."),
        409: ("ticket_conflict", "The requested operation conflicts with ticket state."),
        413: ("request_too_large", "The request is too large."),
        503: ("service_unavailable", "The service is temporarily unavailable."),
    }
    code, message = known.get(
        status, ("request_failed", "The request could not be completed.")
    )
    return _error(code, message, status)


@tickets_blueprint.errorhandler(Exception)
def _unexpected_error(_error_value: Exception) -> tuple[ResponseReturnValue, int]:
    # Never return framework or database exception details to API clients.
    return _error("internal_error", "The request could not be completed.", 500)


def _json_object(required_fields: frozenset[str]) -> dict[str, Any]:
    if not request.is_json:
        raise _InvalidRequest
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != required_fields:
        raise _InvalidRequest
    return payload


def _require_string(payload: dict[str, Any], field: str, *, allow_empty: bool = False) -> str:
    value = payload[field]
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise _InvalidRequest
    return value


def _uuid(value: object) -> UUID:
    if isinstance(value, UUID):
        return value
    if not isinstance(value, str):
        raise _InvalidRequest
    try:
        return UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise _InvalidRequest from None


def _timestamp(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()


def _ticket_json(ticket: TicketDetail | TicketSummary) -> dict[str, object]:
    # Explicit DTO serialization prevents ORM relationship/column leakage.
    result: dict[str, object] = {
        "id": str(ticket.id),
        "ticket_number": ticket.ticket_number,
        "requester_id": str(ticket.requester_id),
        "assignee_id": None if ticket.assignee_id is None else str(ticket.assignee_id),
        "title": ticket.title,
        "category": ticket.category,
        "priority": ticket.priority,
        "status": ticket.status,
        "created_at": _timestamp(ticket.created_at),
        "updated_at": _timestamp(ticket.updated_at),
    }
    if isinstance(ticket, TicketDetail):
        result.update(
            description=ticket.description,
            resolved_at=_timestamp(ticket.resolved_at),
            closed_at=_timestamp(ticket.closed_at),
        )
    return result


def _comment_json(comment: TicketCommentResult) -> dict[str, object]:
    return {
        "id": str(comment.id),
        "ticket_id": str(comment.ticket_id),
        "author_id": str(comment.author_id),
        "author_display_name": comment.author_display_name,
        "body": comment.body,
        "created_at": _timestamp(comment.created_at),
    }


def _activity_json(activity: TicketActivityResult) -> dict[str, object]:
    return {
        "id": str(activity.id),
        "ticket_id": str(activity.ticket_id),
        "actor_user_id": str(activity.actor_user_id),
        "event_type": activity.event_type,
        "old_value": activity.old_value,
        "new_value": activity.new_value,
        "created_at": _timestamp(activity.created_at),
    }


def _page_json(page_result, serializer) -> dict[str, object]:
    return {
        "items": [serializer(item) for item in page_result.items],
        "pagination": {
            "page": page_result.page,
            "per_page": page_result.per_page,
            "total": page_result.total,
            "total_pages": page_result.total_pages,
        },
    }


def _positive_integer_query(name: str, default: int, maximum: int | None = None) -> int:
    values = request.args.getlist(name)
    if not values:
        return default
    if len(values) != 1:
        raise _InvalidRequest
    raw = values[0]
    if not raw.isascii() or not raw.isdecimal() or len(raw) > 10:
        raise _InvalidRequest
    value = int(raw)
    if value < 1 or (maximum is not None and value > maximum):
        raise _InvalidRequest
    return value


def _list_options(
    *, include_filters: bool, allow_requester_filter: bool = False
) -> tuple[dict[str, object], int, int]:
    allowed = {"page", "per_page"}
    if include_filters:
        allowed |= {"status", "priority", "category", "assignee_id"}
        if allow_requester_filter:
            allowed.add("requester_id")
    if set(request.args.keys()) - allowed:
        raise _InvalidRequest
    if any(len(request.args.getlist(key)) != 1 for key in request.args.keys()):
        raise _InvalidRequest

    page = _positive_integer_query("page", 1, maximum=MAX_PAGE_NUMBER)
    per_page = _positive_integer_query("per_page", 20, maximum=100)
    filters: dict[str, object] = {}
    if include_filters:
        for key, allowed_values in (
            ("status", TICKET_STATUSES),
            ("priority", TICKET_PRIORITIES),
            ("category", TICKET_CATEGORIES),
        ):
            if key in request.args:
                value = request.args[key]
                if value not in allowed_values:
                    raise _InvalidRequest
                filters[key] = value
        if "assignee_id" in request.args:
            filters["assignee_id"] = str(_uuid(request.args["assignee_id"]))
        if allow_requester_filter and "requester_id" in request.args:
            filters["requester_id"] = str(_uuid(request.args["requester_id"]))
    return filters, page, per_page


@tickets_blueprint.post("")
@login_required
def create_ticket() -> tuple[ResponseReturnValue, int]:
    payload = _json_object(frozenset({"title", "description", "category"}))
    title = _require_string(payload, "title")
    description = _require_string(payload, "description")
    category = _require_string(payload, "category")
    result = tickets.create_ticket(
        title=title, description=description, category=category
    )
    response = jsonify(status="ok", data={"ticket": _ticket_json(result)})
    response.status_code = 201
    response.headers["Location"] = f"/api/v1/tickets/{result.id}"
    return response, 201


@tickets_blueprint.get("")
@login_required
def list_tickets() -> ResponseReturnValue:
    try:
        roles = current_user_roles()
    except SQLAlchemyError:
        raise TicketServiceUnavailableError(
            "authorization could not be verified"
        ) from None
    is_support = has_permission(roles, "ticket.read_any")
    filters, page, per_page = _list_options(
        include_filters=True, allow_requester_filter=is_support
    )
    if is_support:
        result = tickets.list_support_queue(
            filters=filters, page=page, per_page=per_page
        )
    elif has_permission(roles, "ticket.read_own"):
        result = tickets.list_my_tickets(
            filters=filters, page=page, per_page=per_page
        )
    else:
        raise TicketPermissionDeniedError("permission denied")
    return jsonify(status="ok", data=_page_json(result, _ticket_json))


@tickets_blueprint.get("/<ticket_id>")
@login_required
def get_ticket(ticket_id: str) -> ResponseReturnValue:
    ticket_uuid = _uuid(ticket_id)
    result = tickets.get_ticket(ticket_uuid)
    return jsonify(status="ok", data={"ticket": _ticket_json(result)})


@tickets_blueprint.post("/<ticket_id>/assign")
@login_required
def assign_ticket(ticket_id: str) -> ResponseReturnValue:
    ticket_uuid = _uuid(ticket_id)
    payload = _json_object(frozenset({"assignee_id"}))
    assignee_value = payload["assignee_id"]
    if assignee_value is not None and (
        not isinstance(assignee_value, str) or not assignee_value.strip()
    ):
        raise _InvalidRequest
    assignee_id = None if assignee_value is None else _uuid(assignee_value)
    result = tickets.assign_ticket(ticket_uuid, assignee_id)
    return jsonify(status="ok", data={"ticket": _ticket_json(result)})


@tickets_blueprint.patch("/<ticket_id>/priority")
@login_required
def change_priority(ticket_id: str) -> ResponseReturnValue:
    ticket_uuid = _uuid(ticket_id)
    payload = _json_object(frozenset({"priority"}))
    priority = _require_string(payload, "priority")
    if priority not in TICKET_PRIORITIES:
        raise _InvalidRequest
    result = tickets.change_ticket_priority(ticket_uuid, priority)
    return jsonify(status="ok", data={"ticket": _ticket_json(result)})


@tickets_blueprint.patch("/<ticket_id>/status")
@login_required
def change_status(ticket_id: str) -> ResponseReturnValue:
    ticket_uuid = _uuid(ticket_id)
    payload = _json_object(frozenset({"status"}))
    status = _require_string(payload, "status")
    if status not in TICKET_STATUSES:
        raise _InvalidRequest
    if status in {"in_progress", "waiting_for_requester"}:
        result = tickets.change_ticket_status(ticket_uuid, status)
    elif status == "resolved":
        result = tickets.resolve_ticket(ticket_uuid)
    elif status == "closed":
        result = tickets.close_ticket(ticket_uuid)
    else:
        result = tickets.reopen_ticket(ticket_uuid)
    return jsonify(status="ok", data={"ticket": _ticket_json(result)})


@tickets_blueprint.post("/<ticket_id>/comments")
@login_required
def add_comment(ticket_id: str) -> tuple[ResponseReturnValue, int]:
    ticket_uuid = _uuid(ticket_id)
    payload = _json_object(frozenset({"body"}))
    body = _require_string(payload, "body")
    result = tickets.add_ticket_comment(ticket_uuid, body)
    return jsonify(status="ok", data={"comment": _comment_json(result)}), 201


@tickets_blueprint.get("/<ticket_id>/comments")
@login_required
def list_comments(ticket_id: str) -> ResponseReturnValue:
    ticket_uuid = _uuid(ticket_id)
    _filters, page, per_page = _list_options(include_filters=False)
    result = tickets.list_ticket_comments(
        ticket_uuid, page=page, per_page=per_page
    )
    return jsonify(status="ok", data=_page_json(result, _comment_json))


@tickets_blueprint.get("/<ticket_id>/activity")
@login_required
def list_activity(ticket_id: str) -> ResponseReturnValue:
    ticket_uuid = _uuid(ticket_id)
    _filters, page, per_page = _list_options(include_filters=False)
    result = tickets.list_ticket_activity(
        ticket_uuid, page=page, per_page=per_page
    )
    return jsonify(status="ok", data=_page_json(result, _activity_json))
