"""Versioned REST endpoints for administrative user and role operations."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from flask import Blueprint, g, jsonify, request
from flask.typing import ResponseReturnValue
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from app.security.authorization import permission_required
from app.security.sessions import login_required
from app.services import users as users_service
from app.services.users import (
    AccountStateChangeFailedError,
    AccountStateError,
    ActiveTicketAssignmentError,
    AuditLogResult,
    DuplicateEmailError,
    InvalidRoleManagementInputError,
    InvalidUserDataError,
    LastAdministratorRemovalError,
    LastRoleRemovalError,
    MAX_PAGE_NUMBER,
    MAX_PAGE_SIZE,
    PageResult,
    RoleManagementError,
    RoleManagementFailedError,
    RoleNotFoundError,
    RoleResult,
    UserCreationError,
    UserCreationFailedError,
    UserDetail,
    UserNotFoundError,
    UserSummary,
)

admin_blueprint = Blueprint("admin_api", __name__, url_prefix="/api/v1/admin")


class _InvalidRequest(Exception):
    """Internal marker for safe request validation failures."""


def _error(code: str, message: str, status: int) -> tuple[ResponseReturnValue, int]:
    return jsonify(error={"code": code, "message": message}), status


@admin_blueprint.errorhandler(_InvalidRequest)
def _invalid_request(_error_value: _InvalidRequest) -> tuple[ResponseReturnValue, int]:
    return _error("invalid_request", "The request is invalid.", 400)


@admin_blueprint.errorhandler(UserCreationError)
def _user_creation_error(error: UserCreationError) -> tuple[ResponseReturnValue, int]:
    if isinstance(error, InvalidUserDataError):
        return _error("invalid_request", "The request is invalid.", 400)
    if isinstance(error, DuplicateEmailError):
        return _error("duplicate_email", "The email address is already in use.", 409)
    if isinstance(error, UserCreationFailedError):
        return _error("request_failed", "User creation could not be completed.", 500)
    return _error("request_failed", "The request could not be completed.", 500)


@admin_blueprint.errorhandler(AccountStateError)
def _account_state_error(error: AccountStateError) -> tuple[ResponseReturnValue, int]:
    if isinstance(error, UserNotFoundError):
        return _error("resource_not_found", "The requested user was not found.", 404)
    if isinstance(error, AccountStateChangeFailedError):
        return _error("request_failed", "Account state change could not be completed.", 500)
    return _error("request_failed", "The request could not be completed.", 500)


@admin_blueprint.errorhandler(RoleManagementError)
def _role_management_error(error: RoleManagementError) -> tuple[ResponseReturnValue, int]:
    if isinstance(error, InvalidRoleManagementInputError):
        return _error("invalid_request", "The request is invalid.", 400)
    if isinstance(error, RoleNotFoundError):
        return _error("resource_not_found", "The requested role was not found.", 404)
    if isinstance(error, LastRoleRemovalError):
        return _error("role_conflict", "A user must retain at least one role.", 409)
    if isinstance(error, LastAdministratorRemovalError):
        return _error("admin_conflict", "The system must retain an active administrator.", 409)
    if isinstance(error, ActiveTicketAssignmentError):
        return _error("agent_conflict", "Agent role cannot be removed while active tickets are assigned.", 409)
    if isinstance(error, RoleManagementFailedError):
        return _error("request_failed", "Role change could not be completed.", 500)
    return _error("request_failed", "The request could not be completed.", 500)


@admin_blueprint.errorhandler(HTTPException)
def _http_error(error: HTTPException) -> tuple[ResponseReturnValue, int]:
    if isinstance(error, CSRFError):
        return _error("csrf_failed", "A valid CSRF token is required.", 400)
    status = error.code or 500
    known = {
        400: ("invalid_request", "The request is invalid."),
        401: ("authentication_required", "Authentication is required."),
        403: ("permission_denied", "You are not allowed to perform this action."),
        404: ("resource_not_found", "The requested resource was not found."),
        409: ("conflict", "The requested operation conflicts with current state."),
        413: ("request_too_large", "The request is too large."),
        503: ("service_unavailable", "The service is temporarily unavailable."),
    }
    code, message = known.get(
        status, ("request_failed", "The request could not be completed.")
    )
    return _error(code, message, status)


@admin_blueprint.errorhandler(Exception)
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


def _user_json(user: UserDetail | UserSummary) -> dict[str, object]:
    # Explicit DTO serialization prevents ORM leakage.
    return {
        "id": str(user.id),
        "email": user.email,
        "display_name": user.display_name,
        "is_active": user.is_active,
        "roles": list(user.roles),
        "created_at": _timestamp(user.created_at),
        "updated_at": _timestamp(user.updated_at),
    }


def _role_json(role: RoleResult) -> dict[str, object]:
    return {
        "id": str(role.id),
        "name": role.name,
        "description": role.description,
    }


def _audit_json(audit: AuditLogResult) -> dict[str, object]:
    return {
        "id": str(audit.id),
        "actor_user_id": str(audit.actor_user_id) if audit.actor_user_id else None,
        "actor_display_name": audit.actor_display_name,
        "target_user_id": str(audit.target_user_id),
        "target_display_name": audit.target_display_name,
        "event_type": audit.event_type,
        "role_name": audit.role_name,
        "details": audit.details,
        "created_at": _timestamp(audit.created_at),
    }


def _page_json(page_result: PageResult[Any], serializer) -> dict[str, object]:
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


def _actor_id() -> UUID:
    actor = getattr(g, "current_user", None)
    if actor is None or not isinstance(getattr(actor, "user_id", None), UUID):
        raise _InvalidRequest
    return actor.user_id


@admin_blueprint.get("/users")
@login_required
@permission_required("user.manage")
def list_users() -> ResponseReturnValue:
    allowed = {"page", "per_page", "is_active"}
    if set(request.args.keys()) - allowed:
        raise _InvalidRequest
    if any(len(request.args.getlist(key)) != 1 for key in request.args.keys()):
        raise _InvalidRequest

    page = _positive_integer_query("page", 1, maximum=MAX_PAGE_NUMBER)
    per_page = _positive_integer_query("per_page", 20, maximum=MAX_PAGE_SIZE)

    is_active: bool | None = None
    if "is_active" in request.args:
        raw_active = request.args["is_active"].strip().lower()
        if raw_active == "true":
            is_active = True
        elif raw_active == "false":
            is_active = False
        else:
            raise _InvalidRequest

    result = users_service.list_users(is_active=is_active, page=page, per_page=per_page)
    return jsonify(status="ok", data=_page_json(result, _user_json))


@admin_blueprint.post("/users")
@login_required
@permission_required("user.manage")
def create_user() -> tuple[ResponseReturnValue, int]:
    payload = _json_object(frozenset({"email", "display_name", "initial_role"}))
    email = _require_string(payload, "email")
    display_name = _require_string(payload, "display_name")
    initial_role = _require_string(payload, "initial_role")

    actor_id = _actor_id()
    user_detail, setup_token = users_service.create_user_with_detail(
        email=email,
        display_name=display_name,
        initial_role=initial_role,
        actor_user_id=actor_id,
    )
    response = jsonify(
        status="ok",
        data={
            "user": _user_json(user_detail),
            "setup_token": setup_token,
        },
    )
    response.status_code = 201
    response.headers["Location"] = f"/api/v1/admin/users/{user_detail.id}"
    return response, 201


@admin_blueprint.get("/users/<user_id>")
@login_required
@permission_required("user.manage")
def get_user(user_id: str) -> ResponseReturnValue:
    user_uuid = _uuid(user_id)
    user_detail = users_service.get_user_detail(user_uuid)
    return jsonify(status="ok", data={"user": _user_json(user_detail)})


@admin_blueprint.patch("/users/<user_id>")
@login_required
@permission_required("user.manage")
def update_user_status(user_id: str) -> ResponseReturnValue:
    user_uuid = _uuid(user_id)
    payload = _json_object(frozenset({"is_active"}))
    is_active = payload["is_active"]
    if type(is_active) is not bool:
        raise _InvalidRequest

    actor_id = _actor_id()
    if is_active:
        users_service.activate_user(user_uuid, actor_user_id=actor_id)
    else:
        users_service.deactivate_user(user_uuid, actor_user_id=actor_id)

    user_detail = users_service.get_user_detail(user_uuid)
    return jsonify(status="ok", data={"user": _user_json(user_detail)})


@admin_blueprint.get("/roles")
@login_required
@permission_required("role.manage")
def list_roles() -> ResponseReturnValue:
    roles = users_service.list_roles()
    return jsonify(status="ok", data={"roles": [_role_json(r) for r in roles]})


@admin_blueprint.put("/users/<user_id>/roles/<role_name>")
@login_required
@permission_required("role.manage")
def assign_role(user_id: str, role_name: str) -> ResponseReturnValue:
    user_uuid = _uuid(user_id)
    actor_id = _actor_id()
    users_service.assign_role(user_uuid, role_name, actor_id)
    user_detail = users_service.get_user_detail(user_uuid)
    return jsonify(status="ok", data={"user": _user_json(user_detail)})


@admin_blueprint.delete("/users/<user_id>/roles/<role_name>")
@login_required
@permission_required("role.manage")
def remove_role(user_id: str, role_name: str) -> ResponseReturnValue:
    user_uuid = _uuid(user_id)
    actor_id = _actor_id()
    users_service.remove_role(user_uuid, role_name, actor_id)
    user_detail = users_service.get_user_detail(user_uuid)
    return jsonify(status="ok", data={"user": _user_json(user_detail)})


@admin_blueprint.get("/audit")
@login_required
@permission_required("audit.read")
def list_audit_logs() -> ResponseReturnValue:
    allowed = {"page", "per_page"}
    if set(request.args.keys()) - allowed:
        raise _InvalidRequest
    if any(len(request.args.getlist(key)) != 1 for key in request.args.keys()):
        raise _InvalidRequest

    page = _positive_integer_query("page", 1, maximum=MAX_PAGE_NUMBER)
    per_page = _positive_integer_query("per_page", 20, maximum=MAX_PAGE_SIZE)

    result = users_service.list_audit_logs(page=page, per_page=per_page)
    return jsonify(status="ok", data=_page_json(result, _audit_json))

