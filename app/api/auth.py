"""Cookie-based authentication API."""

from __future__ import annotations

from flask import Blueprint, abort, g, jsonify, request, session
from flask.typing import ResponseReturnValue
from flask_wtf.csrf import generate_csrf
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.exceptions import HTTPException

from app.security.authentication import (
    AuthenticationFailedError,
    AuthenticationServiceError,
    authenticate_user,
)
from app.security.sessions import (
    CurrentUser,
    current_user_roles,
    establish_authenticated_session,
    login_required,
)
from app.services.session_lifecycle import (
    SessionInvalidationError,
    invalidate_user_sessions,
)

auth_blueprint = Blueprint("auth_api", __name__, url_prefix="/api/v1/auth")


def _error(code: str, message: str, status: int) -> tuple[ResponseReturnValue, int]:
    return jsonify(error={"code": code, "message": message}), status


@auth_blueprint.errorhandler(HTTPException)
def _http_error(error: HTTPException) -> tuple[ResponseReturnValue, int]:
    if error.code == 503:
        return _error("service_unavailable", "The service is temporarily unavailable.", 503)
    if error.code == 401:
        return _error("authentication_required", "Authentication is required.", 401)
    status = error.code or 500
    return _error("request_failed", "The request could not be completed.", status)


@auth_blueprint.get("/csrf")
def csrf_token() -> ResponseReturnValue:
    """Return a token clients can submit in the X-CSRFToken header."""
    response = jsonify(status="ok", data={"csrf_token": generate_csrf()})
    response.headers["Cache-Control"] = "no-store"
    return response


@auth_blueprint.post("/login")
def login() -> ResponseReturnValue:
    """Authenticate credentials, then rotate the cookie-backed session."""
    if not request.is_json:
        return _error("invalid_request", "A JSON object with email and password is required.", 400)
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or set(payload) != {"email", "password"}:
        return _error("invalid_request", "A JSON object with email and password is required.", 400)
    if not isinstance(payload["email"], str) or not isinstance(payload["password"], str):
        return _error("invalid_request", "Email and password must be strings.", 400)

    try:
        identity = authenticate_user(payload["email"], payload["password"])
    except AuthenticationFailedError:
        return _error("authentication_failed", "Invalid email or password.", 401)
    except AuthenticationServiceError:
        return _error("service_unavailable", "The service is temporarily unavailable.", 503)

    establish_authenticated_session(identity)
    # Session rotation removes the pre-login CSRF state. Return the new token
    # alongside the new cookie so the client can safely make its next mutation.
    fresh_csrf_token = generate_csrf()
    return jsonify(status="ok", data={"csrf_token": fresh_csrf_token}), 200


@auth_blueprint.post("/logout")
@login_required
def logout() -> ResponseReturnValue:
    """Invalidate every cookie for this account before clearing this one."""
    current_user: CurrentUser = g.current_user
    try:
        invalidate_user_sessions(current_user.user_id)
    except SessionInvalidationError:
        return _error("service_unavailable", "The service is temporarily unavailable.", 503)

    session.clear()
    return jsonify(status="ok", data={"message": "Logged out."}), 200


@auth_blueprint.get("/me")
@login_required
def me() -> ResponseReturnValue:
    """Return the validated identity and roles loaded fresh from PostgreSQL."""
    current_user: CurrentUser = g.current_user
    try:
        roles = sorted(current_user_roles())
    except SQLAlchemyError:
        return _error("service_unavailable", "The service is temporarily unavailable.", 503)
    return jsonify(
        status="ok",
        data={
            "id": str(current_user.user_id),
            "display_name": current_user.display_name,
            "roles": roles,
        },
    ), 200
