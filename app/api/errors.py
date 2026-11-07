"""Shared JSON errors for versioned API endpoints."""

from __future__ import annotations

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException


_API_ERRORS = {
    401: ("authentication_required", "Authentication is required."),
    403: ("permission_denied", "You are not allowed to perform this action."),
    404: ("resource_not_found", "The requested resource was not found."),
    503: ("service_unavailable", "The service is temporarily unavailable."),
}


def register_api_error_handlers(app: Flask) -> None:
    """Return stable JSON errors for API HTTP exceptions.

    Blueprint-specific handlers, including the existing auth API handler, keep
    precedence so established authentication response formats do not change.
    """
    @app.errorhandler(HTTPException)
    def handle_api_http_error(error: HTTPException):
        if not request.path.startswith("/api/"):
            return error
        status = error.code or 500
        code, message = _API_ERRORS.get(
            status,
            ("request_failed", "The request could not be completed."),
        )
        return jsonify(error={"code": code, "message": message}), status
