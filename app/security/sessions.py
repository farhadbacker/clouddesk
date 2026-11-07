"""Signed-cookie session creation and PostgreSQL-backed validation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any, Callable, ParamSpec, TypeVar
from uuid import UUID

from flask import Flask, abort, g, session
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import Role, User, UserRole
from app.security.authentication import AuthenticatedUser

SESSION_LIFETIME = timedelta(hours=8)
USER_ID_CLAIM = "user_id"
SESSION_VERSION_CLAIM = "session_version"
SESSION_ISSUED_AT_CLAIM = "session_issued_at"
_AUTH_CLAIMS = frozenset(
    {USER_ID_CLAIM, SESSION_VERSION_CLAIM, SESSION_ISSUED_AT_CLAIM}
)


@dataclass(frozen=True, slots=True)
class CurrentUser:
    """Sanitized current-user context; intentionally excludes credentials."""

    user_id: UUID
    display_name: str
    session_version: int


def _utc_now(value: datetime | None = None) -> datetime:
    now = datetime.now(UTC) if value is None else value
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("session time must be timezone-aware")
    return now.astimezone(UTC)


def establish_authenticated_session(
    authenticated_user: AuthenticatedUser,
    *,
    now: datetime | None = None,
) -> None:
    """Replace existing session state with only trusted identity claims."""
    if not isinstance(authenticated_user.user_id, UUID):
        raise TypeError("authenticated user ID must be a UUID")
    if type(authenticated_user.session_version) is not int or authenticated_user.session_version < 1:
        raise ValueError("session version must be a positive integer")

    issued_at = _utc_now(now)
    session.clear()
    session[USER_ID_CLAIM] = str(authenticated_user.user_id)
    session[SESSION_VERSION_CLAIM] = authenticated_user.session_version
    session[SESSION_ISSUED_AT_CLAIM] = issued_at.isoformat(timespec="microseconds")
    session.permanent = True


def _clear_invalid_session() -> None:
    session.clear()
    g.current_user = None
    g.current_user_roles = frozenset()
    g._current_user_roles_loaded = True


def _load_current_user() -> None:
    """Validate every session-bearing request against current PostgreSQL state."""
    g.current_user = None
    g.current_user_roles = frozenset()
    g._current_user_roles_loaded = False
    present = _AUTH_CLAIMS.intersection(session.keys())
    if not present:
        return
    if present != _AUTH_CLAIMS:
        _clear_invalid_session()
        return

    try:
        raw_user_id = session[USER_ID_CLAIM]
        raw_version = session[SESSION_VERSION_CLAIM]
        raw_issued_at = session[SESSION_ISSUED_AT_CLAIM]
        if not isinstance(raw_user_id, str):
            raise ValueError("invalid user ID claim")
        user_id = UUID(raw_user_id)
        if type(raw_version) is not int or raw_version < 1:
            raise ValueError("invalid session version claim")
        if not isinstance(raw_issued_at, str):
            raise ValueError("invalid issue timestamp")
        issued_at = datetime.fromisoformat(raw_issued_at)
        if issued_at.tzinfo is None or issued_at.utcoffset() is None:
            raise ValueError("issue timestamp must include a timezone")
        issued_at = issued_at.astimezone(UTC)
        now = _utc_now()
        if issued_at > now or now >= issued_at + SESSION_LIFETIME:
            _clear_invalid_session()
            return
    except (ValueError, TypeError, OverflowError, OSError):
        _clear_invalid_session()
        return

    try:
        user = db.session.scalar(select(User).where(User.id == user_id))
    except SQLAlchemyError:
        # Fail closed without destroying a potentially valid cookie during a
        # transient database outage. Protected handlers return service unavailable.
        g.session_validation_unavailable = True
        return

    if user is None or not user.is_active or user.session_version != raw_version:
        _clear_invalid_session()
        return

    g.current_user = CurrentUser(
        user_id=user.id,
        display_name=user.display_name,
        session_version=user.session_version,
    )


def init_session_management(app: Flask) -> None:
    """Install request-time session validation on the application."""
    app.before_request(_load_current_user)


def current_user_roles() -> frozenset[str]:
    """Return roles loaded from PostgreSQL once for this request.

    The request-local cache is populated only from the current database query;
    cookie claims and prior-request role values are never used as a fallback.
    """
    user: CurrentUser | None = getattr(g, "current_user", None)
    if user is None:
        g.current_user_roles = frozenset()
        g._current_user_roles_loaded = True
        return g.current_user_roles
    if getattr(g, "_current_user_roles_loaded", False):
        return g.current_user_roles

    names = db.session.scalars(
        select(Role.name)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user.user_id)
    ).all()
    g.current_user_roles = frozenset(names)
    g._current_user_roles_loaded = True
    return g.current_user_roles


_P = ParamSpec("_P")
_R = TypeVar("_R")


def login_required(view: Callable[_P, _R]) -> Callable[_P, _R]:
    """Protect a future view using the validated trusted request context."""
    @wraps(view)
    def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> Any:
        if getattr(g, "session_validation_unavailable", False):
            abort(503)
        if getattr(g, "current_user", None) is None:
            abort(401)
        return view(*args, **kwargs)

    return wrapped
