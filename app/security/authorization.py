"""Server-side role and permission checks for CloudDesk requests."""

from __future__ import annotations

from collections.abc import Iterable
from functools import wraps
from types import MappingProxyType
from typing import Any, Callable, Mapping, ParamSpec, TypeVar

from flask import abort, g
from sqlalchemy.exc import SQLAlchemyError

from app.security.sessions import current_user_roles

_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "requester": frozenset(
        {
            "profile.read",
            "ticket.create",
            "ticket.read_own",
            "ticket.comment_own",
            "ticket.close_own",
            "ticket.reopen_own",
        }
    ),
    "agent": frozenset(
        {
            "profile.read",
            "ticket.read_own",
            "ticket.read_any",
            "ticket.assign",
            "ticket.change_priority",
            "ticket.change_status",
            "ticket.resolve",
            "ticket.comment_support",
        }
    ),
    "administrator": frozenset(
        {
            "profile.read",
            "ticket.read_own",
            "ticket.read_any",
            "ticket.assign",
            "ticket.change_priority",
            "ticket.change_status",
            "ticket.resolve",
            "ticket.comment_support",
            "user.manage",
            "role.manage",
            "audit.read",
        }
    ),
}

ROLE_PERMISSIONS: Mapping[str, frozenset[str]] = MappingProxyType(_ROLE_PERMISSIONS)
KNOWN_PERMISSIONS = frozenset().union(*ROLE_PERMISSIONS.values())
KNOWN_ROLES = frozenset(ROLE_PERMISSIONS)

_P = ParamSpec("_P")
_R = TypeVar("_R")


def has_permission(roles: Iterable[str], permission: str) -> bool:
    """Return whether any recognized role grants a known permission.

    Unknown role names and permission names are denied by default.
    """
    if not isinstance(permission, str) or permission not in KNOWN_PERMISSIONS:
        return False
    if isinstance(roles, str):
        return permission in ROLE_PERMISSIONS.get(roles, frozenset())
    try:
        return any(
            permission in ROLE_PERMISSIONS.get(role, frozenset())
            for role in roles
            if isinstance(role, str)
        )
    except TypeError:
        return False


def _validated_roles() -> frozenset[str]:
    """Get request roles only after validating the current database identity."""
    if getattr(g, "session_validation_unavailable", False):
        abort(503)
    if getattr(g, "current_user", None) is None:
        abort(401)
    try:
        return current_user_roles()
    except SQLAlchemyError:
        abort(503)


def require_permission(permission: str) -> None:
    """Require an authenticated user with a database-backed permission.

    Resource ownership and state-transition checks remain separate policies.
    """
    roles = _validated_roles()
    if not has_permission(roles, permission):
        abort(403)


def roles_required(*required_roles: str) -> Callable[[Callable[_P, _R]], Callable[_P, _R]]:
    """Protect a route when the authenticated user has any named role."""
    if not required_roles or any(not isinstance(role, str) for role in required_roles):
        raise ValueError("one or more role names are required")

    def decorate(view: Callable[_P, _R]) -> Callable[_P, _R]:
        @wraps(view)
        def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> Any:
            roles = _validated_roles()
            if not any(role in KNOWN_ROLES and role in roles for role in required_roles):
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorate


def permission_required(permission: str) -> Callable[[Callable[_P, _R]], Callable[_P, _R]]:
    """Protect a route using a named permission from the central map."""
    def decorate(view: Callable[_P, _R]) -> Callable[_P, _R]:
        @wraps(view)
        def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> Any:
            require_permission(permission)
            return view(*args, **kwargs)

        return wrapped

    return decorate
