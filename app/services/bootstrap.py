"""Secure first-administrator bootstrap operation."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import AdministrativeAudit, Role, User, UserRole
from app.security.passwords import hash_password

# A stable application-specific PostgreSQL transaction advisory-lock key.
_BOOTSTRAP_LOCK_KEY = 7_483_920_142_233_101


class BootstrapError(Exception):
    """Base class for safe first-administrator bootstrap failures."""


class InvalidBootstrapInputError(BootstrapError, ValueError):
    """Bootstrap fields are missing or outside supported limits."""


class BootstrapAlreadyCompletedError(BootstrapError):
    """An active administrator already exists."""


class BootstrapEmailConflictError(BootstrapError):
    """The normalized email address is already in use."""


class BootstrapOperationFailedError(BootstrapError):
    """Bootstrap could not be completed safely."""


def _normalize_email(value: object) -> str:
    if not isinstance(value, str):
        raise InvalidBootstrapInputError("email must be a string")
    email = value.strip().lower()
    if not email or len(email) > 320:
        raise InvalidBootstrapInputError("email is required and must be at most 320 characters")
    return email


def create_first_administrator(
    *, email: object, display_name: object, password: object
) -> UUID:
    """Create the first active administrator atomically and return its ID.

    The transaction-scoped advisory lock serializes independent CLI processes.
    Password hashing happens before acquiring the lock; raw credentials are
    never written to the database, audit metadata, or logs.
    """
    normalized_email = _normalize_email(email)
    if not isinstance(display_name, str):
        raise InvalidBootstrapInputError("display name must be a string")
    normalized_display_name = display_name.strip()
    if not normalized_display_name or len(normalized_display_name) > 120:
        raise InvalidBootstrapInputError(
            "display name is required and must be at most 120 characters"
        )
    try:
        password_hash = hash_password(password)
    except (TypeError, ValueError) as exc:
        raise InvalidBootstrapInputError(str(exc)) from None

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                session.execute(select(func.pg_advisory_xact_lock(_BOOTSTRAP_LOCK_KEY)))

                # The same row is locked by role-management operations, so a
                # concurrent administrator assignment cannot pass this check.
                admin_role = session.scalar(
                    select(Role)
                    .where(Role.name == "administrator")
                    .with_for_update()
                )
                if admin_role is None:
                    raise BootstrapOperationFailedError(
                        "administrator role is unavailable"
                    )

                active_admin_id = session.scalar(
                    select(User.id)
                    .join(UserRole, UserRole.user_id == User.id)
                    .join(Role, Role.id == UserRole.role_id)
                    .where(User.is_active.is_(True), Role.name == "administrator")
                    .limit(1)
                )
                if active_admin_id is not None:
                    raise BootstrapAlreadyCompletedError(
                        "an active administrator already exists"
                    )

                if session.scalar(select(User.id).where(User.email == normalized_email)) is not None:
                    raise BootstrapEmailConflictError("email address is already in use")

                user = User(
                    email=normalized_email,
                    display_name=normalized_display_name,
                    password_hash=password_hash,
                    is_active=True,
                    session_version=1,
                )
                session.add(user)
                session.flush()
                session.add(
                    UserRole(
                        user_id=user.id,
                        role_id=admin_role.id,
                        assigned_by_user_id=None,
                    )
                )
                session.add(
                    AdministrativeAudit(
                        actor_user_id=None,
                        target_user_id=user.id,
                        event_type="user_created",
                        details={"source": "flask_cli_bootstrap"},
                    )
                )
                # user_created is constrained to have no role_id; this separate
                # event carries the administrator role reference.
                session.add(
                    AdministrativeAudit(
                        actor_user_id=None,
                        target_user_id=user.id,
                        role_id=admin_role.id,
                        event_type="role_assigned",
                        details={"source": "flask_cli_bootstrap"},
                    )
                )
                session.flush()
                user_id = user.id
    except BootstrapError:
        raise
    except IntegrityError as exc:
        original = getattr(exc, "orig", None)
        diagnostics = getattr(original, "diag", None)
        constraint_name = getattr(diagnostics, "constraint_name", None)
        if constraint_name in {"users_email_key", "uq_users_email"}:
            raise BootstrapEmailConflictError(
                "email address is already in use"
            ) from None
        raise BootstrapOperationFailedError(
            "administrator bootstrap could not be completed"
        ) from None
    except Exception:
        raise BootstrapOperationFailedError(
            "administrator bootstrap could not be completed"
        ) from None

    return user_id
