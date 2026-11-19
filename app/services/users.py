"""Transactional user creation operations."""

from __future__ import annotations
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Generic, TypeVar
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.extensions import db
from app.models import AdministrativeAudit, PasswordSetupToken, Role, Ticket, User, UserRole
from app.security.tokens import issue_password_token

T = TypeVar("T")

DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
MAX_PAGE_NUMBER = 1000

_ALLOWED_INITIAL_ROLES = frozenset({"requester", "agent"})


class UserCreationError(Exception):
    """Base error for safe, expected user-creation failures."""


class InvalidUserDataError(UserCreationError, ValueError):
    """Required input is missing or invalid."""


class DuplicateEmailError(UserCreationError):
    """The normalized email address is already in use."""


class UserCreationFailedError(UserCreationError):
    """A database constraint prevented user creation."""


def normalize_email(value: object) -> str:
    """Match User's existing strip-and-lower normalization behavior."""
    if not isinstance(value, str):
        raise InvalidUserDataError("email must be a string")
    normalized = value.strip().lower()
    if not normalized or len(normalized) > 320:
        raise InvalidUserDataError("email is required and must be at most 320 characters")
    return normalized


def create_user(*, email: object, display_name: object, initial_role: object, actor_user_id: UUID | None = None) -> str:
    """Create a user and return its setup token after all writes commit.

    A dedicated session makes the transaction independent of any request-scoped
    read transaction. The raw setup token exists only in memory and is returned
    only after commit succeeds.
    """
    normalized_email = normalize_email(email)
    if not isinstance(display_name, str):
        raise InvalidUserDataError("display_name must be a string")
    normalized_display_name = display_name.strip()
    if not normalized_display_name or len(normalized_display_name) > 120:
        raise InvalidUserDataError("display_name is required and must be at most 120 characters")
    if not isinstance(initial_role, str):
        raise InvalidUserDataError("initial_role must be requester or agent")
    role_name = initial_role.strip().lower()
    if role_name not in _ALLOWED_INITIAL_ROLES:
        raise InvalidUserDataError("initial_role must be requester or agent")

    raw_setup_token: str
    try:
        # Never nest a begin() on Flask-SQLAlchemy's request-scoped session.
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                role = session.scalar(select(Role).where(Role.name == role_name))
                if role is None:
                    raise UserCreationFailedError("user creation could not be completed")
                if session.scalar(select(User.id).where(User.email == normalized_email)) is not None:
                    raise DuplicateEmailError("email address is already in use")

                user = User(email=normalized_email, display_name=normalized_display_name)
                session.add(user)
                session.flush()
                session.add(UserRole(user_id=user.id, role_id=role.id, assigned_by_user_id=actor_user_id))
                raw_setup_token = issue_password_token(
                    session, user_id=user.id, purpose="setup", created_by_user_id=actor_user_id
                )
                session.add(AdministrativeAudit(
                    actor_user_id=actor_user_id, target_user_id=user.id, event_type="user_created"
                ))
                session.add(AdministrativeAudit(
                    actor_user_id=actor_user_id, target_user_id=user.id,
                    role_id=role.id, event_type="role_assigned"
                ))
                session.flush()
    except DuplicateEmailError:
        raise
    except IntegrityError as exc:
        # Handles concurrent requests racing on the database unique index.
        original = getattr(exc, "orig", None)
        diagnostics = getattr(original, "diag", None)
        constraint_name = getattr(diagnostics, "constraint_name", None)
        if constraint_name in {"users_email_key", "uq_users_email"}:
            raise DuplicateEmailError("email address is already in use") from None
        raise UserCreationFailedError("user creation could not be completed") from None
    except UserCreationError:
        raise
    except Exception:
        # Do not expose SQL, connection, or token-service details to callers.
        raise UserCreationFailedError("user creation could not be completed") from None

    return raw_setup_token


class AccountStateError(Exception):
    """Base error for account activation state changes."""


class UserNotFoundError(AccountStateError):
    """The requested account does not exist."""


class AccountStateChangeFailedError(AccountStateError):
    """An account state change could not be completed."""


def _set_user_active(
    user_id: UUID,
    *,
    actor_user_id: UUID,
    is_active: bool,
) -> None:
    """Apply one activation transition and its audit record atomically."""
    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user = session.scalar(
                    select(User)
                    .where(User.id == user_id)
                    .with_for_update()
                )
                if user is None:
                    raise UserNotFoundError("user account was not found")
                if user.is_active == is_active:
                    return

                if is_active:
                    event_type = "user_activated"
                else:
                    user.session_version += 1
                    user.is_active = False
                    now = datetime.now(UTC)
                    session.execute(
                        update(PasswordSetupToken)
                        .where(
                            PasswordSetupToken.user_id == user.id,
                            PasswordSetupToken.consumed_at.is_(None),
                        )
                        .values(consumed_at=now)
                    )
                    event_type = "user_deactivated"

                if is_active:
                    user.is_active = True

                session.add(
                    AdministrativeAudit(
                        actor_user_id=actor_user_id,
                        target_user_id=user.id,
                        event_type=event_type,
                    )
                )
                session.flush()
    except UserNotFoundError:
        raise
    except Exception:
        # Keep persistence errors and internal details away from callers.
        raise AccountStateChangeFailedError(
            "account state change could not be completed"
        ) from None


def activate_user(user_id: UUID, *, actor_user_id: UUID) -> None:
    """Activate an existing user and record the transition once."""
    _set_user_active(user_id, actor_user_id=actor_user_id, is_active=True)


def deactivate_user(user_id: UUID, *, actor_user_id: UUID) -> None:
    """Deactivate a user, invalidate sessions and outstanding tokens."""
    _set_user_active(user_id, actor_user_id=actor_user_id, is_active=False)


class RoleManagementError(Exception):
    """Base error for safe role assignment changes."""


class InvalidRoleManagementInputError(RoleManagementError, ValueError):
    """Role-management arguments are invalid."""


class RoleNotFoundError(RoleManagementError):
    """The requested controlled role does not exist."""


class LastRoleRemovalError(RoleManagementError):
    """A user must retain at least one role."""


class LastAdministratorRemovalError(RoleManagementError):
    """The system must retain at least one active administrator."""


class ActiveTicketAssignmentError(RoleManagementError):
    """An agent role cannot be removed while active tickets remain assigned."""


class RoleManagementFailedError(RoleManagementError):
    """A role assignment change could not be completed."""


_ALLOWED_ROLES = frozenset({"requester", "agent", "administrator"})


def _validate_role_change_inputs(
    user_id: object,
    role_name: object,
    actor_user_id: object,
) -> tuple[UUID, str, UUID]:
    if not isinstance(user_id, UUID):
        raise InvalidRoleManagementInputError("user_id must be a UUID")
    if not isinstance(actor_user_id, UUID):
        raise InvalidRoleManagementInputError("actor_user_id must be a UUID")
    if not isinstance(role_name, str):
        raise InvalidRoleManagementInputError("role_name must be requester, agent, or administrator")
    normalized_role_name = role_name.strip().lower()
    if normalized_role_name not in _ALLOWED_ROLES:
        raise InvalidRoleManagementInputError("role_name must be requester, agent, or administrator")
    return user_id, normalized_role_name, actor_user_id


def _change_role(
    user_id: UUID,
    role_name: str,
    actor_user_id: UUID,
    *,
    assign: bool,
) -> None:
    """Change a user's role in one serialized transaction."""
    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                # All role changes for one user serialize on this row.
                user = session.scalar(
                    select(User).where(User.id == user_id).with_for_update()
                )
                if user is None:
                    raise UserNotFoundError("user account was not found")

                # Serializing changes to the administrator role row prevents
                # concurrent demotions of separate final administrators.
                role = session.scalar(
                    select(Role)
                    .where(Role.name == role_name)
                    .with_for_update()
                )
                if role is None:
                    raise RoleNotFoundError("role was not found")

                assignment = session.get(UserRole, (user.id, role.id))
                if assign:
                    if assignment is not None:
                        return
                    session.add(
                        UserRole(
                            user_id=user.id,
                            role_id=role.id,
                            assigned_by_user_id=actor_user_id,
                        )
                    )
                    event_type = "role_assigned"
                else:
                    if assignment is None:
                        return
                    role_count = session.scalar(
                        select(func.count())
                        .select_from(UserRole)
                        .where(UserRole.user_id == user.id)
                    )
                    if role_count is not None and role_count <= 1:
                        raise LastRoleRemovalError("a user must retain at least one role")

                    if role_name == "agent":
                        active_assignments = session.scalar(
                            select(func.count())
                            .select_from(Ticket)
                            .where(
                                Ticket.assignee_id == user.id,
                                Ticket.status != "closed",
                            )
                        )
                        if active_assignments:
                            raise ActiveTicketAssignmentError(
                                "agent role cannot be removed while active tickets are assigned"
                            )

                    if role_name == "administrator" and user.is_active:
                        other_active_admins = session.scalar(
                            select(func.count(func.distinct(UserRole.user_id)))
                            .select_from(UserRole)
                            .join(User, User.id == UserRole.user_id)
                            .join(Role, Role.id == UserRole.role_id)
                            .where(
                                Role.name == "administrator",
                                User.is_active.is_(True),
                                User.id != user.id,
                            )
                        )
                        if not other_active_admins:
                            raise LastAdministratorRemovalError(
                                "the system must retain an active administrator"
                            )
                    session.delete(assignment)
                    event_type = "role_removed"

                session.add(
                    AdministrativeAudit(
                        actor_user_id=actor_user_id,
                        target_user_id=user.id,
                        role_id=role.id,
                        event_type=event_type,
                    )
                )
                session.flush()
    except (RoleManagementError, UserNotFoundError):
        raise
    except Exception:
        # Do not leak database constraint or connection details.
        raise RoleManagementFailedError(
            "role change could not be completed"
        ) from None


def assign_role(
    user_id: object,
    role_name: object,
    actor_user_id: object,
) -> None:
    """Assign one controlled role and audit the change once."""
    valid_user_id, valid_role_name, valid_actor_id = _validate_role_change_inputs(
        user_id, role_name, actor_user_id
    )
    _change_role(
        valid_user_id,
        valid_role_name,
        valid_actor_id,
        assign=True,
    )


def remove_role(
    user_id: object,
    role_name: object,
    actor_user_id: object,
) -> None:
    """Remove a role without leaving the user or system without required access."""
    valid_user_id, valid_role_name, valid_actor_id = _validate_role_change_inputs(
        user_id, role_name, actor_user_id
    )
    _change_role(
        valid_user_id,
        valid_role_name,
        valid_actor_id,
        assign=False,
    )


@dataclass(frozen=True, slots=True)
class UserSummary:
    id: UUID
    email: str
    display_name: str
    is_active: bool
    roles: tuple[str, ...]
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class UserDetail(UserSummary):
    pass


@dataclass(frozen=True, slots=True)
class RoleResult:
    id: UUID
    name: str
    description: str | None


@dataclass(frozen=True, slots=True)
class AuditLogResult:
    id: UUID
    actor_user_id: UUID | None
    actor_display_name: str | None
    target_user_id: UUID
    target_display_name: str | None
    event_type: str
    role_name: str | None
    details: dict[str, object] | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class PageResult(Generic[T]):
    items: tuple[T, ...]
    page: int
    per_page: int
    total: int
    total_pages: int


def _page_values(page: object, per_page: object) -> tuple[int, int]:
    if type(page) is not int or page < 1 or page > MAX_PAGE_NUMBER:
        raise InvalidUserDataError(
            f"page must be between 1 and {MAX_PAGE_NUMBER}"
        )
    if type(per_page) is not int or per_page < 1 or per_page > MAX_PAGE_SIZE:
        raise InvalidUserDataError(f"per_page must be between 1 and {MAX_PAGE_SIZE}")
    return page, per_page


def _page_result(items, *, page: int, per_page: int, total: int) -> PageResult:
    pages = (total + per_page - 1) // per_page
    return PageResult(tuple(items), page, per_page, total, pages)


def list_users(
    *,
    is_active: bool | None = None,
    page: int = 1,
    per_page: int = DEFAULT_PAGE_SIZE,
) -> PageResult[UserSummary]:
    page_number, size = _page_values(page, per_page)
    statement = select(User).options(
        selectinload(User.role_assignments).selectinload(UserRole.role)
    )
    count_statement = select(func.count()).select_from(User)
    if is_active is not None:
        if type(is_active) is not bool:
            raise InvalidUserDataError("is_active filter must be a boolean")
        statement = statement.where(User.is_active == is_active)
        count_statement = count_statement.where(User.is_active == is_active)

    with Session(bind=db.engine, expire_on_commit=False) as session:
        total = session.scalar(count_statement) or 0
        records = session.scalars(
            statement.order_by(User.created_at.desc(), User.id.desc())
            .offset((page_number - 1) * size)
            .limit(size)
        ).all()
        items = [
            UserSummary(
                id=u.id,
                email=u.email,
                display_name=u.display_name,
                is_active=u.is_active,
                roles=tuple(sorted(a.role.name for a in u.role_assignments if a.role)),
                created_at=u.created_at,
                updated_at=u.updated_at,
            )
            for u in records
        ]
        return _page_result(items, page=page_number, per_page=size, total=total)


def get_user_detail(user_id: UUID) -> UserDetail:
    if not isinstance(user_id, UUID):
        raise InvalidUserDataError("user_id must be a UUID")
    with Session(bind=db.engine, expire_on_commit=False) as session:
        user = session.scalar(
            select(User)
            .options(selectinload(User.role_assignments).selectinload(UserRole.role))
            .where(User.id == user_id)
        )
        if user is None:
            raise UserNotFoundError("user account was not found")
        return UserDetail(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            is_active=user.is_active,
            roles=tuple(sorted(a.role.name for a in user.role_assignments if a.role)),
            created_at=user.created_at,
            updated_at=user.updated_at,
        )


def get_user_by_email(email: str) -> UserDetail:
    normalized = normalize_email(email)
    with Session(bind=db.engine, expire_on_commit=False) as session:
        user = session.scalar(
            select(User)
            .options(selectinload(User.role_assignments).selectinload(UserRole.role))
            .where(User.email == normalized)
        )
        if user is None:
            raise UserNotFoundError("user account was not found")
        return UserDetail(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            is_active=user.is_active,
            roles=tuple(sorted(a.role.name for a in user.role_assignments if a.role)),
            created_at=user.created_at,
            updated_at=user.updated_at,
        )


def create_user_with_detail(
    *,
    email: object,
    display_name: object,
    initial_role: object,
    actor_user_id: UUID | None = None,
) -> tuple[UserDetail, str]:
    token = create_user(
        email=email,
        display_name=display_name,
        initial_role=initial_role,
        actor_user_id=actor_user_id,
    )
    detail = get_user_by_email(str(email))
    return detail, token


def list_roles() -> tuple[RoleResult, ...]:
    with Session(bind=db.engine, expire_on_commit=False) as session:
        roles = session.scalars(select(Role).order_by(Role.name)).all()
        return tuple(
            RoleResult(id=r.id, name=r.name, description=r.description)
            for r in roles
        )


def list_support_agents() -> tuple[UserSummary, ...]:
    """Return active users with agent or administrator roles eligible for assignment."""
    with Session(bind=db.engine, expire_on_commit=False) as session:
        users = session.scalars(
            select(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(Role.name.in_(("agent", "administrator")), User.is_active.is_(True))
            .distinct()
            .order_by(User.display_name)
        ).all()
        return tuple(
            UserSummary(
                id=u.id,
                email=u.email,
                display_name=u.display_name,
                is_active=u.is_active,
                roles=(),
                created_at=u.created_at,
                updated_at=u.updated_at,
            )
            for u in users
        )


def list_audit_logs(
    *,
    page: int = 1,
    per_page: int = DEFAULT_PAGE_SIZE,
) -> PageResult[AuditLogResult]:
    page_number, size = _page_values(page, per_page)
    statement = select(AdministrativeAudit).options(
        selectinload(AdministrativeAudit.actor),
        selectinload(AdministrativeAudit.target_user),
        selectinload(AdministrativeAudit.role),
    )
    count_statement = select(func.count()).select_from(AdministrativeAudit)
    with Session(bind=db.engine, expire_on_commit=False) as session:
        total = session.scalar(count_statement) or 0
        records = session.scalars(
            statement.order_by(AdministrativeAudit.created_at.desc(), AdministrativeAudit.id.desc())
            .offset((page_number - 1) * size)
            .limit(size)
        ).all()
        items = [
            AuditLogResult(
                id=a.id,
                actor_user_id=a.actor_user_id,
                actor_display_name=a.actor.display_name if a.actor else None,
                target_user_id=a.target_user_id,
                target_display_name=a.target_user.display_name if a.target_user else None,
                event_type=a.event_type,
                role_name=a.role.name if a.role else None,
                details=a.details,
                created_at=a.created_at,
            )
            for a in records
        ]
        return _page_result(items, page=page_number, per_page=size, total=total)
