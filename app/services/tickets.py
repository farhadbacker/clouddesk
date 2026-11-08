"""Transactional ticket business operations with explicit, safe DTOs.

Actor identity is taken only from the validated Flask request context. All
persistence uses dedicated SQLAlchemy sessions so service transactions never
nest inside Flask-SQLAlchemy's request-scoped session.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Generic, TypeVar
from uuid import UUID

from flask import g
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import Role, Ticket, TicketActivity, TicketComment, User, UserRole
from app.models.ticket import TICKET_CATEGORIES, TICKET_PRIORITIES, TICKET_STATUSES
from app.security.authorization import has_permission

DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
# Keep OFFSET bounded across ticket, comment, and activity queries.
MAX_PAGE_NUMBER = 1000
_ALLOWED_FILTERS = frozenset(
    {"status", "priority", "category", "assignee_id", "requester_id"}
)
_ALLOWED_TRANSITIONS = {
    "open": frozenset({"in_progress", "waiting_for_requester"}),
    "in_progress": frozenset({"waiting_for_requester", "resolved"}),
    "waiting_for_requester": frozenset({"in_progress"}),
    "resolved": frozenset({"closed", "open"}),
    "closed": frozenset(),
}
T = TypeVar("T")


class TicketServiceError(Exception):
    """Base for safe ticket-service errors."""


class InvalidTicketInputError(TicketServiceError, ValueError):
    """An input value is missing, malformed, or outside the supported range."""


class TicketAuthenticationRequiredError(TicketServiceError):
    """No validated user is present in the request context."""


class TicketPermissionDeniedError(TicketServiceError):
    """The validated user lacks the required permission."""


class TicketNotFoundError(TicketServiceError):
    """The ticket is unavailable or does not exist."""


class TicketConflictError(TicketServiceError):
    """The requested operation conflicts with ticket state or current policy."""


class TicketServiceUnavailableError(TicketServiceError):
    """A safe generic failure for persistence or authorization dependency issues."""


@dataclass(frozen=True, slots=True)
class TicketSummary:
    id: UUID
    ticket_number: str
    requester_id: UUID
    assignee_id: UUID | None
    title: str
    category: str
    priority: str
    status: str
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class TicketDetail(TicketSummary):
    description: str
    resolved_at: datetime | None
    closed_at: datetime | None


@dataclass(frozen=True, slots=True)
class TicketCommentResult:
    id: UUID
    ticket_id: UUID
    author_id: UUID
    author_display_name: str
    body: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class TicketActivityResult:
    id: UUID
    ticket_id: UUID
    actor_user_id: UUID
    event_type: str
    old_value: dict[str, object] | None
    new_value: dict[str, object] | None
    created_at: datetime


@dataclass(frozen=True, slots=True)
class PageResult(Generic[T]):
    items: tuple[T, ...]
    page: int
    per_page: int
    total: int
    total_pages: int


def _actor_id() -> UUID:
    actor = getattr(g, "current_user", None)
    if actor is None or not isinstance(getattr(actor, "user_id", None), UUID):
        raise TicketAuthenticationRequiredError("authentication is required")
    return actor.user_id


def _valid_uuid(value: object, label: str) -> UUID:
    if isinstance(value, UUID):
        return value
    if isinstance(value, str):
        try:
            return UUID(value)
        except (ValueError, TypeError, AttributeError):
            pass
    raise InvalidTicketInputError(f"{label} must be a UUID")


def _required_text(value: object, label: str, maximum: int) -> str:
    if not isinstance(value, str):
        raise InvalidTicketInputError(f"{label} must be text")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > maximum:
        raise InvalidTicketInputError(f"{label} must contain 1 to {maximum} characters")
    return cleaned


def _page_values(page: object, per_page: object) -> tuple[int, int]:
    if type(page) is not int or page < 1 or page > MAX_PAGE_NUMBER:
        raise InvalidTicketInputError(
            f"page must be between 1 and {MAX_PAGE_NUMBER}"
        )
    if type(per_page) is not int or per_page < 1 or per_page > MAX_PAGE_SIZE:
        raise InvalidTicketInputError(f"per_page must be between 1 and {MAX_PAGE_SIZE}")
    return page, per_page


def _dto(ticket: Ticket) -> TicketDetail:
    return TicketDetail(
        id=ticket.id,
        ticket_number=ticket.ticket_number,
        requester_id=ticket.requester_id,
        assignee_id=ticket.assignee_id,
        title=ticket.title,
        category=ticket.category,
        priority=ticket.priority,
        status=ticket.status,
        created_at=ticket.created_at,
        updated_at=ticket.updated_at,
        description=ticket.description,
        resolved_at=ticket.resolved_at,
        closed_at=ticket.closed_at,
    )


def _summary(ticket: Ticket) -> TicketSummary:
    return TicketSummary(
        id=ticket.id,
        ticket_number=ticket.ticket_number,
        requester_id=ticket.requester_id,
        assignee_id=ticket.assignee_id,
        title=ticket.title,
        category=ticket.category,
        priority=ticket.priority,
        status=ticket.status,
        created_at=ticket.created_at,
        updated_at=ticket.updated_at,
    )


def _safe_call(operation):
    try:
        return operation()
    except TicketServiceError:
        raise
    except Exception:
        # Do not propagate SQL, driver, or internal exception details.
        raise TicketServiceUnavailableError("ticket operation could not be completed") from None


def _roles(session: Session, user_id: UUID) -> frozenset[str]:
    return frozenset(
        session.scalars(
            select(Role.name)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == user_id)
        ).all()
    )


def _load_active_actor(session: Session, actor_id: UUID, *, lock: bool) -> tuple[User, frozenset[str]]:
    statement = select(User).where(User.id == actor_id)
    if lock:
        statement = statement.with_for_update()
    actor = session.scalar(statement)
    if actor is None or not actor.is_active:
        raise TicketAuthenticationRequiredError("authentication is required")
    try:
        roles = _roles(session, actor.id)
    except Exception:
        raise TicketServiceUnavailableError("authorization could not be verified") from None
    return actor, roles


def _require(roles: frozenset[str], permission: str) -> None:
    if not has_permission(roles, permission):
        raise TicketPermissionDeniedError("permission denied")


def _write(operation, *, permission: str | tuple[str, ...], extra_locks: tuple[UUID, ...] = ()):
    actor_id = _actor_id()

    def run():
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                # Deterministic lock order reduces deadlocks when assignment and
                # account state changes happen concurrently.
                lock_ids = sorted({actor_id, *extra_locks}, key=str)
                users = session.scalars(
                    select(User).where(User.id.in_(lock_ids)).order_by(User.id).with_for_update()
                ).all()
                by_id = {user.id: user for user in users}
                actor = by_id.get(actor_id)
                if actor is None or not actor.is_active:
                    raise TicketAuthenticationRequiredError("authentication is required")
                try:
                    actor_roles = _roles(session, actor_id)
                except Exception:
                    raise TicketServiceUnavailableError("authorization could not be verified") from None
                required = (permission,) if isinstance(permission, str) else permission
                if not any(has_permission(actor_roles, item) for item in required):
                    raise TicketPermissionDeniedError("permission denied")
                return operation(session, actor, actor_roles, by_id)
    return _safe_call(run)


def _read(operation):
    actor_id = _actor_id()

    def run():
        with Session(bind=db.engine, expire_on_commit=False) as session:
            actor, roles = _load_active_actor(session, actor_id, lock=False)
            return operation(session, actor, roles)
    return _safe_call(run)


def _ticket_for_support_mutation(session: Session, ticket_id: UUID) -> Ticket:
    ticket = session.scalar(select(Ticket).where(Ticket.id == ticket_id).with_for_update())
    if ticket is None:
        raise TicketNotFoundError("ticket was not found")
    if ticket.status == "closed":
        raise TicketConflictError("closed tickets are read-only")
    return ticket


def _owned_ticket_for_update(session: Session, ticket_id: UUID, actor_id: UUID) -> Ticket:
    # Ownership is part of the SQL predicate, so inaccessible IDs are concealed.
    ticket = session.scalar(
        select(Ticket)
        .where(Ticket.id == ticket_id, Ticket.requester_id == actor_id)
        .with_for_update()
    )
    if ticket is None:
        raise TicketNotFoundError("ticket was not found")
    return ticket


def _activity(
    session: Session, *, ticket: Ticket, actor_id: UUID, event: str,
    old: dict[str, object] | None = None, new: dict[str, object] | None = None,
    comment_id: UUID | None = None,
) -> None:
    session.add(TicketActivity(
        ticket_id=ticket.id,
        actor_user_id=actor_id,
        event_type=event,
        old_value=old,
        new_value=new,
        comment_id=comment_id,
    ))


def _page_result(items, *, page: int, per_page: int, total: int) -> PageResult:
    pages = (total + per_page - 1) // per_page
    return PageResult(tuple(items), page, per_page, total, pages)


def _list_tickets(
    *, owner_id: UUID | None, filters: dict[str, object] | None,
    page: object, per_page: object,
) -> PageResult[TicketSummary]:
    page_number, size = _page_values(page, per_page)
    if filters is None:
        filters = {}
    if not isinstance(filters, dict) or set(filters) - _ALLOWED_FILTERS:
        raise InvalidTicketInputError("ticket filters are invalid")
    if owner_id is not None and "requester_id" in filters:
        raise InvalidTicketInputError("requester_id filter is not allowed for requester ticket lists")
    normalized: dict[str, object] = {}
    for key, value in filters.items():
        if key == "status":
            if not isinstance(value, str) or value not in TICKET_STATUSES:
                raise InvalidTicketInputError("status filter is invalid")
        elif key == "priority":
            if not isinstance(value, str) or value not in TICKET_PRIORITIES:
                raise InvalidTicketInputError("priority filter is invalid")
        elif key == "category":
            if not isinstance(value, str) or value not in TICKET_CATEGORIES:
                raise InvalidTicketInputError("category filter is invalid")
        elif key == "assignee_id":
            value = None if value is None else _valid_uuid(value, "assignee_id")
        elif key == "requester_id":
            value = _valid_uuid(value, "requester_id")
        normalized[key] = value

    def query(session: Session, actor: User, roles: frozenset[str]):
        if owner_id is not None:
            if owner_id != actor.id:
                raise TicketPermissionDeniedError("permission denied")
            _require(roles, "ticket.read_own")
        else:
            _require(roles, "ticket.read_any")
        statement = select(Ticket)
        count_statement = select(func.count()).select_from(Ticket)
        predicates = []
        if owner_id is not None:
            predicates.append(Ticket.requester_id == actor.id)
        for key, value in normalized.items():
            column = {
                "status": Ticket.status,
                "priority": Ticket.priority,
                "category": Ticket.category,
                "assignee_id": Ticket.assignee_id,
                "requester_id": Ticket.requester_id,
            }[key]
            predicates.append(column.is_(None) if key == "assignee_id" and value is None else column == value)
        if predicates:
            statement = statement.where(*predicates)
            count_statement = count_statement.where(*predicates)
        total = session.scalar(count_statement) or 0
        records = session.scalars(
            statement.order_by(Ticket.created_at.desc(), Ticket.id.desc())
            .offset((page_number - 1) * size).limit(size)
        ).all()
        return _page_result((_summary(t) for t in records), page=page_number, per_page=size, total=total)
    return _read(query)


def create_ticket(*, title: object, description: object, category: object) -> TicketDetail:
    """Create a ticket for the authenticated requester and record creation atomically."""
    clean_title = _required_text(title, "title", 150)
    if not isinstance(description, str) or not description.strip() or len(description) > 10000:
        raise InvalidTicketInputError("description must contain 1 to 10000 characters")
    if not isinstance(category, str) or category not in TICKET_CATEGORIES:
        raise InvalidTicketInputError("category is invalid")

    def operation(session, actor, roles, _locked):
        _require(roles, "ticket.create")
        sequence_value = session.scalar(text("SELECT nextval('ticket_reference_seq')"))
        if type(sequence_value) is not int or sequence_value < 1:
            raise TicketServiceUnavailableError("ticket operation could not be completed")
        ticket = Ticket(
            ticket_number=f"CD-{sequence_value:06d}",
            requester_id=actor.id,
            title=clean_title,
            description=description,
            category=category,
            priority="medium",
            status="open",
        )
        session.add(ticket)
        session.flush()
        _activity(session, ticket=ticket, actor_id=actor.id, event="created",
                  new={"status": "open", "priority": "medium", "category": category})
        session.flush()
        return _dto(ticket)
    return _write(operation, permission="ticket.create")


def list_my_tickets(
    *, filters: dict[str, object] | None = None, page: int = 1, per_page: int = DEFAULT_PAGE_SIZE,
) -> PageResult[TicketSummary]:
    actor_id = _actor_id()
    return _list_tickets(owner_id=actor_id, filters=filters, page=page, per_page=per_page)


def list_support_queue(
    *, filters: dict[str, object] | None = None, page: int = 1, per_page: int = DEFAULT_PAGE_SIZE,
) -> PageResult[TicketSummary]:
    return _list_tickets(owner_id=None, filters=filters, page=page, per_page=per_page)


def get_ticket(ticket_id: UUID | str) -> TicketDetail:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")

    def query(session, actor, roles):
        if has_permission(roles, "ticket.read_any"):
            ticket = session.scalar(select(Ticket).where(Ticket.id == ticket_uuid))
        elif has_permission(roles, "ticket.read_own"):
            ticket = session.scalar(select(Ticket).where(
                Ticket.id == ticket_uuid, Ticket.requester_id == actor.id
            ))
        else:
            raise TicketPermissionDeniedError("permission denied")
        if ticket is None:
            raise TicketNotFoundError("ticket was not found")
        return _dto(ticket)
    return _read(query)


def assign_ticket(ticket_id: UUID | str, assignee_id: UUID | str | None) -> TicketDetail:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")
    target_id = None if assignee_id is None else _valid_uuid(assignee_id, "assignee_id")

    def operation(session, actor, roles, locked):
        ticket = _ticket_for_support_mutation(session, ticket_uuid)
        if target_id is not None:
            target = locked.get(target_id)
            if target is None or not target.is_active:
                raise InvalidTicketInputError("assignee is not eligible")
            target_roles = _roles(session, target.id)
            if not ({"agent", "administrator"} & target_roles):
                raise InvalidTicketInputError("assignee is not eligible")
        if ticket.assignee_id == target_id:
            return _dto(ticket)
        previous = str(ticket.assignee_id) if ticket.assignee_id else None
        ticket.assignee_id = target_id
        ticket.updated_at = datetime.now(UTC)
        _activity(session, ticket=ticket, actor_id=actor.id, event="assigned",
                  old={"assignee_id": previous},
                  new={"assignee_id": str(target_id) if target_id else None})
        session.flush()
        return _dto(ticket)
    return _write(operation, permission="ticket.assign",
                  extra_locks=() if target_id is None else (target_id,))


def change_ticket_priority(ticket_id: UUID | str, priority: str) -> TicketDetail:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")
    if not isinstance(priority, str) or priority not in TICKET_PRIORITIES:
        raise InvalidTicketInputError("priority is invalid")

    def operation(session, actor, roles, _locked):
        ticket = _ticket_for_support_mutation(session, ticket_uuid)
        if ticket.priority == priority:
            return _dto(ticket)
        old = ticket.priority
        ticket.priority = priority
        ticket.updated_at = datetime.now(UTC)
        _activity(session, ticket=ticket, actor_id=actor.id, event="priority_changed",
                  old={"priority": old}, new={"priority": priority})
        session.flush()
        return _dto(ticket)
    return _write(operation, permission="ticket.change_priority")


def _transition(session, ticket: Ticket, actor: User, target: str) -> TicketDetail:
    allowed = _ALLOWED_TRANSITIONS.get(ticket.status, frozenset())
    if target not in allowed:
        raise TicketConflictError("ticket status transition is not allowed")
    before = ticket.status
    ticket.status = target
    now = datetime.now(UTC)
    if target == "resolved":
        ticket.resolved_at = now
        ticket.closed_at = None
    elif target == "closed":
        ticket.closed_at = now
    elif target == "open":
        ticket.resolved_at = None
        ticket.closed_at = None
    ticket.updated_at = now
    _activity(session, ticket=ticket, actor_id=actor.id, event="status_changed",
              old={"status": before}, new={"status": target})
    session.flush()
    return _dto(ticket)


def change_ticket_status(ticket_id: UUID | str, status: str) -> TicketDetail:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")
    if not isinstance(status, str) or status not in TICKET_STATUSES:
        raise InvalidTicketInputError("status is invalid")
    if status in {"resolved", "closed", "open"}:
        raise InvalidTicketInputError("use the dedicated operation for this status")

    def operation(session, actor, roles, _locked):
        ticket = _ticket_for_support_mutation(session, ticket_uuid)
        return _transition(session, ticket, actor, status)
    return _write(operation, permission="ticket.change_status")


def resolve_ticket(ticket_id: UUID | str) -> TicketDetail:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")

    def operation(session, actor, roles, _locked):
        ticket = _ticket_for_support_mutation(session, ticket_uuid)
        return _transition(session, ticket, actor, "resolved")
    return _write(operation, permission="ticket.resolve")


def add_ticket_comment(ticket_id: UUID | str, body: object) -> TicketCommentResult:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")
    clean_body = _required_text(body, "comment body", 5000)

    def operation(session, actor, roles, _locked):
        if has_permission(roles, "ticket.comment_support"):
            ticket = _ticket_for_support_mutation(session, ticket_uuid)
        elif has_permission(roles, "ticket.comment_own"):
            ticket = _owned_ticket_for_update(session, ticket_uuid, actor.id)
            if ticket.status == "closed":
                raise TicketConflictError("closed tickets are read-only")
        else:
            raise TicketPermissionDeniedError("permission denied")
        comment = TicketComment(ticket_id=ticket.id, author_id=actor.id, body=clean_body)
        session.add(comment)
        session.flush()
        _activity(session, ticket=ticket, actor_id=actor.id, event="comment_added",
                  new={"comment_id": str(comment.id)}, comment_id=comment.id)
        session.flush()
        return TicketCommentResult(comment.id, ticket.id, actor.id, actor.display_name,
                                   comment.body, comment.created_at)
    return _write(operation, permission=("ticket.comment_support", "ticket.comment_own"))


def close_ticket(ticket_id: UUID | str) -> TicketDetail:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")

    def operation(session, actor, roles, _locked):
        _require(roles, "ticket.close_own")
        ticket = _owned_ticket_for_update(session, ticket_uuid, actor.id)
        return _transition(session, ticket, actor, "closed")
    return _write(operation, permission="ticket.close_own")


def reopen_ticket(ticket_id: UUID | str) -> TicketDetail:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")

    def operation(session, actor, roles, _locked):
        _require(roles, "ticket.reopen_own")
        ticket = _owned_ticket_for_update(session, ticket_uuid, actor.id)
        return _transition(session, ticket, actor, "open")
    return _write(operation, permission="ticket.reopen_own")


def _ticket_for_read(session: Session, actor: User, roles: frozenset[str], ticket_id: UUID) -> Ticket:
    if has_permission(roles, "ticket.read_any"):
        ticket = session.scalar(select(Ticket).where(Ticket.id == ticket_id))
    elif has_permission(roles, "ticket.read_own"):
        ticket = session.scalar(select(Ticket).where(
            Ticket.id == ticket_id, Ticket.requester_id == actor.id
        ))
    else:
        raise TicketPermissionDeniedError("permission denied")
    if ticket is None:
        raise TicketNotFoundError("ticket was not found")
    return ticket


def list_ticket_comments(
    ticket_id: UUID | str, *, page: int = 1, per_page: int = DEFAULT_PAGE_SIZE,
) -> PageResult[TicketCommentResult]:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")
    page_number, size = _page_values(page, per_page)

    def query(session, actor, roles):
        ticket = _ticket_for_read(session, actor, roles, ticket_uuid)
        base = select(TicketComment, User.display_name).join(User, User.id == TicketComment.author_id).where(
            TicketComment.ticket_id == ticket.id
        )
        total = session.scalar(select(func.count()).select_from(TicketComment).where(
            TicketComment.ticket_id == ticket.id
        )) or 0
        rows = session.execute(base.order_by(TicketComment.created_at, TicketComment.id)
                               .offset((page_number - 1) * size).limit(size)).all()
        items = (TicketCommentResult(comment.id, comment.ticket_id, comment.author_id,
                                     display_name, comment.body, comment.created_at)
                 for comment, display_name in rows)
        return _page_result(items, page=page_number, per_page=size, total=total)
    return _read(query)


def list_ticket_activity(
    ticket_id: UUID | str, *, page: int = 1, per_page: int = DEFAULT_PAGE_SIZE,
) -> PageResult[TicketActivityResult]:
    ticket_uuid = _valid_uuid(ticket_id, "ticket_id")
    page_number, size = _page_values(page, per_page)

    def query(session, actor, roles):
        ticket = _ticket_for_read(session, actor, roles, ticket_uuid)
        total = session.scalar(select(func.count()).select_from(TicketActivity).where(
            TicketActivity.ticket_id == ticket.id
        )) or 0
        rows = session.scalars(select(TicketActivity).where(
            TicketActivity.ticket_id == ticket.id
        ).order_by(TicketActivity.created_at, TicketActivity.id)
         .offset((page_number - 1) * size).limit(size)).all()
        items = (TicketActivityResult(row.id, row.ticket_id, row.actor_user_id, row.event_type,
                                      row.old_value, row.new_value, row.created_at)
                 for row in rows)
        return _page_result(items, page=page_number, per_page=size, total=total)
    return _read(query)
