"""PostgreSQL-backed tests for the ticket service boundary."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from flask import g
from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import AdministrativeAudit, Role, Ticket, TicketActivity, TicketComment, User, UserRole
from app.security.sessions import CurrentUser
from app.services import tickets
from app.services.tickets import (
    InvalidTicketInputError,
    TicketAuthenticationRequiredError,
    TicketConflictError,
    TicketNotFoundError,
    TicketPermissionDeniedError,
    TicketServiceUnavailableError,
)


@contextmanager
def as_actor(app, user: User):
    with app.test_request_context("/"):
        g.current_user = CurrentUser(user.id, user.display_name, user.session_version)
        yield


@pytest.fixture()
def people(app):
    """Create a requester, agent and administrator with isolated ticket data."""
    created: dict[str, User] = {}
    with app.app_context():
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                role_map = {role.name: role for role in session.scalars(select(Role)).all()}
                for role_name in ("requester", "agent", "administrator"):
                    user = User(
                        email=f"ticket-{role_name}-{uuid4().hex}@example.test",
                        display_name=f"Ticket {role_name}",
                        is_active=True,
                    )
                    session.add(user)
                    session.flush()
                    session.add(UserRole(user_id=user.id, role_id=role_map[role_name].id))
                    created[role_name] = user
    yield created
    ids = [person.id for person in created.values()]
    with app.app_context():
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                ticket_ids = session.scalars(select(Ticket.id).where(
                    (Ticket.requester_id.in_(ids)) | (Ticket.assignee_id.in_(ids))
                )).all()
                if ticket_ids:
                    session.execute(delete(TicketActivity).where(TicketActivity.ticket_id.in_(ticket_ids)))
                    session.execute(delete(TicketComment).where(TicketComment.ticket_id.in_(ticket_ids)))
                    session.execute(delete(Ticket).where(Ticket.id.in_(ticket_ids)))
                session.execute(delete(TicketComment).where(TicketComment.author_id.in_(ids)))
                session.execute(delete(TicketActivity).where(TicketActivity.actor_user_id.in_(ids)))
                session.execute(delete(AdministrativeAudit).where(
                    (AdministrativeAudit.target_user_id.in_(ids))
                    | (AdministrativeAudit.actor_user_id.in_(ids))
                ))
                session.execute(delete(UserRole).where(
                    (UserRole.user_id.in_(ids)) | (UserRole.assigned_by_user_id.in_(ids))
                ))
                session.execute(delete(User).where(User.id.in_(ids)))


def make_ticket(app, user: User, *, title: str = "Example", category: str = "Software"):
    """Seed queue fixtures directly; ticket creation itself has a focused service test."""
    with app.app_context():
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                sequence_value = session.scalar(text("SELECT nextval('ticket_reference_seq')"))
                ticket = Ticket(
                    ticket_number=f"CD-{sequence_value:06d}",
                    requester_id=user.id,
                    title=title,
                    description="A useful description",
                    category=category,
                )
                session.add(ticket)
                session.flush()
                session.add(TicketActivity(
                    ticket_id=ticket.id,
                    actor_user_id=user.id,
                    event_type="created",
                    new_value={"status": "open", "priority": "medium"},
                ))
                session.flush()
                return tickets.TicketDetail(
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


def db_ticket(app, ticket_id):
    with app.app_context():
        return db.session.get(Ticket, ticket_id)


def all_activities(app, ticket_id):
    with app.app_context():
        return db.session.scalars(select(TicketActivity).where(
            TicketActivity.ticket_id == ticket_id
        ).order_by(TicketActivity.created_at, TicketActivity.id)).all()


def test_create_uses_request_identity_sequence_and_activity(app, people):
    with as_actor(app, people["requester"]):
        created = tickets.create_ticket(
            title="  Laptop issue  ", description="The device will not start.", category="Hardware"
        )
    assert created.ticket_number.startswith("CD-")
    assert created.title == "Laptop issue"
    assert created.requester_id == people["requester"].id
    assert created.status == "open"
    activity, = all_activities(app, created.id)
    assert activity.actor_user_id == people["requester"].id
    assert activity.event_type == "created"
    assert "description" not in (activity.new_value or {})
    assert "body" not in (activity.new_value or {})
    assert not hasattr(created, "requester")
    assert not hasattr(created, "password_hash")


@pytest.mark.parametrize("values", [
    {"title": "", "description": "body", "category": "Software"},
    {"title": "title", "description": " ", "category": "Software"},
    {"title": "title", "description": "body", "category": "Unknown"},
    {"title": "x" * 151, "description": "body", "category": "Software"},
    {"title": "title", "description": "x" * 10001, "category": "Software"},
])
def test_create_rejects_invalid_fields(app, people, values):
    with as_actor(app, people["requester"]), pytest.raises(InvalidTicketInputError):
        tickets.create_ticket(**values)


def test_caller_cannot_spoof_requester_or_actor(app, people):
    with as_actor(app, people["requester"]):
        with pytest.raises(TypeError):
            tickets.create_ticket(
                title="x", description="y", category="Other",
                requester_id=people["agent"].id,
            )
        with pytest.raises(TypeError):
            tickets.assign_ticket(
                uuid4(), people["agent"].id, actor_id=people["administrator"].id
            )


def test_requester_ownership_is_query_scoped_and_hidden(app, people):
    mine = make_ticket(app, people["requester"])
    other = make_ticket(app, people["agent"])
    with as_actor(app, people["requester"]):
        listing = tickets.list_my_tickets()
        assert [ticket.id for ticket in listing.items] == [mine.id]
        with pytest.raises(TicketNotFoundError):
            tickets.get_ticket(other.id)
        with pytest.raises(TicketNotFoundError):
            tickets.list_ticket_comments(other.id)


def test_support_queue_sees_all_tickets_with_filters_and_pagination(app, people):
    a = make_ticket(app, people["requester"], title="First")
    b = make_ticket(app, people["agent"], title="Second")
    with as_actor(app, people["agent"]):
        page = tickets.list_support_queue(per_page=1)
        assert page.total >= 2
        assert page.per_page == 1
        assert len(page.items) == 1
        filtered = tickets.list_support_queue(filters={"status": "open", "category": "Software"})
        ids = {row.id for row in filtered.items}
        assert {a.id, b.id}.issubset(ids)
        by_requester = tickets.list_support_queue(
            filters={"requester_id": str(people["requester"].id)}
        )
        assert a.id in {row.id for row in by_requester.items}
        assert b.id not in {row.id for row in by_requester.items}

        with pytest.raises(InvalidTicketInputError):
            tickets.list_support_queue(per_page=101)
        with pytest.raises(InvalidTicketInputError):
            tickets.list_support_queue(page=1001)
        with pytest.raises(InvalidTicketInputError):
            tickets.list_support_queue(filters={"status": "invalid"})
        with pytest.raises(InvalidTicketInputError):
            tickets.list_support_queue(filters={"requester_id": "not-a-uuid"})

    with as_actor(app, people["requester"]):
        with pytest.raises(InvalidTicketInputError):
            tickets.list_my_tickets(
                filters={"requester_id": str(people["requester"].id)}
            )


def test_permissions_are_enforced_for_reads_and_writes(app, people):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["requester"]):
        with pytest.raises(TicketPermissionDeniedError):
            tickets.list_support_queue()
        with pytest.raises(TicketPermissionDeniedError):
            tickets.assign_ticket(ticket.id, people["agent"].id)
    with as_actor(app, people["agent"]):
        with pytest.raises(TicketPermissionDeniedError):
            tickets.create_ticket(title="x", description="y", category="Other")


def test_missing_identity_rejected(app):
    with app.test_request_context("/"), pytest.raises(TicketAuthenticationRequiredError):
        tickets.list_support_queue()


def test_assignment_checks_active_support_roles_and_records_activity(app, people):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["administrator"]):
        assigned = tickets.assign_ticket(ticket.id, people["agent"].id)
        assert assigned.assignee_id == people["agent"].id
        same = tickets.assign_ticket(ticket.id, people["agent"].id)
        assert same.assignee_id == people["agent"].id
        with pytest.raises(InvalidTicketInputError):
            tickets.assign_ticket(ticket.id, people["requester"].id)
        with pytest.raises(InvalidTicketInputError):
            tickets.assign_ticket(ticket.id, uuid4())
        unassigned = tickets.assign_ticket(ticket.id, None)
        assert unassigned.assignee_id is None
    events = [item for item in all_activities(app, ticket.id) if item.event_type == "assigned"]
    assert len(events) == 2
    assert events[-1].actor_user_id == people["administrator"].id


def test_inactive_assignee_rejected_but_existing_assignment_is_preserved(app, people):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["administrator"]):
        tickets.assign_ticket(ticket.id, people["agent"].id)
    with app.app_context(), Session(bind=db.engine) as session, session.begin():
        session.execute(
            User.__table__.update().where(User.id == people["agent"].id).values(is_active=False)
        )
    with as_actor(app, people["administrator"]):
        with pytest.raises(InvalidTicketInputError):
            tickets.assign_ticket(ticket.id, people["agent"].id)
    assert db_ticket(app, ticket.id).assignee_id == people["agent"].id


def test_role_removal_guard_still_protects_active_assignment(app, people):
    from app.services.users import ActiveTicketAssignmentError, assign_role, remove_role
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["administrator"]):
        tickets.assign_ticket(ticket.id, people["agent"].id)
    with app.app_context():
        assign_role(people["agent"].id, "requester", actor_user_id=people["administrator"].id)
        with pytest.raises(ActiveTicketAssignmentError):
            remove_role(people["agent"].id, "agent", actor_user_id=people["administrator"].id)


def test_priority_mutation_records_minimal_activity(app, people):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["agent"]):
        changed = tickets.change_ticket_priority(ticket.id, "urgent")
        assert changed.priority == "urgent"
        with pytest.raises(InvalidTicketInputError):
            tickets.change_ticket_priority(ticket.id, "critical")
    event = [item for item in all_activities(app, ticket.id) if item.event_type == "priority_changed"][-1]
    assert event.old_value == {"priority": "medium"}
    assert event.new_value == {"priority": "urgent"}


@pytest.mark.parametrize(("start", "target"), [
    ("open", "in_progress"),
    ("open", "waiting_for_requester"),
    ("in_progress", "waiting_for_requester"),
    ("waiting_for_requester", "in_progress"),
])
def test_allowed_support_status_transitions(app, people, start, target):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["agent"]):
        if start != "open":
            tickets.change_ticket_status(ticket.id, "in_progress")
        if start == "waiting_for_requester" and target == "in_progress":
            tickets.change_ticket_status(ticket.id, "waiting_for_requester")
        result = tickets.change_ticket_status(ticket.id, target)
        assert result.status == target
        assert result.resolved_at is None and result.closed_at is None


def test_resolve_close_reopen_timestamps_and_roles(app, people):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["agent"]):
        with pytest.raises(TicketPermissionDeniedError):
            tickets.close_ticket(ticket.id)
        tickets.change_ticket_status(ticket.id, "in_progress")
        resolved = tickets.resolve_ticket(ticket.id)
    assert resolved.status == "resolved"
    assert resolved.resolved_at is not None
    with as_actor(app, people["requester"]):
        closed = tickets.close_ticket(ticket.id)
        assert closed.status == "closed"
        assert closed.resolved_at == resolved.resolved_at
        assert closed.closed_at is not None
        with pytest.raises(TicketConflictError):
            tickets.reopen_ticket(ticket.id)
    # A fresh resolved ticket can be reopened by its requester.
    second = make_ticket(app, people["requester"], title="Second")
    with as_actor(app, people["agent"]):
        tickets.change_ticket_status(second.id, "in_progress")
        tickets.resolve_ticket(second.id)
    with as_actor(app, people["requester"]):
        reopened = tickets.reopen_ticket(second.id)
    assert reopened.status == "open"
    assert reopened.resolved_at is None and reopened.closed_at is None


@pytest.mark.parametrize("bad_target", ["closed", "open", "resolved"])
def test_support_status_api_rejects_dedicated_transitions(app, people, bad_target):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["agent"]), pytest.raises(InvalidTicketInputError):
        tickets.change_ticket_status(ticket.id, bad_target)


def test_invalid_transition_does_not_change_ticket_or_activity(app, people):
    ticket = make_ticket(app, people["requester"])
    before_events = len(all_activities(app, ticket.id))
    with as_actor(app, people["agent"]), pytest.raises(TicketConflictError):
        tickets.resolve_ticket(ticket.id)
    assert db_ticket(app, ticket.id).status == "open"
    assert len(all_activities(app, ticket.id)) == before_events


def test_comments_are_public_atomic_and_closed_ticket_read_only(app, people):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["requester"]):
        comment = tickets.add_ticket_comment(ticket.id, "  Please help  ")
    assert comment.body == "Please help"
    event = [a for a in all_activities(app, ticket.id) if a.event_type == "comment_added"][-1]
    assert event.comment_id == comment.id
    assert comment.body not in str(event.old_value) + str(event.new_value)
    with as_actor(app, people["agent"]):
        listed = tickets.list_ticket_comments(ticket.id)
        assert listed.items[0].id == comment.id
        tickets.change_ticket_status(ticket.id, "in_progress")
        tickets.resolve_ticket(ticket.id)
    with as_actor(app, people["requester"]):
        tickets.close_ticket(ticket.id)
        with pytest.raises(TicketConflictError):
            tickets.add_ticket_comment(ticket.id, "A late comment")
        comments = tickets.list_ticket_comments(ticket.id)
        history = tickets.list_ticket_activity(ticket.id)
        assert comments.total == 1
        assert any(row.event_type == "status_changed" for row in history.items)


def test_activity_and_comment_read_access_uses_same_ticket_authorization(app, people):
    mine = make_ticket(app, people["requester"])
    other = make_ticket(app, people["agent"])
    with as_actor(app, people["requester"]):
        with pytest.raises(TicketNotFoundError):
            tickets.list_ticket_activity(other.id)
        assert tickets.list_ticket_activity(mine.id).total == 1


def test_actor_deactivation_rechecked_for_writes(app, people):
    ticket = make_ticket(app, people["requester"])
    with app.app_context(), Session(bind=db.engine) as session, session.begin():
        session.execute(
            User.__table__.update().where(User.id == people["agent"].id).values(is_active=False)
        )
    with as_actor(app, people["agent"]), pytest.raises(TicketAuthenticationRequiredError):
        tickets.change_ticket_priority(ticket.id, "high")


def test_activity_failure_rolls_back_ticket_creation(app, people, monkeypatch):
    def fail_init(*args, **kwargs):
        raise RuntimeError("private internal detail")
    monkeypatch.setattr(tickets, "TicketActivity", fail_init)
    with as_actor(app, people["requester"]), pytest.raises(TicketServiceUnavailableError) as err:
        tickets.create_ticket(title="Rollback", description="Body", category="Other")
    assert "private internal detail" not in str(err.value)
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(Ticket).where(
            Ticket.title == "Rollback"
        )) == 0


def test_comment_activity_failure_rolls_back_comment(app, people, monkeypatch):
    ticket = make_ticket(app, people["requester"])
    initial_comments = tickets.list_ticket_comments
    def fail_init(*args, **kwargs):
        raise RuntimeError("private internal detail")
    monkeypatch.setattr(tickets, "TicketActivity", fail_init)
    with as_actor(app, people["requester"]), pytest.raises(TicketServiceUnavailableError):
        tickets.add_ticket_comment(ticket.id, "Must roll back")
    with app.app_context():
        assert db.session.scalar(select(func.count()).select_from(TicketComment).where(
            TicketComment.ticket_id == ticket.id
        )) == 0
    assert initial_comments


def test_concurrent_resolve_only_allows_one_transition(app, people):
    ticket = make_ticket(app, people["requester"])
    with as_actor(app, people["agent"]):
        tickets.change_ticket_status(ticket.id, "in_progress")

    def resolve():
        try:
            with as_actor(app, people["agent"]):
                tickets.resolve_ticket(ticket.id)
            return "ok"
        except TicketConflictError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _n: resolve(), range(2)))
    assert sorted(results) == ["conflict", "ok"]
    assert db_ticket(app, ticket.id).status == "resolved"
    assert len([item for item in all_activities(app, ticket.id) if item.new_value == {"status": "resolved"}]) == 1


def test_concurrent_assignment_and_deactivation_preserves_consistency(app, people):
    ticket = make_ticket(app, people["requester"])
    start = __import__("threading").Barrier(2)

    def assign():
        start.wait(timeout=10)
        with as_actor(app, people["administrator"]):
            try:
                tickets.assign_ticket(ticket.id, people["agent"].id)
                return "assigned"
            except InvalidTicketInputError:
                return "ineligible"

    def deactivate():
        start.wait(timeout=10)
        with app.app_context(), Session(bind=db.engine) as session, session.begin():
            session.execute(
                User.__table__.update().where(User.id == people["agent"].id).values(is_active=False)
            )
        return "deactivated"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(assign)
        f2 = pool.submit(deactivate)
        outcomes = [f1.result(timeout=20), f2.result(timeout=20)]
    assert outcomes[1] == "deactivated"
    stored = db_ticket(app, ticket.id)
    assert stored.assignee_id in {None, people["agent"].id}
    if outcomes[0] == "assigned":
        assert stored.assignee_id == people["agent"].id
