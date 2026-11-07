"""PostgreSQL-backed tests for ticket model constraints and relationships."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import (
    Ticket,
    TicketActivity,
    TicketComment,
    User,
)


def _user(label: str) -> User:
    user = User(
        email=f"ticket-model-{label}-{uuid4()}@example.test",
        display_name=f"Ticket {label}",
    )
    db.session.add(user)
    db.session.flush()
    return user


def _reference() -> str:
    return f"CD-{uuid4().int % 1000000:06d}"


def _ticket(requester: User, **changes) -> Ticket:
    values = {
        "ticket_number": _reference(),
        "requester": requester,
        "title": "Printer issue",
        "description": "Printer does not respond.",
        "category": "Hardware",
    }
    values.update(changes)
    return Ticket(**values)


def test_ticket_defaults_uuid_utc_timestamps_and_user_relationships(app) -> None:
    with app.app_context():
        requester = _user("requester")
        agent = _user("agent")
        ticket = _ticket(requester, assignee=agent)
        db.session.add(ticket)
        db.session.flush()

        assert ticket.id is not None
        assert ticket.status == "open"
        assert ticket.priority == "medium"
        assert ticket.created_at.tzinfo is not None
        assert ticket.updated_at.tzinfo is not None
        assert ticket.requester is requester
        assert ticket.assignee is agent
        assert ticket in requester.requested_tickets
        assert ticket in agent.assigned_tickets


def test_ticket_comment_and_activity_relationships(app) -> None:
    with app.app_context():
        requester = _user("author")
        ticket = _ticket(requester)
        db.session.add(ticket)
        db.session.flush()
        comment = TicketComment(
            ticket=ticket,
            author=requester,
            body="  I can provide more details.  ",
        )
        db.session.add(comment)
        db.session.flush()
        activity = TicketActivity(
            ticket=ticket,
            actor=requester,
            event_type="comment_added",
            comment_id=comment.id,
        )
        db.session.add(activity)
        db.session.flush()
        db.session.expire(activity, ["comment"])

        assert comment.body == "I can provide more details."
        assert comment.ticket is ticket
        assert comment.author is requester
        assert activity.ticket is ticket
        assert activity.actor is requester
        assert activity.comment is comment
        assert comment in ticket.comments
        assert activity in ticket.activities
        assert comment in requester.ticket_comments
        assert activity in requester.ticket_activities
        assert activity.created_at.tzinfo is not None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("category", "Cloud"),
        ("priority", "critical"),
        ("status", "cancelled"),
    ],
)
def test_ticket_database_rejects_unapproved_controlled_values(app, field, value) -> None:
    with app.app_context():
        requester = _user("invalid-value")
        db.session.add(_ticket(requester, **{field: value}))
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_ticket_database_rejects_invalid_activity_type(app) -> None:
    with app.app_context():
        actor = _user("activity")
        ticket = _ticket(actor)
        db.session.add(ticket)
        db.session.flush()
        db.session.add(
            TicketActivity(ticket=ticket, actor=actor, event_type="secret_note")
        )
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("title", "   "),
        ("title", "T" * 151),
        ("description", "  "),
        ("description", "D" * 10001),
    ],
)
def test_ticket_text_fields_reject_blank_or_oversized_values(app, field, value) -> None:
    with app.app_context():
        requester = _user("bad-text")
        with pytest.raises((ValueError, TypeError)):
            _ticket(requester, **{field: value})


@pytest.mark.parametrize("body", [" ", "C" * 5001])
def test_comment_body_rejects_blank_or_oversized_values(app, body: str) -> None:
    with app.app_context():
        requester = _user("bad-comment")
        ticket = _ticket(requester)
        db.session.add(ticket)
        db.session.flush()
        with pytest.raises((ValueError, TypeError)):
            TicketComment(ticket=ticket, author=requester, body=body)


def test_ticket_reference_is_unique(app) -> None:
    with app.app_context():
        requester = _user("duplicate-reference")
        ref = _reference()
        db.session.add(_ticket(requester, ticket_number=ref))
        db.session.flush()
        db.session.add(_ticket(requester, ticket_number=ref))
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


@pytest.mark.parametrize(
    ("status", "resolved_at", "closed_at"),
    [
        ("resolved", None, None),
        ("open", datetime.now(UTC), None),
        ("closed", datetime.now(UTC), None),
        ("closed", None, datetime.now(UTC)),
    ],
)
def test_ticket_rejects_inconsistent_lifecycle_timestamps(
    app, status: str, resolved_at, closed_at
) -> None:
    with app.app_context():
        requester = _user("timestamps")
        db.session.add(
            _ticket(
                requester,
                status=status,
                resolved_at=resolved_at,
                closed_at=closed_at,
            )
        )
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_ticket_accepts_consistent_resolved_and_closed_timestamps(app) -> None:
    with app.app_context():
        requester = _user("valid-timestamps")
        created = datetime.now(UTC)
        resolved = created + timedelta(minutes=5)
        closed = resolved + timedelta(minutes=1)
        resolved_ticket = _ticket(
            requester,
            status="resolved",
            created_at=created,
            resolved_at=resolved,
        )
        closed_ticket = _ticket(
            requester,
            status="closed",
            created_at=created,
            resolved_at=resolved,
            closed_at=closed,
        )
        db.session.add_all([resolved_ticket, closed_ticket])
        db.session.flush()
        assert resolved_ticket.resolved_at.tzinfo is not None
        assert closed_ticket.closed_at.tzinfo is not None


def test_activity_cannot_reference_comment_from_another_ticket(app) -> None:
    with app.app_context():
        author = _user("cross-ticket")
        first = _ticket(author)
        second = _ticket(author)
        db.session.add_all([first, second])
        db.session.flush()
        comment = TicketComment(ticket=second, author=author, body="A comment.")
        db.session.add(comment)
        db.session.flush()

        db.session.add(
            TicketActivity(
                ticket=first,
                actor=author,
                event_type="comment_added",
                comment_id=comment.id,
            )
        )
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_comment_activity_event_requires_comment_reference(app) -> None:
    with app.app_context():
        actor = _user("missing-comment")
        ticket = _ticket(actor)
        db.session.add(ticket)
        db.session.flush()
        db.session.add(
            TicketActivity(ticket=ticket, actor=actor, event_type="comment_added")
        )
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_foreign_keys_restrict_deletion_of_users_tickets_and_comments(app) -> None:
    with app.app_context():
        requester = _user("restricted")
        ticket = _ticket(requester)
        db.session.add(ticket)
        db.session.flush()
        comment = TicketComment(ticket=ticket, author=requester, body="History retained.")
        db.session.add(comment)
        db.session.flush()
        activity = TicketActivity(
            ticket=ticket,
            actor=requester,
            event_type="comment_added",
            comment_id=comment.id,
        )
        db.session.add(activity)
        db.session.commit()
        requester_id, ticket_id, comment_id, activity_id = (
            requester.id,
            ticket.id,
            comment.id,
            activity.id,
        )

        with pytest.raises(IntegrityError):
            db.session.execute(delete(User).where(User.id == requester_id))
        db.session.rollback()

        with pytest.raises(IntegrityError):
            db.session.execute(delete(Ticket).where(Ticket.id == ticket_id))
        db.session.rollback()

        with pytest.raises(IntegrityError):
            db.session.execute(delete(TicketComment).where(TicketComment.id == comment_id))
        db.session.rollback()

        db.session.execute(delete(TicketActivity).where(TicketActivity.id == activity_id))
        db.session.execute(delete(TicketComment).where(TicketComment.id == comment_id))
        db.session.execute(delete(Ticket).where(Ticket.id == ticket_id))
        db.session.execute(delete(User).where(User.id == requester_id))
        db.session.commit()


def test_ticket_number_and_text_database_constraints_reject_bypassed_validators(app) -> None:
    with app.app_context():
        requester = _user("database-checks")
        invalid = Ticket.__table__.insert().values(
            id=uuid4(),
            ticket_number="not-a-reference",
            requester_id=requester.id,
            title="Valid title",
            description="Valid description",
            category="Hardware",
        )
        with pytest.raises(IntegrityError):
            db.session.execute(invalid)
        db.session.rollback()
