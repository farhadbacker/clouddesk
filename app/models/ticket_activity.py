"""Append-only activity records associated with tickets."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.extensions import db

if TYPE_CHECKING:
    from app.models.ticket import Ticket
    from app.models.ticket_comment import TicketComment
    from app.models.user import User


TICKET_ACTIVITY_TYPES = frozenset(
    {"created", "assigned", "status_changed", "priority_changed", "comment_added"}
)


class TicketActivity(db.Model):
    """A minimal event record for a change or comment on one ticket."""

    __tablename__ = "ticket_activity"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('created', 'assigned', 'status_changed', "
            "'priority_changed', 'comment_added')",
            name="ck_ticket_activity_event_type_allowed",
        ),
        CheckConstraint(
            "(event_type = 'comment_added' AND comment_id IS NOT NULL) "
            "OR (event_type <> 'comment_added' AND comment_id IS NULL)",
            name="ck_ticket_activity_comment_matches_event",
        ),
        ForeignKeyConstraint(
            ["ticket_id", "comment_id"],
            ["ticket_comments.ticket_id", "ticket_comments.id"],
            name="fk_ticket_activity_comment_same_ticket",
            ondelete="RESTRICT",
        ),
        Index("ix_ticket_activity_ticket_created_at", "ticket_id", "created_at", "id"),
        Index("ix_ticket_activity_actor_created_at", "actor_user_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    ticket_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tickets.id", ondelete="RESTRICT"),
        nullable=False,
    )
    actor_user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    comment_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    old_value: Mapped[dict[str, object] | None] = mapped_column(JSONB, nullable=True)
    new_value: Mapped[dict[str, object] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    ticket: Mapped[Ticket] = relationship(
        "Ticket",
        foreign_keys=[ticket_id],
        back_populates="activities",
    )
    actor: Mapped[User] = relationship(
        "User",
        foreign_keys=[actor_user_id],
        back_populates="ticket_activities",
    )
    comment: Mapped[TicketComment | None] = relationship(
        "TicketComment",
        primaryjoin=(
            "and_(TicketActivity.ticket_id == TicketComment.ticket_id, "
            "TicketActivity.comment_id == TicketComment.id)"
        ),
        foreign_keys="[TicketActivity.ticket_id, TicketActivity.comment_id]",
        back_populates="activities",
        viewonly=True,
    )
