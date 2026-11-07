"""Ticket records and the shared PostgreSQL reference sequence name."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.extensions import db

if TYPE_CHECKING:
    from app.models.ticket_activity import TicketActivity
    from app.models.ticket_comment import TicketComment
    from app.models.user import User


TICKET_CATEGORIES = frozenset({"Hardware", "Software", "Network", "Access", "Other"})
TICKET_PRIORITIES = frozenset({"low", "medium", "high", "urgent"})
TICKET_STATUSES = frozenset(
    {"open", "in_progress", "waiting_for_requester", "resolved", "closed"}
)


class Ticket(db.Model):
    """A helpdesk request with an immutable human-readable reference."""

    __tablename__ = "tickets"
    __table_args__ = (
        CheckConstraint(
            "ticket_number ~ '^CD-[0-9]{6,}$'",
            name="ck_tickets_ticket_number_format",
        ),
        CheckConstraint(
            "length(trim(title)) > 0",
            name="ck_tickets_title_nonempty",
        ),
        CheckConstraint(
            "length(trim(description)) > 0",
            name="ck_tickets_description_nonempty",
        ),
        CheckConstraint(
            "category IN ('Hardware', 'Software', 'Network', 'Access', 'Other')",
            name="ck_tickets_category_allowed",
        ),
        CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'urgent')",
            name="ck_tickets_priority_allowed",
        ),
        CheckConstraint(
            "status IN ('open', 'in_progress', 'waiting_for_requester', "
            "'resolved', 'closed')",
            name="ck_tickets_status_allowed",
        ),
        CheckConstraint(
            "((status IN ('resolved', 'closed')) = (resolved_at IS NOT NULL)) "
            "AND ((status = 'closed') = (closed_at IS NOT NULL)) "
            "AND (closed_at IS NULL OR closed_at >= resolved_at)",
            name="ck_tickets_status_timestamps_consistent",
        ),
        CheckConstraint(
            "resolved_at IS NULL OR resolved_at >= created_at",
            name="ck_tickets_resolved_at_after_creation",
        ),
        Index("ix_tickets_requester_updated_at", "requester_id", "updated_at", "id"),
        Index(
            "ix_tickets_assignee_status_updated_at",
            "assignee_id",
            "status",
            "updated_at",
            "id",
        ),
        Index(
            "ix_tickets_queue_status_priority_updated_at",
            "status",
            "priority",
            "updated_at",
            "id",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    ticket_number: Mapped[str] = mapped_column(String(20), nullable=False, unique=True)
    requester_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    assignee_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )
    title: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(String(10000), nullable=False)
    category: Mapped[str] = mapped_column(String(20), nullable=False)
    priority: Mapped[str] = mapped_column(
        String(16), nullable=False, default="medium", server_default=text("'medium'")
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="open", server_default=text("'open'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    requester: Mapped[User] = relationship(
        "User",
        foreign_keys=[requester_id],
        back_populates="requested_tickets",
    )
    assignee: Mapped[User | None] = relationship(
        "User",
        foreign_keys=[assignee_id],
        back_populates="assigned_tickets",
    )
    comments: Mapped[list[TicketComment]] = relationship(
        "TicketComment",
        foreign_keys="TicketComment.ticket_id",
        back_populates="ticket",
        passive_deletes="all",
    )
    activities: Mapped[list[TicketActivity]] = relationship(
        "TicketActivity",
        foreign_keys="TicketActivity.ticket_id",
        back_populates="ticket",
        passive_deletes="all",
    )

    @validates("title")
    def validate_title(self, _key: str, value: str) -> str:
        if not isinstance(value, str):
            raise TypeError("title must be a string")
        normalized = value.strip()
        if not normalized or len(normalized) > 150:
            raise ValueError("title must contain between 1 and 150 characters")
        return normalized

    @validates("description")
    def validate_description(self, _key: str, value: str) -> str:
        if not isinstance(value, str):
            raise TypeError("description must be a string")
        if not value.strip() or len(value) > 10000:
            raise ValueError("description must contain between 1 and 10000 characters")
        return value
