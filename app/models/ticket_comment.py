"""Public, immutable ticket comments."""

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
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.extensions import db

if TYPE_CHECKING:
    from app.models.ticket import Ticket
    from app.models.ticket_activity import TicketActivity
    from app.models.user import User


class TicketComment(db.Model):
    """A user-authored public comment attached to exactly one ticket."""

    __tablename__ = "ticket_comments"
    __table_args__ = (
        CheckConstraint(
            "length(trim(body)) > 0",
            name="ck_ticket_comments_body_nonempty",
        ),
        UniqueConstraint(
            "ticket_id",
            "id",
            name="uq_ticket_comments_ticket_id_id",
        ),
        Index("ix_ticket_comments_ticket_created_at", "ticket_id", "created_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    ticket_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tickets.id", ondelete="RESTRICT"),
        nullable=False,
    )
    author_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    body: Mapped[str] = mapped_column(String(5000), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    ticket: Mapped[Ticket] = relationship(
        "Ticket",
        foreign_keys=[ticket_id],
        back_populates="comments",
    )
    author: Mapped[User] = relationship(
        "User",
        foreign_keys=[author_id],
        back_populates="ticket_comments",
    )
    activities: Mapped[list[TicketActivity]] = relationship(
        "TicketActivity",
        primaryjoin=(
            "and_(TicketComment.ticket_id == TicketActivity.ticket_id, "
            "TicketComment.id == TicketActivity.comment_id)"
        ),
        foreign_keys=(
            "TicketActivity.ticket_id, TicketActivity.comment_id"
        ),
        back_populates="comment",
        viewonly=True,
    )

    @validates("body")
    def validate_body(self, _key: str, value: str) -> str:
        if not isinstance(value, str):
            raise TypeError("comment body must be a string")
        normalized = value.strip()
        if not normalized or len(normalized) > 5000:
            raise ValueError("comment body must contain between 1 and 5000 characters")
        return normalized
