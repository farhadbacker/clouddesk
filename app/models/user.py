"""User account model."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean, CheckConstraint, DateTime, Integer, String, Text, Uuid, func, text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from app.extensions import db


class User(db.Model):
    """A CloudDesk account; authentication behavior is implemented separately."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("email = lower(email)", name="ck_users_email_lowercase"),
        CheckConstraint("length(trim(email)) > 0", name="ck_users_email_nonempty"),
        CheckConstraint(
            "length(trim(display_name)) > 0",
            name="ck_users_display_name_nonempty",
        ),
        CheckConstraint(
            "session_version >= 1",
            name="ck_users_session_version_positive",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    session_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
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

    role_assignments: Mapped[list[UserRole]] = relationship(
        back_populates="user",
        foreign_keys="UserRole.user_id",
        passive_deletes="all",
    )
    assigned_role_changes: Mapped[list[UserRole]] = relationship(
        back_populates="assigned_by_user",
        foreign_keys="UserRole.assigned_by_user_id",
        passive_deletes="all",
    )
    password_setup_tokens: Mapped[list[PasswordSetupToken]] = relationship(
        back_populates="user",
        foreign_keys="PasswordSetupToken.user_id",
        passive_deletes="all",
    )
    created_password_setup_tokens: Mapped[list[PasswordSetupToken]] = relationship(
        back_populates="created_by_user",
        foreign_keys="PasswordSetupToken.created_by_user_id",
        passive_deletes="all",
    )
    requested_tickets: Mapped[list[Ticket]] = relationship(
        "Ticket",
        foreign_keys="Ticket.requester_id",
        back_populates="requester",
        passive_deletes="all",
    )
    assigned_tickets: Mapped[list[Ticket]] = relationship(
        "Ticket",
        foreign_keys="Ticket.assignee_id",
        back_populates="assignee",
        passive_deletes="all",
    )
    ticket_comments: Mapped[list[TicketComment]] = relationship(
        "TicketComment",
        foreign_keys="TicketComment.author_id",
        back_populates="author",
        passive_deletes="all",
    )
    ticket_activities: Mapped[list[TicketActivity]] = relationship(
        "TicketActivity",
        foreign_keys="TicketActivity.actor_user_id",
        back_populates="actor",
        passive_deletes="all",
    )

    @validates("email")
    def normalize_email(self, _key: str, value: str) -> str:
        """Store canonical email values and match the database check constraint."""
        if not isinstance(value, str):
            raise TypeError("email must be a string")
        return value.strip().lower()
