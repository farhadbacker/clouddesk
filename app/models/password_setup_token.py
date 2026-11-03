"""One-time password setup and reset token model."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint, DateTime, ForeignKey, Index, String, Text, Uuid, func, text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.extensions import db


class PasswordSetupToken(db.Model):
    """Stores only a digest of a one-time setup or reset token."""

    __tablename__ = "password_setup_tokens"
    __table_args__ = (
        CheckConstraint(
            "purpose IN ('setup', 'reset')",
            name="ck_password_setup_tokens_purpose_allowed",
        ),
        CheckConstraint(
            "length(token_hash) = 64",
            name="ck_password_setup_tokens_hash_length",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_password_setup_tokens_expiry_after_creation",
        ),
        Index(
            "uq_password_setup_tokens_outstanding_user_purpose",
            "user_id",
            "purpose",
            unique=True,
            postgresql_where=text("consumed_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False, index=True,
    )
    token_hash: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    purpose: Mapped[str] = mapped_column(String(16), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )

    user: Mapped[User] = relationship(
        back_populates="password_setup_tokens",
        foreign_keys=[user_id],
    )
    created_by_user: Mapped[User | None] = relationship(
        back_populates="created_password_setup_tokens",
        foreign_keys=[created_by_user_id],
    )
