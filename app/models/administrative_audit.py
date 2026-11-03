"""Administrative account and role audit model."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.extensions import db


class AdministrativeAudit(db.Model):
    """Append-only audit record for administrative user and role changes."""

    __tablename__ = "administrative_audit"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('user_created', 'user_activated', 'user_deactivated', "
            "'role_assigned', 'role_removed')",
            name="ck_administrative_audit_event_type_allowed",
        ),
        CheckConstraint(
            "(event_type IN ('role_assigned', 'role_removed') AND role_id IS NOT NULL) "
            "OR (event_type IN ('user_created', 'user_activated', "
            "'user_deactivated') AND role_id IS NULL)",
            name="ck_administrative_audit_role_matches_event",
        ),
        CheckConstraint(
            "actor_user_id IS NOT NULL OR event_type IN ('user_created', 'role_assigned')",
            name="ck_administrative_audit_bootstrap_actor",
        ),
        Index(
            "ix_administrative_audit_actor_created_at",
            "actor_user_id",
            "created_at",
        ),
        Index(
            "ix_administrative_audit_target_created_at",
            "target_user_id",
            "created_at",
        ),
        Index("ix_administrative_audit_created_at", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    actor_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )
    target_user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    role_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("roles.id", ondelete="RESTRICT"),
        nullable=True,
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    details: Mapped[dict[str, object] | None] = mapped_column(JSONB, nullable=True)

    actor: Mapped[User | None] = relationship(foreign_keys=[actor_user_id])
    target_user: Mapped[User] = relationship(foreign_keys=[target_user_id])
    role: Mapped[Role | None] = relationship(foreign_keys=[role_id])
