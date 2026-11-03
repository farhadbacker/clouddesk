"""Controlled role values and user-role assignments."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.extensions import db


class Role(db.Model):
    """One of the fixed release-one authorization roles."""

    __tablename__ = "roles"
    __table_args__ = (
        CheckConstraint(
            "name IN ('requester', 'agent', 'administrator')",
            name="ck_roles_name_allowed",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)

    user_roles: Mapped[list[UserRole]] = relationship(
        back_populates="role",
        passive_deletes="all",
    )


class UserRole(db.Model):
    """Role assignment and its assignment metadata."""

    __tablename__ = "user_roles"

    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    role_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("roles.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    assigned_by_user_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )

    user: Mapped[User] = relationship(
        back_populates="role_assignments",
        foreign_keys=[user_id],
    )
    role: Mapped[Role] = relationship(
        back_populates="user_roles",
        foreign_keys=[role_id],
    )
    assigned_by_user: Mapped[User | None] = relationship(
        back_populates="assigned_role_changes",
        foreign_keys=[assigned_by_user_id],
    )
