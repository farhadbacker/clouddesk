"""Shared per-account authentication failure window."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Index, SmallInteger, String
from sqlalchemy.orm import Mapped, mapped_column

from app.extensions import db


class LoginAttempt(db.Model):
    """Rate-limit state keyed by an HMAC of the normalized email address."""

    __tablename__ = "login_attempts"
    __table_args__ = (
        CheckConstraint(
            "failed_attempts >= 0 AND failed_attempts <= 5",
            name="ck_login_attempts_count_range",
        ),
        Index("ix_login_attempts_window_started_at", "window_started_at"),
    )

    email_fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    window_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    failed_attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
