"""Transactional issuance and consumption for password tokens."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from hashlib import sha256
import secrets
from typing import Literal
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.password_setup_token import PasswordSetupToken
from app.models.user import User

TokenPurpose = Literal["setup", "reset"]
TOKEN_LIFETIME = timedelta(minutes=30)
TOKEN_RANDOM_BYTES = 32
TOKEN_TEXT_LENGTH = 43
_ALLOWED_PURPOSES = frozenset({"setup", "reset"})


def _utc_now(value: datetime | None = None) -> datetime:
    """Return a timezone-aware UTC timestamp."""
    timestamp = datetime.now(UTC) if value is None else value
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return timestamp.astimezone(UTC)


def _token_digest(raw_token: str) -> str:
    """Create the fixed-length digest persisted for a high-entropy raw token."""
    return sha256(raw_token.encode("ascii")).hexdigest()


def issue_password_token(
    session: Session,
    *,
    user_id: UUID,
    purpose: TokenPurpose,
    created_by_user_id: UUID | None = None,
    now: datetime | None = None,
) -> str:
    """Issue a token within the caller's transaction and return it once.

    The raw value exists only in memory for trusted delivery. The caller must
    not log or persist it and must commit this transaction before delivery.
    """
    if purpose not in _ALLOWED_PURPOSES:
        raise ValueError("purpose must be setup or reset")

    user = session.scalar(
        select(User)
        .where(User.id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if user is None or not user.is_active:
        raise ValueError("an active user is required")
    if purpose == "setup" and user.password_hash is not None:
        raise ValueError("setup tokens require an account without a password")
    if purpose == "reset" and user.password_hash is None:
        raise ValueError("reset tokens require an account with a password")

    issued_at = _utc_now(now)
    # Serialize replacement issuance per user, then consume all prior tokens
    # of the same purpose before inserting the new outstanding token.
    session.execute(
        update(PasswordSetupToken)
        .where(
            PasswordSetupToken.user_id == user_id,
            PasswordSetupToken.purpose == purpose,
            PasswordSetupToken.consumed_at.is_(None),
        )
        .values(consumed_at=issued_at)
    )

    raw_token = secrets.token_urlsafe(TOKEN_RANDOM_BYTES)
    session.add(
        PasswordSetupToken(
            user_id=user_id,
            created_by_user_id=created_by_user_id,
            token_hash=_token_digest(raw_token),
            purpose=purpose,
            created_at=issued_at,
            expires_at=issued_at + TOKEN_LIFETIME,
        )
    )
    session.flush()
    return raw_token


def consume_password_token(
    session: Session,
    raw_token: object,
    *,
    purpose: TokenPurpose,
    now: datetime | None = None,
) -> UUID | None:
    """Consume a valid token once and return its user ID.

    Call this inside the same transaction as the protected account change.
    A per-user row lock serializes issue/consume operations; the conditional
    UPDATE is the final single-use guard. Invalid tokens return None.
    """
    if purpose not in _ALLOWED_PURPOSES:
        return None
    if (
        not isinstance(raw_token, str)
        or len(raw_token) != TOKEN_TEXT_LENGTH
        or not raw_token.isascii()
    ):
        return None

    digest = _token_digest(raw_token)
    candidate = session.execute(
        select(PasswordSetupToken.id, PasswordSetupToken.user_id).where(
            PasswordSetupToken.token_hash == digest,
            PasswordSetupToken.purpose == purpose,
            PasswordSetupToken.consumed_at.is_(None),
        )
    ).first()
    if candidate is None:
        return None

    # Refresh values after acquiring the lock, because another transaction
    # may have completed account setup/reset while this request was waiting.
    user = session.scalar(
        select(User)
        .where(User.id == candidate.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if user is None or not user.is_active:
        return None
    if purpose == "setup" and user.password_hash is not None:
        return None
    if purpose == "reset" and user.password_hash is None:
        return None

    consumed_at = _utc_now(now)
    statement = (
        update(PasswordSetupToken)
        .where(
            PasswordSetupToken.id == candidate.id,
            PasswordSetupToken.token_hash == digest,
            PasswordSetupToken.purpose == purpose,
            PasswordSetupToken.consumed_at.is_(None),
            PasswordSetupToken.expires_at > consumed_at,
        )
        .values(consumed_at=consumed_at)
        .returning(PasswordSetupToken.user_id)
    )
    return session.scalar(statement)
