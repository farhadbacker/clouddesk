"""Credential verification and shared database-backed login throttling."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import hmac
import secrets
from uuid import UUID

from flask import current_app
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import LoginAttempt, User
from app.security.passwords import hash_password, verify_password

MAX_FAILED_ATTEMPTS = 5
RATE_LIMIT_WINDOW = timedelta(minutes=15)
_DUMMY_PASSWORD_HASH = hash_password(secrets.token_urlsafe(32))


class AuthenticationFailedError(Exception):
    """Credentials are invalid, the account is inactive, or the limit is reached."""

    def __init__(self) -> None:
        super().__init__("invalid email or password")


class AuthenticationServiceError(Exception):
    """Authentication could not be completed safely."""

    def __init__(self) -> None:
        super().__init__("authentication is temporarily unavailable")


@dataclass(frozen=True, slots=True)
class AuthenticatedUser:
    """Minimum trusted identity state needed to establish a future session."""

    user_id: UUID
    session_version: int


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _normalized_email(value: object) -> str:
    if not isinstance(value, str):
        raise AuthenticationFailedError()
    normalized = value.strip().lower()
    if not normalized or len(normalized) > 320:
        raise AuthenticationFailedError()
    return normalized


def _email_fingerprint(normalized_email: str) -> str:
    secret = current_app.config.get("SECRET_KEY")
    if not isinstance(secret, str) or not secret:
        raise AuthenticationServiceError()
    return hmac.new(
        secret.encode("utf-8"), normalized_email.encode("utf-8"), sha256
    ).hexdigest()


def authenticate_user(email: object, password: object) -> AuthenticatedUser:
    """Verify credentials and enforce five failures per email per 15 minutes.

    A PostgreSQL row lock serializes attempts for the same normalized email
    across processes. Password verification takes place while holding that row
    lock so concurrent failures cannot pass the limit due to stale counters.
    """
    normalized_email = _normalized_email(email)
    if not isinstance(password, str):
        raise AuthenticationFailedError()
    fingerprint = _email_fingerprint(normalized_email)
    now = _utc_now()
    failed = False
    result: AuthenticatedUser | None = None

    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                session.execute(
                    pg_insert(LoginAttempt)
                    .values(
                        email_fingerprint=fingerprint,
                        window_started_at=now,
                        failed_attempts=0,
                    )
                    .on_conflict_do_nothing(index_elements=[LoginAttempt.email_fingerprint])
                )
                rate_state = session.scalar(
                    select(LoginAttempt)
                    .where(LoginAttempt.email_fingerprint == fingerprint)
                    .with_for_update()
                )
                if rate_state is None:
                    raise AuthenticationServiceError()

                if now >= rate_state.window_started_at + RATE_LIMIT_WINDOW:
                    rate_state.window_started_at = now
                    rate_state.failed_attempts = 0
                if rate_state.failed_attempts >= MAX_FAILED_ATTEMPTS:
                    failed = True
                else:
                    user = session.scalar(
                        select(User).where(User.email == normalized_email)
                    )
                    candidate_hash = (
                        user.password_hash
                        if user is not None and user.password_hash is not None
                        else _DUMMY_PASSWORD_HASH
                    )
                    password_matches = verify_password(password, candidate_hash)
                    if (
                        user is None
                        or not user.is_active
                        or user.password_hash is None
                        or not password_matches
                    ):
                        rate_state.failed_attempts += 1
                        failed = True
                    else:
                        rate_state.failed_attempts = 0
                        rate_state.window_started_at = now
                        result = AuthenticatedUser(
                            user_id=user.id,
                            session_version=user.session_version,
                        )
    except AuthenticationServiceError:
        raise
    except Exception:
        # Do not leak database or stored-hash details to the caller.
        raise AuthenticationServiceError() from None

    # Commit the failed-attempt increment before returning a generic failure.
    if failed or result is None:
        raise AuthenticationFailedError()
    return result
