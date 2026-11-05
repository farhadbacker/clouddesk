"""Password reset request throttling and reset-token issuance."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from flask import current_app
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import PasswordSetupToken, User
from app.security.tokens import issue_password_token
from app.services.password_delivery import deliver_local_reset_link
from app.services.users import InvalidUserDataError, normalize_email

RESET_ISSUANCE_LIMIT = 5
RESET_ISSUANCE_WINDOW = timedelta(minutes=15)
RESET_ISSUANCE_COOLDOWN = timedelta(minutes=2)


class PasswordResetRequestError(Exception):
    """Base class for safe password reset request errors."""


class InvalidPasswordResetRequestError(PasswordResetRequestError, ValueError):
    """The reset request has invalid input."""


class PasswordResetRequestFailedError(PasswordResetRequestError):
    """The reset request could not be handled safely."""


def _utc_now(value: datetime | None = None) -> datetime:
    now = datetime.now(UTC) if value is None else value
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return now.astimezone(UTC)


def request_password_reset(email: object) -> None:
    """Issue a reset token for eligible accounts without returning the token.

    Account eligibility and throttling are intentionally not returned to the
    caller. Issuance and its per-account limits share the locked user row and a
    single transaction. Local delivery happens only after that transaction
    commits. Until an email provider exists, non-development environments do
    not issue undeliverable reset tokens.
    """
    try:
        normalized_email = normalize_email(email)
    except (InvalidUserDataError, TypeError):
        raise InvalidPasswordResetRequestError(
            "email must be a non-empty string of at most 320 characters"
        ) from None

    if str(current_app.config.get("APP_ENV", "development")).lower() != "development":
        return

    raw_token: str | None = None
    now = _utc_now()
    cutoff = now - RESET_ISSUANCE_WINDOW
    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user = session.scalar(
                    select(User)
                    .where(User.email == normalized_email)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if user is None or not user.is_active or user.password_hash is None:
                    return

                issuance_count, latest_issuance = session.execute(
                    select(
                        func.count(PasswordSetupToken.id),
                        func.max(PasswordSetupToken.created_at),
                    ).where(
                        PasswordSetupToken.user_id == user.id,
                        PasswordSetupToken.purpose == "reset",
                        PasswordSetupToken.created_at > cutoff,
                    )
                ).one()
                if issuance_count >= RESET_ISSUANCE_LIMIT:
                    return
                if (
                    latest_issuance is not None
                    and now < latest_issuance + RESET_ISSUANCE_COOLDOWN
                ):
                    return

                raw_token = issue_password_token(
                    session, user_id=user.id, purpose="reset", now=now
                )
    except Exception:
        raise PasswordResetRequestFailedError(
            "password reset request could not be completed"
        ) from None

    if raw_token is not None:
        try:
            deliver_local_reset_link(raw_token)
        except Exception:
            # Never include the email or token in an application log. The API
            # still returns the same neutral acknowledgment as other requests.
            current_app.logger.warning("Local password reset link delivery failed.")
