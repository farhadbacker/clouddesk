"""Transactional password setup and reset using one-time tokens."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import User
from app.security.passwords import hash_password, validate_password
from app.security.tokens import consume_password_token

PasswordPurpose = Literal["setup", "reset"]


class PasswordSetupError(Exception):
    """Base class for safe password change failures."""


class InvalidPasswordError(PasswordSetupError, ValueError):
    """The new password does not satisfy the established password policy."""


class InvalidPasswordTokenError(PasswordSetupError):
    """A password token is invalid, expired, consumed, or inapplicable."""


class InvalidPasswordSetupTokenError(InvalidPasswordTokenError):
    """A setup token is invalid or no longer usable."""


class InvalidPasswordResetTokenError(InvalidPasswordTokenError):
    """A reset token is invalid or no longer usable."""


class PasswordSetupFailedError(PasswordSetupError):
    """A password change could not be committed safely."""


class PasswordResetFailedError(PasswordSetupFailedError):
    """A password reset could not be committed safely."""


def _change_password_with_token(
    raw_token: object, new_password: object, *, purpose: PasswordPurpose
) -> None:
    try:
        validated_password = validate_password(new_password)
    except (TypeError, ValueError):
        raise InvalidPasswordError(
            "password must be between 12 and 128 characters"
        ) from None

    failure_message = (
        "password reset could not be completed"
        if purpose == "reset"
        else "password setup could not be completed"
    )
    invalid_message = (
        "password reset token is invalid or no longer usable"
        if purpose == "reset"
        else "password setup token is invalid or no longer usable"
    )
    try:
        password_hash = hash_password(validated_password)
    except Exception:
        error = PasswordResetFailedError if purpose == "reset" else PasswordSetupFailedError
        raise error(failure_message) from None

    invalid_token_error = (
        InvalidPasswordResetTokenError
        if purpose == "reset"
        else InvalidPasswordSetupTokenError
    )
    try:
        with Session(bind=db.engine, expire_on_commit=False) as session:
            with session.begin():
                user_id: UUID | None = consume_password_token(
                    session, raw_token, purpose=purpose
                )
                if user_id is None:
                    raise invalid_token_error(invalid_message)

                # The token service locks the user row before consuming. Refresh
                # and recheck it before applying the password change.
                user = session.scalar(
                    select(User)
                    .where(User.id == user_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                eligible = user is not None and user.is_active
                if purpose == "setup":
                    eligible = eligible and user.password_hash is None
                else:
                    eligible = eligible and user.password_hash is not None
                if not eligible or user is None:
                    raise invalid_token_error(invalid_message)

                user.password_hash = password_hash
                user.session_version += 1
                session.flush()
    except InvalidPasswordTokenError:
        raise
    except Exception:
        error = PasswordResetFailedError if purpose == "reset" else PasswordSetupFailedError
        raise error(failure_message) from None


def set_up_password(raw_token: object, new_password: object) -> None:
    """Consume a setup token and set the initial password atomically."""
    _change_password_with_token(raw_token, new_password, purpose="setup")


def reset_password(raw_token: object, new_password: object) -> None:
    """Consume a reset token and replace the password atomically."""
    _change_password_with_token(raw_token, new_password, purpose="reset")
