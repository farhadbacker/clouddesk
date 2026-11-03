"""Tests for credential verification and cross-worker login throttling."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import hmac
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from app.extensions import db
from app.models import LoginAttempt, User
from app.security.authentication import (
    MAX_FAILED_ATTEMPTS,
    RATE_LIMIT_WINDOW,
    AuthenticatedUser,
    AuthenticationFailedError,
    authenticate_user,
)
from app.security import authentication as authentication_service
from app.security.passwords import hash_password


@pytest.fixture()
def tracked_login_emails(app) -> Iterator[Callable[[str], None]]:
    emails: list[str] = []
    yield emails.append
    with app.app_context():
        db.session.rollback()
        fingerprints = [
            hmac.new(
                app.config["SECRET_KEY"].encode("utf-8"),
                email.strip().lower().encode("utf-8"),
                sha256,
            ).hexdigest()
            for email in emails
        ]
        if fingerprints:
            db.session.execute(delete(LoginAttempt).where(
                LoginAttempt.email_fingerprint.in_(fingerprints)
            ))
        user_ids = select(User.id).where(User.email.like("auth-test-%@example.test"))
        db.session.execute(delete(User).where(User.id.in_(user_ids)))
        db.session.commit()


def _email() -> str:
    return f"auth-test-{uuid4()}@example.test"


def _create_user(email: str, password: str, *, active: bool = True) -> User:
    user = User(
        email=email,
        display_name="Authentication Test User",
        password_hash=hash_password(password),
        is_active=active,
    )
    db.session.add(user)
    db.session.commit()
    return user


def _assert_failed(email: str, password: object) -> AuthenticationFailedError:
    with pytest.raises(AuthenticationFailedError) as result:
        authenticate_user(email, password)
    return result.value


def test_successful_authentication_returns_only_trusted_session_fields(
    app, tracked_login_emails
) -> None:
    with app.app_context():
        email = _email()
        password = "Valid-CloudDesk-Pass-123!"
        tracked_login_emails(email)
        user = _create_user(email, password)

        authenticated = authenticate_user(f"  {email.upper()}  ", password)

        assert authenticated == AuthenticatedUser(user_id=user.id, session_version=1)
        assert not hasattr(authenticated, "email")
        state = db.session.get(LoginAttempt, authentication_service._email_fingerprint(email))
        assert state is not None and state.failed_attempts == 0
        db.session.rollback()


@pytest.mark.parametrize("failure_kind", ["incorrect", "unknown", "inactive"])
def test_credential_failures_have_one_generic_error(
    app, tracked_login_emails, failure_kind: str
) -> None:
    with app.app_context():
        password = "Valid-CloudDesk-Pass-123!"
        email = _email()
        tracked_login_emails(email)
        if failure_kind == "inactive":
            _create_user(email, password, active=False)
            supplied_password = password
        elif failure_kind == "incorrect":
            _create_user(email, password)
            supplied_password = "Wrong-CloudDesk-Pass-123!"
        else:
            supplied_password = password

        error = _assert_failed(email, supplied_password)
        assert str(error) == "invalid email or password"
        db.session.rollback()


def test_five_failed_attempts_block_the_next_attempt_and_casing_shares_state(
    app, tracked_login_emails
) -> None:
    with app.app_context():
        email = _email()
        tracked_login_emails(email)
        _create_user(email, "Valid-CloudDesk-Pass-123!")
        for index in range(MAX_FAILED_ATTEMPTS):
            variation = email.upper() if index % 2 else email
            _assert_failed(variation, "Wrong-CloudDesk-Pass-123!")

        error = _assert_failed(email.upper(), "Valid-CloudDesk-Pass-123!")
        assert str(error) == "invalid email or password"
        state = db.session.get(LoginAttempt, authentication_service._email_fingerprint(email))
        assert state is not None and state.failed_attempts == 5
        db.session.rollback()


def test_fifteen_minute_window_expiry_allows_a_new_attempt(
    app, tracked_login_emails, monkeypatch
) -> None:
    with app.app_context():
        email = _email()
        tracked_login_emails(email)
        password = "Valid-CloudDesk-Pass-123!"
        user = _create_user(email, password)
        started = datetime(2026, 1, 1, tzinfo=UTC)
        monkeypatch.setattr(authentication_service, "_utc_now", lambda: started)

        for _ in range(MAX_FAILED_ATTEMPTS):
            _assert_failed(email, "Wrong-CloudDesk-Pass-123!")
        _assert_failed(email, password)

        monkeypatch.setattr(
            authentication_service,
            "_utc_now",
            lambda: started + RATE_LIMIT_WINDOW,
        )
        assert authenticate_user(email, password).user_id == user.id
        state = db.session.get(LoginAttempt, authentication_service._email_fingerprint(email))
        assert state is not None and state.failed_attempts == 0
        db.session.rollback()


def test_successful_authentication_clears_prior_failure_count(
    app, tracked_login_emails
) -> None:
    with app.app_context():
        email = _email()
        tracked_login_emails(email)
        password = "Valid-CloudDesk-Pass-123!"
        _create_user(email, password)
        for _ in range(4):
            _assert_failed(email, "Wrong-CloudDesk-Pass-123!")

        authenticate_user(email, password)
        state = db.session.get(LoginAttempt, authentication_service._email_fingerprint(email))
        assert state is not None and state.failed_attempts == 0
        _assert_failed(email, "Wrong-CloudDesk-Pass-123!")
        db.session.refresh(state)
        assert state.failed_attempts == 1
        db.session.rollback()


def test_concurrent_failures_are_serialized_without_lost_counter_updates(
    app, tracked_login_emails
) -> None:
    email = _email()
    tracked_login_emails(email)
    password = "Valid-CloudDesk-Pass-123!"
    with app.app_context():
        _create_user(email, password)

    barrier = Barrier(8)

    def failed_attempt(_index: int) -> str:
        with app.app_context():
            barrier.wait(timeout=10)
            return str(_assert_failed(email, "Wrong-CloudDesk-Pass-123!"))

    with ThreadPoolExecutor(max_workers=8) as pool:
        messages = list(pool.map(failed_attempt, range(8)))
    assert set(messages) == {"invalid email or password"}

    with app.app_context():
        state = db.session.get(LoginAttempt, authentication_service._email_fingerprint(email))
        assert state is not None and state.failed_attempts == MAX_FAILED_ATTEMPTS
        db.session.rollback()
        _assert_failed(email, password)


def test_authentication_does_not_log_password_or_password_hash(
    app, tracked_login_emails, caplog: pytest.LogCaptureFixture
) -> None:
    with app.app_context():
        email = _email()
        password = "Sensitive-CloudDesk-Pass-123!"
        tracked_login_emails(email)
        user = _create_user(email, password)
        stored_hash = user.password_hash
        caplog.clear()

        _assert_failed(email, "Wrong-Sensitive-Password-123!")
        assert password not in caplog.text
        assert "Wrong-Sensitive-Password-123!" not in caplog.text
        assert stored_hash not in caplog.text
        db.session.rollback()


def test_non_string_credentials_fail_generically(app) -> None:
    with app.app_context():
        for email, password in ((None, "whatever"), ("valid@example.test", None)):
            with pytest.raises(AuthenticationFailedError) as result:
                authenticate_user(email, password)
            assert str(result.value) == "invalid email or password"
