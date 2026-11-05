"""Tests for one-time account password setup."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from threading import Barrier
from uuid import uuid4

import pytest
from flask import g, jsonify
from sqlalchemy import delete, select
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import PasswordSetupToken, User
from app.security.passwords import verify_password
from app.security.sessions import (
    SESSION_ISSUED_AT_CLAIM,
    SESSION_VERSION_CLAIM,
    USER_ID_CLAIM,
    CurrentUser,
    login_required,
)
from app.security.tokens import consume_password_token, issue_password_token
from app.services.password_setup import (
    InvalidPasswordError,
    InvalidPasswordSetupTokenError,
    PasswordResetFailedError,
    PasswordSetupFailedError,
    reset_password,
    set_up_password,
)


@pytest.fixture()
def tracked_setup_emails(app) -> Iterator[Callable[[str], None]]:
    emails: list[str] = []
    yield emails.append
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("password-setup-test-%@example.test"))
        db.session.execute(
            delete(PasswordSetupToken).where(PasswordSetupToken.user_id.in_(user_ids))
        )
        db.session.execute(
            delete(User).where(User.email.like("password-setup-test-%@example.test"))
        )
        db.session.commit()


def _email() -> str:
    return f"password-setup-test-{uuid4()}@example.test"


def _create_user(*, password_hash: str | None = None, active: bool = True) -> User:
    user = User(
        email=_email(),
        display_name="Password Setup Test User",
        password_hash=password_hash,
        is_active=active,
    )
    db.session.add(user)
    db.session.commit()
    return user


def _issue_setup(user_id, *, now: datetime | None = None) -> str:
    with Session(bind=db.engine) as session, session.begin():
        return issue_password_token(
            session, user_id=user_id, purpose="setup", now=now
        )


def _register_protected_probe(app) -> None:
    def probe():
        current: CurrentUser = g.current_user
        return jsonify(user_id=str(current.user_id))

    app.add_url_rule(
        "/_password-setup-test/protected",
        endpoint="_password_setup_test_protected",
        view_func=login_required(probe),
        methods=["GET"],
    )


def _establish_cookie(client, user: User) -> None:
    with client.session_transaction() as cookie_session:
        cookie_session[USER_ID_CLAIM] = str(user.id)
        cookie_session[SESSION_VERSION_CLAIM] = user.session_version
        cookie_session[SESSION_ISSUED_AT_CLAIM] = datetime.now(UTC).isoformat()
        cookie_session.permanent = True


def test_successful_setup_hashes_password_consumes_token_and_increments_version(
    app, tracked_setup_emails, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    with app.app_context():
        user = _create_user()
        tracked_setup_emails(user.email)
        user_id = user.id
        raw_token = _issue_setup(user_id)

    password = "New-Setup-Password-12!"
    with app.app_context():
        set_up_password(raw_token, password)

    with app.app_context():
        user = db.session.get(User, user_id)
        token = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        assert user is not None and user.password_hash is not None
        assert user.password_hash != password
        assert verify_password(password, user.password_hash)
        assert user.session_version == 2
        assert token is not None and token.consumed_at is not None
        assert raw_token not in token.token_hash
        assert raw_token not in caplog.text and password not in caplog.text
        captured = capsys.readouterr()
        assert raw_token not in captured.out + captured.err
        assert password not in captured.out + captured.err
        db.session.rollback()


@pytest.mark.parametrize("length", [12, 128])
def test_password_length_boundaries_are_accepted(app, tracked_setup_emails, length: int) -> None:
    with app.app_context():
        user = _create_user()
        tracked_setup_emails(user.email)
        user_id = user.id
        raw_token = _issue_setup(user_id)

    password = "P" * length
    with app.app_context():
        set_up_password(raw_token, password)
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user is not None and user.password_hash is not None
        assert verify_password(password, user.password_hash)
        assert user.session_version == 2
        db.session.rollback()


@pytest.mark.parametrize("password", ["short", "P" * 129, None, 123])
def test_invalid_password_is_rejected_without_consuming_token(
    app, tracked_setup_emails, password: object
) -> None:
    with app.app_context():
        user = _create_user()
        tracked_setup_emails(user.email)
        user_id = user.id
        raw_token = _issue_setup(user_id)

    with app.app_context():
        with pytest.raises(InvalidPasswordError):
            set_up_password(raw_token, password)
    with app.app_context():
        user = db.session.get(User, user_id)
        token = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        assert user is not None and user.password_hash is None and user.session_version == 1
        assert token is not None and token.consumed_at is None
        db.session.rollback()


def test_invalid_expired_and_consumed_tokens_share_safe_error(app, tracked_setup_emails) -> None:
    with app.app_context():
        now = datetime(2026, 9, 1, tzinfo=UTC)
        expired_user = _create_user()
        consumed_user = _create_user()
        tracked_setup_emails(expired_user.email)
        tracked_setup_emails(consumed_user.email)
        expired_id, consumed_id = expired_user.id, consumed_user.id
        expired_token = _issue_setup(expired_id, now=now)
        consumed_token = _issue_setup(consumed_id, now=now)
        with Session(bind=db.engine) as session, session.begin():
            assert consume_password_token(
                session, consumed_token, purpose="setup", now=now
            ) == consumed_id

    failures = []
    for token in ("not-a-token", expired_token, consumed_token):
        with app.app_context(), pytest.raises(InvalidPasswordSetupTokenError) as error:
            set_up_password(token, "Valid-Setup-Password-12!")
        failures.append((type(error.value), str(error.value)))
    assert len(set(failures)) == 1


def test_reset_token_and_inactive_user_are_rejected(app, tracked_setup_emails) -> None:
    with app.app_context():
        reset_user = _create_user(password_hash="existing-hash")
        inactive_user = _create_user()
        tracked_setup_emails(reset_user.email)
        tracked_setup_emails(inactive_user.email)
        reset_id, inactive_id = reset_user.id, inactive_user.id
        reset_token = _issue_reset(reset_id)
        inactive_token = _issue_setup(inactive_id)
        inactive_user.is_active = False
        db.session.commit()

    for token in (reset_token, inactive_token):
        with app.app_context(), pytest.raises(InvalidPasswordSetupTokenError) as error:
            set_up_password(token, "Valid-Setup-Password-12!")
        assert str(error.value) == "password setup token is invalid or no longer usable"

    with app.app_context():
        reset_user = db.session.get(User, reset_id)
        inactive_user = db.session.get(User, inactive_id)
        assert reset_user is not None and reset_user.password_hash == "existing-hash"
        assert inactive_user is not None and inactive_user.password_hash is None
        db.session.rollback()


def _issue_reset(user_id) -> str:
    with Session(bind=db.engine) as session, session.begin():
        return issue_password_token(session, user_id=user_id, purpose="reset")


def test_password_setup_invalidates_existing_signed_sessions(
    app, tracked_setup_emails
) -> None:
    _register_protected_probe(app)
    client = app.test_client()
    with app.app_context():
        user = _create_user()
        tracked_setup_emails(user.email)
        user_id = user.id
        raw_token = _issue_setup(user_id)
        _establish_cookie(client, user)

    before = client.get("/_password-setup-test/protected")
    assert before.status_code == 200
    with app.app_context():
        set_up_password(raw_token, "Valid-Setup-Password-12!")
    after = client.get("/_password-setup-test/protected")
    assert after.status_code == 401


def test_concurrent_setup_requests_consume_token_at_most_once(
    app, tracked_setup_emails
) -> None:
    with app.app_context():
        user = _create_user()
        tracked_setup_emails(user.email)
        user_id = user.id
        raw_token = _issue_setup(user_id)
        engine = db.engine

    barrier = Barrier(2)

    def setup(password: str) -> str:
        barrier.wait(timeout=10)
        with app.app_context():
            try:
                set_up_password(raw_token, password)
                return "success"
            except InvalidPasswordSetupTokenError:
                return "rejected"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                setup,
                ["Concurrent-Setup-Password-A!", "Concurrent-Setup-Password-B!"],
            )
        )
    assert results.count("success") == 1
    assert results.count("rejected") == 1
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user is not None and user.session_version == 2
        assert user.password_hash is not None
        db.session.rollback()


def test_failure_after_token_consumption_rolls_back_all_changes(
    app, tracked_setup_emails
) -> None:
    with app.app_context():
        user = _create_user()
        tracked_setup_emails(user.email)
        user_id = user.id
        raw_token = _issue_setup(user_id)

    # Inject failure at flush via SQLAlchemy's event hook after the token UPDATE.
    def fail_user_update(_conn, _cursor, statement, _parameters, _context, _executemany):
        if statement.lstrip().upper().startswith("UPDATE USERS") and "password_hash" in statement.lower():
            raise RuntimeError("simulated database failure")

    with app.app_context():
        event.listen(db.engine, "before_cursor_execute", fail_user_update)
        try:
            with pytest.raises(PasswordSetupFailedError) as error:
                set_up_password(raw_token, "Valid-Setup-Password-12!")
            assert str(error.value) == "password setup could not be completed"
        finally:
            event.remove(db.engine, "before_cursor_execute", fail_user_update)

        user = db.session.get(User, user_id)
        token = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        assert user is not None and user.password_hash is None and user.session_version == 1
        assert token is not None and token.consumed_at is None
        db.session.rollback()


def test_reset_database_failure_rolls_back_token_password_and_session_version(
    app, tracked_setup_emails
) -> None:
    with app.app_context():
        user = _create_user(password_hash="original-password-hash")
        tracked_setup_emails(user.email)
        user_id = user.id
        with Session(bind=db.engine) as token_session, token_session.begin():
            reset_token = issue_password_token(
                token_session, user_id=user_id, purpose="reset"
            )

    def fail_user_update(_conn, _cursor, statement, _parameters, _context, _executemany):
        if statement.lstrip().upper().startswith("UPDATE USERS") and "password_hash" in statement.lower():
            raise RuntimeError("simulated database failure")

    with app.app_context():
        event.listen(db.engine, "before_cursor_execute", fail_user_update)
        try:
            with pytest.raises(PasswordResetFailedError) as error:
                reset_password(reset_token, "Valid-Reset-Password-12!")
            assert str(error.value) == "password reset could not be completed"
        finally:
            event.remove(db.engine, "before_cursor_execute", fail_user_update)

        user = db.session.get(User, user_id)
        token_record = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        assert user is not None
        assert user.password_hash == "original-password-hash"
        assert user.session_version == 1
        assert token_record is not None and token_record.consumed_at is None
        db.session.rollback()
