"""Tests for secure password setup and reset token infrastructure."""

from base64 import urlsafe_b64decode
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import PasswordSetupToken, User
from app.security.tokens import (
    TOKEN_LIFETIME,
    consume_password_token,
    issue_password_token,
)


@pytest.fixture(autouse=True)
def remove_token_test_data(app) -> Iterator[None]:
    """Keep committed database-backed token tests from polluting local data."""
    yield
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("token-%@example.test"))
        db.session.execute(
            delete(PasswordSetupToken).where(
                PasswordSetupToken.user_id.in_(user_ids)
            )
        )
        db.session.execute(delete(User).where(User.id.in_(user_ids)))
        db.session.commit()


def _new_user(*, password_hash: str | None = None, is_active: bool = True) -> User:
    user = User(
        email=f"token-{uuid4()}@example.test",
        display_name="Token Test User",
        password_hash=password_hash,
        is_active=is_active,
    )
    db.session.add(user)
    db.session.flush()
    return user


def test_token_has_32_random_bytes_and_only_digest_is_stored(
    app, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    with app.app_context():
        issued_at = datetime(2026, 1, 1, tzinfo=UTC)
        with db.session.begin():
            user = _new_user()
            raw_token = issue_password_token(
                db.session(), user_id=user.id, purpose="setup", now=issued_at
            )
            user_id = user.id

        record = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        assert record is not None
        assert len(urlsafe_b64decode(raw_token + "=")) == 32
        assert record.token_hash == sha256(raw_token.encode("ascii")).hexdigest()
        assert record.token_hash != raw_token
        assert raw_token not in caplog.text
        assert raw_token not in capsys.readouterr().out


def test_token_expires_exactly_30_minutes_after_issuance(app) -> None:
    with app.app_context():
        issued_at = datetime(2026, 2, 3, 4, 5, 6, tzinfo=UTC)
        with db.session.begin():
            user = _new_user()
            issue_password_token(
                db.session(), user_id=user.id, purpose="setup", now=issued_at
            )
            user_id = user.id

        record = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        assert record is not None
        assert record.created_at == issued_at
        assert record.expires_at == issued_at + TOKEN_LIFETIME
        assert record.consumed_at is None


def test_replacement_invalidates_previous_token_and_single_use(app) -> None:
    with app.app_context():
        first_time = datetime(2026, 3, 1, tzinfo=UTC)
        second_time = first_time + timedelta(minutes=1)
        with db.session.begin():
            user = _new_user()
            first_token = issue_password_token(
                db.session(), user_id=user.id, purpose="setup", now=first_time
            )
            second_token = issue_password_token(
                db.session(), user_id=user.id, purpose="setup", now=second_time
            )
            user_id = user.id

        records = db.session.scalars(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        ).all()
        assert first_token != second_token
        assert len(records) == 2
        assert sum(record.consumed_at is None for record in records) == 1
        db.session.rollback()

        with db.session.begin():
            assert consume_password_token(
                db.session(), first_token, purpose="setup", now=second_time
            ) is None
            assert consume_password_token(
                db.session(), second_token, purpose="setup", now=second_time
            ) == user_id
            assert consume_password_token(
                db.session(), second_token, purpose="setup", now=second_time
            ) is None


def test_expired_token_is_rejected_at_expiry_boundary(app) -> None:
    with app.app_context():
        issued_at = datetime(2026, 4, 1, tzinfo=UTC)
        with db.session.begin():
            user = _new_user()
            raw_token = issue_password_token(
                db.session(), user_id=user.id, purpose="setup", now=issued_at
            )

        with db.session.begin():
            assert consume_password_token(
                db.session(),
                raw_token,
                purpose="setup",
                now=issued_at + TOKEN_LIFETIME,
            ) is None


def test_invalid_wrong_purpose_and_inapplicable_tokens_are_rejected(app) -> None:
    with app.app_context():
        issued_at = datetime(2026, 5, 1, tzinfo=UTC)
        with db.session.begin():
            user = _new_user()
            raw_token = issue_password_token(
                db.session(), user_id=user.id, purpose="setup", now=issued_at
            )
            user.password_hash = "already-set-password-hash"

        with db.session.begin():
            assert consume_password_token(
                db.session(), "not-a-valid-token", purpose="setup", now=issued_at
            ) is None
            assert consume_password_token(
                db.session(), raw_token, purpose="reset", now=issued_at
            ) is None
            assert consume_password_token(
                db.session(), raw_token, purpose="setup", now=issued_at
            ) is None
            assert consume_password_token(
                db.session(), None, purpose="setup", now=issued_at
            ) is None
            assert consume_password_token(
                db.session(), raw_token, purpose="invalid", now=issued_at
            ) is None


def test_inactive_users_cannot_consume_tokens(app) -> None:
    with app.app_context():
        issued_at = datetime(2026, 6, 1, tzinfo=UTC)
        with db.session.begin():
            user = _new_user()
            raw_token = issue_password_token(
                db.session(), user_id=user.id, purpose="setup", now=issued_at
            )
            user.is_active = False
            user_id = user.id

        with db.session.begin():
            assert consume_password_token(
                db.session(), raw_token, purpose="setup", now=issued_at
            ) is None

        record = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        assert record is not None
        assert record.consumed_at is None


def test_concurrent_consumption_succeeds_at_most_once(app) -> None:
    with app.app_context():
        issued_at = datetime(2026, 7, 1, tzinfo=UTC)
        with db.session.begin():
            user = _new_user()
            raw_token = issue_password_token(
                db.session(), user_id=user.id, purpose="setup", now=issued_at
            )
            user_id = user.id

        engine = db.engine
        barrier = Barrier(2)

        def consume_in_own_transaction() -> UUID | None:
            with Session(engine) as session:
                with session.begin():
                    barrier.wait(timeout=10)
                    return consume_password_token(
                        session, raw_token, purpose="setup", now=issued_at
                    )

        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: consume_in_own_transaction(), range(2)))
            assert results.count(user_id) == 1
            assert results.count(None) == 1
        finally:
            with engine.begin() as connection:
                connection.execute(
                    delete(PasswordSetupToken).where(
                        PasswordSetupToken.user_id == user_id
                    )
                )
                connection.execute(delete(User).where(User.id == user_id))
