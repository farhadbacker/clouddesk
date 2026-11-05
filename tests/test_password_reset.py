"""Tests for password reset issuance, throttling, and local delivery."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import PasswordSetupToken, User
from app.security.passwords import hash_password
from app.security.tokens import consume_password_token
from app.services import password_reset
from app.services.password_delivery import deliver_local_reset_link
from app.services.password_reset import request_password_reset


@pytest.fixture()
def reset_service_users(app) -> Iterator[None]:
    yield
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("reset-service-test-%@example.test"))
        db.session.execute(delete(PasswordSetupToken).where(PasswordSetupToken.user_id.in_(user_ids)))
        db.session.execute(delete(User).where(User.email.like("reset-service-test-%@example.test")))
        db.session.commit()


def _create_user(*, password_hash: str | None = "existing-test-hash", active: bool = True) -> User:
    user = User(
        email=f"reset-service-test-{uuid4()}@example.test",
        display_name="Reset Service Test User",
        password_hash=password_hash,
        is_active=active,
    )
    db.session.add(user)
    db.session.commit()
    return user


def _count_tokens(user_id, *, purpose: str = "reset") -> int:
    return len(db.session.scalars(
        select(PasswordSetupToken).where(
            PasswordSetupToken.user_id == user_id,
            PasswordSetupToken.purpose == purpose,
        )
    ).all())


def test_only_active_password_holders_receive_reset_tokens(
    app, reset_service_users, monkeypatch
) -> None:
    with app.app_context():
        eligible = _create_user()
        inactive = _create_user(active=False)
        ineligible = _create_user(password_hash=None)
        delivered: list[str] = []
        monkeypatch.setattr(password_reset, "deliver_local_reset_link", delivered.append)

        request_password_reset(eligible.email.upper())
        request_password_reset(inactive.email)
        request_password_reset(ineligible.email)
        request_password_reset(f"missing-{uuid4()}@example.test")

        assert len(delivered) == 1
        assert _count_tokens(eligible.id) == 1
        assert _count_tokens(inactive.id) == 0
        assert _count_tokens(ineligible.id) == 0
        db.session.rollback()


def test_delivery_happens_after_token_transaction_commits(
    app, reset_service_users, monkeypatch
) -> None:
    with app.app_context():
        user = _create_user()
        delivered: list[str] = []

        def inspect_committed_token(raw_token: str) -> None:
            with Session(bind=db.engine) as independent_session:
                record = independent_session.scalar(
                    select(PasswordSetupToken).where(
                        PasswordSetupToken.token_hash
                        == sha256(raw_token.encode("ascii")).hexdigest()
                    )
                )
                assert record is not None
                assert record.user_id == user.id
                assert record.purpose == "reset"
                assert record.consumed_at is None
            delivered.append(raw_token)

        monkeypatch.setattr(password_reset, "deliver_local_reset_link", inspect_committed_token)
        request_password_reset(user.email)
        assert len(delivered) == 1
        assert delivered[0] not in db.session.scalar(
            select(PasswordSetupToken.token_hash).where(PasswordSetupToken.user_id == user.id)
        )
        db.session.rollback()


def test_two_minute_cooldown_rolling_limit_and_resend_invalidation(
    app, reset_service_users, monkeypatch
) -> None:
    with app.app_context():
        user = _create_user()
        issued: list[str] = []
        monkeypatch.setattr(password_reset, "deliver_local_reset_link", issued.append)
        start = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
        clock = [start]
        monkeypatch.setattr(password_reset, "_utc_now", lambda: clock[0])

        request_password_reset(user.email)
        clock[0] = start + timedelta(minutes=1, seconds=59)
        request_password_reset(user.email)  # Cooldown: no new token.
        assert len(issued) == 1

        clock[0] = start + timedelta(minutes=2)
        request_password_reset(user.email)
        assert len(issued) == 2
        records = db.session.scalars(
            select(PasswordSetupToken)
            .where(PasswordSetupToken.user_id == user.id, PasswordSetupToken.purpose == "reset")
            .order_by(PasswordSetupToken.created_at)
        ).all()
        assert len(records) == 2
        assert records[0].consumed_at is not None
        assert records[1].consumed_at is None

        for minute in (4, 6, 8):
            clock[0] = start + timedelta(minutes=minute)
            request_password_reset(user.email)
        assert len(issued) == 5

        clock[0] = start + timedelta(minutes=10)
        request_password_reset(user.email)
        assert len(issued) == 5
        assert _count_tokens(user.id) == 5

        # At the exact rolling-window boundary the oldest issuance is outside
        # the window; the latest issuance is also beyond the cooldown.
        clock[0] = start + timedelta(minutes=15)
        request_password_reset(user.email)
        assert len(issued) == 6
        assert _count_tokens(user.id) == 6
        assert consume_password_token(
            db.session(), issued[0], purpose="reset", now=clock[0]
        ) is None
        db.session.rollback()


def test_concurrent_requests_cannot_bypass_cooldown_or_issuance_limit(
    app, reset_service_users, monkeypatch
) -> None:
    with app.app_context():
        user = _create_user()
        user_id = user.id
        engine = db.engine
        monkeypatch.setattr(
            password_reset,
            "_utc_now",
            lambda: datetime(2026, 11, 2, tzinfo=UTC),
        )
        monkeypatch.setattr(password_reset, "deliver_local_reset_link", lambda _token: None)

    barrier = Barrier(8)

    def request() -> None:
        barrier.wait(timeout=10)
        with app.app_context():
            request_password_reset(user.email)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda _index: request(), range(8)))

    with app.app_context():
        records = db.session.scalars(
            select(PasswordSetupToken).where(
                PasswordSetupToken.user_id == user_id,
                PasswordSetupToken.purpose == "reset",
            )
        ).all()
        assert len(records) == 1
        assert sum(record.consumed_at is None for record in records) == 1
        db.session.rollback()


def test_production_does_not_issue_or_print_reset_tokens(
    app, reset_service_users, capsys, monkeypatch
) -> None:
    with app.app_context():
        app.config["APP_ENV"] = "production"
        user = _create_user()
        delivered: list[str] = []
        monkeypatch.setattr(password_reset, "deliver_local_reset_link", delivered.append)

        request_password_reset(user.email)
        assert _count_tokens(user.id) == 0
        assert delivered == []
        deliver_local_reset_link("synthetic-token-for-test-only")
        assert capsys.readouterr().out == ""
        db.session.rollback()


def test_local_delivery_uses_configured_base_url_and_url_fragment(
    app, reset_service_users, capsys
) -> None:
    with app.app_context():
        app.testing = False
        app.config["APP_ENV"] = "development"
        app.config["PASSWORD_RESET_BASE_URL"] = "http://localhost:5000/"
        raw_token = "synthetic-token-for-test-only"
        deliver_local_reset_link(raw_token)
        output = capsys.readouterr().out
        assert output == (
            "CloudDesk password reset link: "
            "http://localhost:5000/password-reset#token=synthetic-token-for-test-only\n"
        )
        app.testing = True
