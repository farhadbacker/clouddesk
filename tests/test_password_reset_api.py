"""HTTP API tests for password reset request and confirmation."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import uuid4

import pytest
from flask.testing import FlaskClient
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import PasswordSetupToken, User
from app.security.passwords import hash_password, verify_password
from app.security.sessions import (
    SESSION_ISSUED_AT_CLAIM,
    SESSION_VERSION_CLAIM,
    USER_ID_CLAIM,
)
from app.security.tokens import TOKEN_LIFETIME, consume_password_token, issue_password_token
from app.services.password_reset import RESET_ISSUANCE_LIMIT
from app.services.password_setup import PasswordResetFailedError


@pytest.fixture()
def reset_api_users(app) -> Iterator[None]:
    yield
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("password-reset-api-test-%@example.test"))
        db.session.execute(delete(PasswordSetupToken).where(PasswordSetupToken.user_id.in_(user_ids)))
        db.session.execute(delete(User).where(User.email.like("password-reset-api-test-%@example.test")))
        db.session.commit()


def _create_user(*, password_hash: str | None = "existing-test-hash", active: bool = True) -> User:
    user = User(
        email=f"password-reset-api-test-{uuid4()}@example.test",
        display_name="Password Reset API Test User",
        password_hash=password_hash,
        is_active=active,
    )
    db.session.add(user)
    db.session.commit()
    return user


def _issue(user_id, *, purpose: str = "reset", now: datetime | None = None) -> str:
    with Session(bind=db.engine) as session, session.begin():
        return issue_password_token(session, user_id=user_id, purpose=purpose, now=now)


def _csrf(client: FlaskClient) -> str:
    response = client.get("/api/v1/auth/csrf")
    assert response.status_code == 200
    return response.json["data"]["csrf_token"]


def _request_reset(client: FlaskClient, email: object, csrf_token: str):
    return client.post(
        "/api/v1/auth/password/reset/request",
        json={"email": email},
        headers={"X-CSRFToken": csrf_token},
    )


def _confirm_reset(client: FlaskClient, token: object, password: object, csrf_token: str):
    return client.post(
        "/api/v1/auth/password/reset/confirm",
        json={"token": token, "password": password},
        headers={"X-CSRFToken": csrf_token},
    )


def test_reset_request_response_does_not_disclose_account_eligibility_or_token(
    app, client: FlaskClient, reset_api_users, caplog: pytest.LogCaptureFixture, monkeypatch
) -> None:
    import app.services.password_reset as reset_service

    with app.app_context():
        eligible = _create_user()
        inactive = _create_user(active=False)
        ineligible = _create_user(password_hash=None)
        limited = _create_user()
        eligible_email = eligible.email
        inactive_email = inactive.email
        ineligible_email = ineligible.email
        limited_email = limited.email
        for _ in range(RESET_ISSUANCE_LIMIT):
            _issue(limited.id)

    delivered: list[str] = []
    monkeypatch.setattr(reset_service, "deliver_local_reset_link", delivered.append)
    csrf_token = _csrf(client)
    emails = [
        eligible_email.upper(),
        f"unknown-{uuid4()}@example.test",
        inactive_email,
        ineligible_email,
        limited_email,
    ]
    responses = [_request_reset(client, email, csrf_token) for email in emails]
    assert all(response.status_code == 202 for response in responses)
    assert all(response.json == responses[0].json for response in responses)
    assert responses[0].json == {
        "status": "ok",
        "data": {
            "message": "If an eligible account exists, the reset request has been accepted."
        },
    }
    assert len(delivered) == 1
    assert delivered[0] not in responses[0].get_data(as_text=True)
    assert delivered[0] not in caplog.text
    assert eligible_email not in responses[0].get_data(as_text=True)
    assert inactive_email not in responses[0].get_data(as_text=True)


def test_reset_endpoints_require_csrf_without_requiring_login(client: FlaskClient) -> None:
    request_missing = client.post(
        "/api/v1/auth/password/reset/request", json={"email": "unknown@example.test"}
    )
    request_invalid = client.post(
        "/api/v1/auth/password/reset/request",
        json={"email": "unknown@example.test"},
        headers={"X-CSRFToken": "invalid"},
    )
    confirm_missing = client.post(
        "/api/v1/auth/password/reset/confirm",
        json={"token": "synthetic-token", "password": "Valid-Password-123!"},
    )
    csrf_token = _csrf(client)
    confirm_invalid = client.post(
        "/api/v1/auth/password/reset/confirm",
        json={"token": "synthetic-token", "password": "Valid-Password-123!"},
        headers={"X-CSRFToken": "invalid"},
    )
    assert request_missing.status_code == request_invalid.status_code == 400
    assert confirm_missing.status_code == confirm_invalid.status_code == 400
    assert request_missing.json["error"]["code"] == "csrf_failed"
    assert confirm_missing.json["error"]["code"] == "csrf_failed"
    # The reset request is available anonymously once CSRF has been obtained.
    assert _request_reset(client, "no-such-user@example.test", csrf_token).status_code == 202


def test_reset_request_rejects_malformed_email_payload_safely(
    client: FlaskClient, reset_api_users
) -> None:
    token = _csrf(client)
    headers = {"X-CSRFToken": token, "Content-Type": "application/json"}
    malformed = client.post(
        "/api/v1/auth/password/reset/request", data="{bad", headers=headers
    )
    missing = client.post(
        "/api/v1/auth/password/reset/request", json={}, headers={"X-CSRFToken": token}
    )
    wrong_type = client.post(
        "/api/v1/auth/password/reset/request",
        json={"email": 3},
        headers={"X-CSRFToken": token},
    )
    empty = client.post(
        "/api/v1/auth/password/reset/request",
        json={"email": "  "},
        headers={"X-CSRFToken": token},
    )
    assert all(response.status_code == 400 for response in (malformed, missing, wrong_type, empty))
    assert all(response.json["error"]["code"] == "invalid_request" for response in (malformed, missing, wrong_type, empty))


@pytest.mark.parametrize("length", [12, 128])
def test_successful_reset_hashes_password_increments_version_and_stales_session(
    app, client: FlaskClient, reset_api_users, length: int
) -> None:
    with app.app_context():
        user = _create_user()
        user_id = user.id
        raw_token = _issue(user_id)

    csrf_token = _csrf(client)
    with client.session_transaction() as cookie_session:
        cookie_session[USER_ID_CLAIM] = str(user_id)
        cookie_session[SESSION_VERSION_CLAIM] = 1
        cookie_session[SESSION_ISSUED_AT_CLAIM] = datetime.now(UTC).isoformat()
        cookie_session.permanent = True

    password = "P" * length
    response = _confirm_reset(client, raw_token, password, csrf_token)
    assert response.status_code == 200
    assert response.json == {"status": "ok", "data": {"message": "Password reset."}}
    assert raw_token not in response.get_data(as_text=True)
    assert password not in response.get_data(as_text=True)
    with app.app_context():
        user = db.session.get(User, user_id)
        token_record = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.token_hash == sha256(raw_token.encode()).hexdigest())
        )
        assert user is not None and user.password_hash is not None
        assert user.password_hash != password and verify_password(password, user.password_hash)
        assert user.session_version == 2
        assert token_record is not None and token_record.consumed_at is not None
        db.session.rollback()
    assert client.get("/api/v1/auth/me").status_code == 401


def test_reset_confirmation_works_without_authenticated_session(
    app, client: FlaskClient, reset_api_users
) -> None:
    with app.app_context():
        user = _create_user()
        user_id = user.id
        raw_token = _issue(user_id)

    response = _confirm_reset(
        client, raw_token, "Valid-Anonymous-Reset-123!", _csrf(client)
    )
    assert response.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401
    with app.app_context():
        user = db.session.get(User, user_id)
        assert user is not None and user.session_version == 2
        db.session.rollback()


@pytest.mark.parametrize("password", ["x" * 11, "x" * 129])
def test_reset_password_policy_rejection_does_not_consume_token(
    app, client: FlaskClient, reset_api_users, password: str
) -> None:
    with app.app_context():
        user = _create_user()
        user_id = user.id
        raw_token = _issue(user_id)
    response = _confirm_reset(client, raw_token, password, _csrf(client))
    assert response.status_code == 400
    assert response.json["error"]["code"] == "invalid_password"
    with app.app_context():
        user = db.session.get(User, user_id)
        token = db.session.scalar(select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id))
        assert user is not None and user.session_version == 1
        assert token is not None and token.consumed_at is None
        db.session.rollback()


def test_invalid_expired_consumed_wrong_purpose_and_inactive_reset_tokens_are_generic(
    app, client: FlaskClient, reset_api_users
) -> None:
    with app.app_context():
        now = datetime.now(UTC)
        invalid = "not-a-reset-token"
        expired_user = _create_user()
        expired = _issue(expired_user.id, now=now - TOKEN_LIFETIME - timedelta(seconds=1))
        consumed_user = _create_user()
        consumed = _issue(consumed_user.id, now=now)
        setup_user = _create_user(password_hash=None)
        setup = _issue(setup_user.id, purpose="setup", now=now)
        inactive_user = _create_user()
        inactive = _issue(inactive_user.id, now=now)
        inactive_user.is_active = False
        db.session.commit()
        with Session(bind=db.engine) as session, session.begin():
            assert consume_password_token(
                session, consumed, purpose="reset", now=now
            ) == consumed_user.id

    csrf_token = _csrf(client)
    responses = [
        _confirm_reset(client, raw, "Valid-Reset-Password-123!", csrf_token)
        for raw in (invalid, expired, consumed, setup, inactive)
    ]
    assert all(response.status_code == 400 for response in responses)
    assert all(response.json == responses[0].json for response in responses)
    assert responses[0].json == {
        "error": {
            "code": "invalid_reset_token",
            "message": "The reset token is invalid or no longer usable.",
        }
    }


def test_reset_confirmation_service_failure_is_generic(
    client: FlaskClient, reset_api_users, monkeypatch
) -> None:
    import app.api.auth as auth_api

    def fail(_token, _password):
        raise PasswordResetFailedError("sensitive database detail")

    monkeypatch.setattr(auth_api, "reset_password", fail)
    response = _confirm_reset(
        client, "synthetic-reset-token", "Valid-Reset-Password-123!", _csrf(client)
    )
    assert response.status_code == 503
    assert response.json == {
        "error": {
            "code": "service_unavailable",
            "message": "The service is temporarily unavailable.",
        }
    }
    assert "sensitive database detail" not in response.get_data(as_text=True)
