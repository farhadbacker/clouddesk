"""HTTP API tests for one-time password setup."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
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
from app.services.password_setup import PasswordSetupFailedError


@pytest.fixture()
def password_setup_api_data(app) -> Iterator[None]:
    yield
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("password-api-test-%@example.test"))
        db.session.execute(delete(PasswordSetupToken).where(PasswordSetupToken.user_id.in_(user_ids)))
        db.session.execute(delete(User).where(User.email.like("password-api-test-%@example.test")))
        db.session.commit()


def _create_user(*, password_hash: str | None = None, active: bool = True) -> User:
    user = User(
        email=f"password-api-test-{uuid4()}@example.test",
        display_name="Password API Test User",
        password_hash=password_hash,
        is_active=active,
    )
    db.session.add(user)
    db.session.commit()
    return user


def _issue_token(user_id, *, purpose: str = "setup", now: datetime | None = None) -> str:
    with Session(bind=db.engine) as session, session.begin():
        return issue_password_token(
            session, user_id=user_id, purpose=purpose, now=now
        )


def _csrf(client: FlaskClient) -> str:
    response = client.get("/api/v1/auth/csrf")
    assert response.status_code == 200
    return response.json["data"]["csrf_token"]


def _post_setup(client: FlaskClient, token: object, password: object, csrf_token: str):
    return client.post(
        "/api/v1/auth/password/setup",
        json={"token": token, "password": password},
        headers={"X-CSRFToken": csrf_token},
    )


def test_successful_public_password_setup_hashes_password_and_does_not_log_in(
    app, client: FlaskClient, password_setup_api_data, caplog: pytest.LogCaptureFixture
) -> None:
    with app.app_context():
        user = _create_user()
        user_id = user.id
        raw_token = _issue_token(user_id)

    csrf_token = _csrf(client)
    password = "New-CloudDesk-Password-123!"
    response = _post_setup(client, raw_token, password, csrf_token)

    assert response.status_code == 200
    assert response.json == {"status": "ok", "data": {"message": "Password set."}}
    assert raw_token not in response.get_data(as_text=True)
    assert password not in response.get_data(as_text=True)
    assert raw_token not in caplog.text and password not in caplog.text
    with app.app_context():
        user = db.session.get(User, user_id)
        token_record = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        assert user is not None and user.password_hash is not None
        assert user.password_hash != password
        assert verify_password(password, user.password_hash)
        assert user.session_version == 2
        assert token_record is not None and token_record.consumed_at is not None
        db.session.rollback()

    # CSRF state may remain in the cookie, but setup must not establish identity.
    cookie = client.get_cookie(app.config["SESSION_COOKIE_NAME"])
    assert cookie is not None
    decoded = app.session_interface.get_signing_serializer(app).loads(cookie.value)
    assert not {USER_ID_CLAIM, SESSION_VERSION_CLAIM, SESSION_ISSUED_AT_CLAIM}.intersection(decoded)
    assert client.get("/api/v1/auth/me").status_code == 401


@pytest.mark.parametrize("password", ["x" * 11, "x" * 129])
def test_password_policy_errors_do_not_consume_token(
    app, client: FlaskClient, password_setup_api_data, password: str
) -> None:
    with app.app_context():
        user = _create_user()
        user_id = user.id
        raw_token = _issue_token(user_id)
    response = _post_setup(client, raw_token, password, _csrf(client))
    assert response.status_code == 400
    assert response.json["error"]["code"] == "invalid_password"
    with app.app_context():
        token_record = db.session.scalar(
            select(PasswordSetupToken).where(PasswordSetupToken.user_id == user_id)
        )
        user = db.session.get(User, user_id)
        assert token_record is not None and token_record.consumed_at is None
        assert user is not None and user.password_hash is None and user.session_version == 1
        db.session.rollback()


def test_invalid_json_missing_fields_types_and_empty_values_are_rejected(
    client: FlaskClient, password_setup_api_data
) -> None:
    token = _csrf(client)
    headers = {"X-CSRFToken": token, "Content-Type": "application/json"}
    malformed = client.post("/api/v1/auth/password/setup", data="{bad", headers=headers)
    assert malformed.status_code == 400
    assert malformed.json["error"]["code"] == "invalid_request"
    non_json = client.post(
        "/api/v1/auth/password/setup",
        data="token=value&password=value",
        headers={"X-CSRFToken": token},
    )
    assert non_json.status_code == 400
    assert non_json.json["error"]["code"] == "invalid_request"

    invalid_payloads = (
        {},
        {"token": "only-token"},
        {"password": "only-password"},
        {"token": 3, "password": "Valid-Password-123!"},
        {"token": "token", "password": None},
        {"token": "   ", "password": "Valid-Password-123!"},
        {"token": "token", "password": ""},
    )
    for payload in invalid_payloads:
        response = client.post(
            "/api/v1/auth/password/setup", json=payload, headers={"X-CSRFToken": token}
        )
        assert response.status_code == 400
        assert response.json["error"]["code"] == "invalid_request"
        assert "only-token" not in response.get_data(as_text=True)
        assert "only-password" not in response.get_data(as_text=True)


def test_csrf_is_required_and_invalid_token_is_rejected(client: FlaskClient) -> None:
    payload = {"token": "placeholder-token", "password": "Valid-Password-123!"}
    missing = client.post("/api/v1/auth/password/setup", json=payload)
    invalid = client.post(
        "/api/v1/auth/password/setup",
        json=payload,
        headers={"X-CSRFToken": "invalid-csrf"},
    )
    assert missing.status_code == invalid.status_code == 400
    assert missing.json == invalid.json
    assert missing.json["error"]["code"] == "csrf_failed"


def test_invalid_expired_consumed_wrong_purpose_and_inactive_tokens_are_generic(
    app, client: FlaskClient, password_setup_api_data
) -> None:
    with app.app_context():
        now = datetime.now(UTC)
        invalid_token = "not-a-valid-setup-token"

        expired_user = _create_user()
        expired_token = _issue_token(
            expired_user.id, now=now - TOKEN_LIFETIME - timedelta(seconds=1)
        )

        consumed_user = _create_user()
        consumed_token = _issue_token(consumed_user.id, now=now)
        with Session(bind=db.engine) as session, session.begin():
            assert consume_password_token(
                session, consumed_token, purpose="setup", now=now
            ) == consumed_user.id

        reset_user = _create_user(password_hash=hash_password("Existing-Password-123!"))
        reset_token = _issue_token(reset_user.id, purpose="reset", now=now)

        inactive_user = _create_user()
        inactive_token = _issue_token(inactive_user.id, now=now)
        inactive_user.is_active = False
        db.session.commit()

    csrf_token = _csrf(client)
    responses = [
        _post_setup(client, raw_token, "Valid-Setup-Password-123!", csrf_token)
        for raw_token in (invalid_token, expired_token, consumed_token, reset_token, inactive_token)
    ]
    assert all(response.status_code == 400 for response in responses)
    assert all(response.json == responses[0].json for response in responses)
    assert responses[0].json == {
        "error": {
            "code": "invalid_setup_token",
            "message": "The setup token is invalid or no longer usable.",
        }
    }
    assert all(
        "not-a-valid-setup-token" not in response.get_data(as_text=True)
        for response in responses
    )


def test_unexpected_service_failures_are_generic(
    app, client: FlaskClient, monkeypatch, password_setup_api_data
) -> None:
    import app.api.auth as auth_api

    def fail_with_internal_details(_token, _password):
        raise PasswordSetupFailedError("database detail and raw credential")

    monkeypatch.setattr(auth_api, "set_up_password", fail_with_internal_details)
    response = _post_setup(
        client, "placeholder-token", "Valid-Setup-Password-123!", _csrf(client)
    )
    assert response.status_code == 503
    assert response.json == {
        "error": {
            "code": "service_unavailable",
            "message": "The service is temporarily unavailable.",
        }
    }
    assert "database detail" not in response.get_data(as_text=True)
    assert "raw credential" not in response.get_data(as_text=True)

    def fail_unexpectedly(_token, _password):
        raise RuntimeError("INTERNAL_TRACEBACK_DETAIL")

    monkeypatch.setattr(auth_api, "set_up_password", fail_unexpectedly)
    response = _post_setup(
        client, "placeholder-token", "Valid-Setup-Password-123!", _csrf(client)
    )
    assert response.status_code == 500
    assert response.json == {
        "error": {
            "code": "internal_error",
            "message": "The request could not be completed.",
        }
    }
    assert "INTERNAL_TRACEBACK_DETAIL" not in response.get_data(as_text=True)
