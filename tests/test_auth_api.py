"""Integration tests for the cookie-based authentication API."""

from collections.abc import Callable, Iterator
from uuid import uuid4

import pytest
from flask.testing import FlaskClient
from sqlalchemy import delete, select

from app.extensions import db
from app.models import AdministrativeAudit, LoginAttempt, PasswordSetupToken, Role, User, UserRole
from app.security.authentication import _email_fingerprint
from app.security.passwords import hash_password
from app.security.sessions import (
    SESSION_ISSUED_AT_CLAIM,
    SESSION_VERSION_CLAIM,
    USER_ID_CLAIM,
)


@pytest.fixture()
def tracked_api_emails(app) -> Iterator[Callable[[str], None]]:
    emails: list[str] = []
    yield emails.append
    with app.app_context():
        db.session.rollback()
        fingerprints = [_email_fingerprint(email) for email in emails]
        if fingerprints:
            db.session.execute(
                delete(LoginAttempt).where(LoginAttempt.email_fingerprint.in_(fingerprints))
            )
        user_ids = select(User.id).where(User.email.like("auth-api-test-%@example.test"))
        db.session.execute(
            delete(AdministrativeAudit).where(
                AdministrativeAudit.target_user_id.in_(user_ids)
                | AdministrativeAudit.actor_user_id.in_(user_ids)
            )
        )
        db.session.execute(delete(PasswordSetupToken).where(PasswordSetupToken.user_id.in_(user_ids)))
        db.session.execute(delete(UserRole).where(UserRole.user_id.in_(user_ids)))
        db.session.execute(delete(User).where(User.email.like("auth-api-test-%@example.test")))
        db.session.commit()


def _email() -> str:
    return f"auth-api-test-{uuid4()}@example.test"


def _create_user(email: str, password: str, *, active: bool = True) -> User:
    user = User(
        email=email,
        display_name="Auth API Test User",
        password_hash=hash_password(password),
        is_active=active,
    )
    db.session.add(user)
    db.session.flush()
    requester = db.session.scalar(select(Role).where(Role.name == "requester"))
    assert requester is not None
    db.session.add(UserRole(user_id=user.id, role_id=requester.id))
    db.session.commit()
    return user


def _get_csrf(client: FlaskClient) -> str:
    response = client.get("/api/v1/auth/csrf")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    return response.json["data"]["csrf_token"]


def _post_login(client: FlaskClient, email: str, password: str, token: str | None = None):
    csrf_token = token if token is not None else _get_csrf(client)
    return client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={"X-CSRFToken": csrf_token},
    )


def test_csrf_token_can_be_obtained_before_login_and_is_required(client: FlaskClient) -> None:
    token = _get_csrf(client)
    missing = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.test", "password": "not-a-password"},
    )
    invalid = client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.test", "password": "not-a-password"},
        headers={"X-CSRFToken": "invalid-csrf-token"},
    )
    assert missing.status_code == invalid.status_code == 400
    assert missing.json == invalid.json
    assert missing.json["error"]["code"] == "csrf_failed"
    assert token


def test_successful_login_rotates_session_and_returns_fresh_csrf_token(
    app, client: FlaskClient, tracked_api_emails
) -> None:
    with app.app_context():
        email = _email()
        tracked_api_emails(email)
        password = "Valid-CloudDesk-Pass-123!"
        user = _create_user(email, password)
        user_id = user.id

    initial_csrf = _get_csrf(client)
    response = _post_login(client, f" {email.upper()} ", password, initial_csrf)
    assert response.status_code == 200
    assert response.json["status"] == "ok"
    fresh_csrf = response.json["data"]["csrf_token"]
    assert fresh_csrf and fresh_csrf != initial_csrf
    body = response.get_data(as_text=True)
    assert password not in body
    assert "password_hash" not in body
    assert email not in body
    cookie = client.get_cookie(app.config["SESSION_COOKIE_NAME"])
    assert cookie is not None
    decoded = app.session_interface.get_signing_serializer(app).loads(cookie.value)
    assert decoded[USER_ID_CLAIM] == str(user_id)
    assert decoded[SESSION_VERSION_CLAIM] == 1
    assert SESSION_ISSUED_AT_CLAIM in decoded
    assert "email" not in decoded and "roles" not in decoded and "password_hash" not in decoded

    # The token returned after session rotation works for the next mutation.
    logout = client.post("/api/v1/auth/logout", headers={"X-CSRFToken": fresh_csrf})
    assert logout.status_code == 200


@pytest.mark.parametrize("failure", ["incorrect", "unknown", "inactive", "rate_limited"])
def test_login_failures_are_indistinguishable(
    app, client: FlaskClient, tracked_api_emails, failure: str
) -> None:
    with app.app_context():
        email = _email()
        tracked_api_emails(email)
        password = "Valid-CloudDesk-Pass-123!"
        if failure != "unknown":
            _create_user(email, password, active=failure != "inactive")
        if failure == "rate_limited":
            for _ in range(5):
                response = _post_login(client, email, "Incorrect-CloudDesk-Pass-123!")
                assert response.status_code == 401

    supplied_password = (
        "Incorrect-CloudDesk-Pass-123!"
        if failure in {"incorrect", "rate_limited"}
        else password
    )
    response = _post_login(client, email, supplied_password)
    assert response.status_code == 401
    assert response.json == {
        "error": {"code": "authentication_failed", "message": "Invalid email or password."}
    }
    assert email not in response.get_data(as_text=True)
    assert supplied_password not in response.get_data(as_text=True)


def test_me_requires_authentication_and_returns_database_roles_not_cookie_claims(
    app, client: FlaskClient, tracked_api_emails
) -> None:
    anonymous = client.get("/api/v1/auth/me")
    assert anonymous.status_code == 401
    assert anonymous.json["error"]["code"] == "authentication_required"

    with app.app_context():
        email = _email()
        tracked_api_emails(email)
        user = _create_user(email, "Valid-CloudDesk-Pass-123!")
        user_id = user.id
    login_response = _post_login(client, email, "Valid-CloudDesk-Pass-123!")
    assert login_response.status_code == 200
    with client.session_transaction() as cookie_session:
        cookie_session["roles"] = ["administrator"]

    response = client.get("/api/v1/auth/me")
    assert response.status_code == 200
    assert response.json == {
        "status": "ok",
        "data": {
            "id": str(user_id),
            "display_name": "Auth API Test User",
            "roles": ["requester"],
        },
    }
    assert "administrator" not in response.get_data(as_text=True)


def test_logout_requires_csrf_and_authentication_and_invalidates_other_cookies(
    app, tracked_api_emails
) -> None:
    first = app.test_client()
    second = app.test_client()
    with app.app_context():
        email = _email()
        tracked_api_emails(email)
        password = "Valid-CloudDesk-Pass-123!"
        user = _create_user(email, password)
        user_id = user.id

    first_login = _post_login(first, email, password)
    second_login = _post_login(second, email, password)
    assert first_login.status_code == second_login.status_code == 200
    first_csrf = first_login.json["data"]["csrf_token"]
    second_csrf = second_login.json["data"]["csrf_token"]

    no_csrf = first.post("/api/v1/auth/logout")
    assert no_csrf.status_code == 400
    unauthenticated = app.test_client()
    token = _get_csrf(unauthenticated)
    no_session = unauthenticated.post(
        "/api/v1/auth/logout", headers={"X-CSRFToken": token}
    )
    assert no_session.status_code == 401

    logged_out = first.post(
        "/api/v1/auth/logout", headers={"X-CSRFToken": first_csrf}
    )
    assert logged_out.status_code == 200
    assert first.get("/api/v1/auth/me").status_code == 401
    assert second.get("/api/v1/auth/me").status_code == 401
    # The old CSRF state was cleared at logout. A fresh anonymous token is
    # required by CSRF protection, after which authentication is rejected.
    repeated = first.post(
        "/api/v1/auth/logout", headers={"X-CSRFToken": _get_csrf(first)}
    )
    assert repeated.status_code == 401
    assert second_csrf
    with app.app_context():
        db.session.expire_all()
        assert db.session.get(User, user_id).session_version == 2
        db.session.rollback()


def test_malformed_login_bodies_are_safe(client: FlaskClient) -> None:
    token = _get_csrf(client)
    headers = {"X-CSRFToken": token, "Content-Type": "application/json"}
    for raw in ("{broken", "[]", "null"):
        response = client.post("/api/v1/auth/login", data=raw, headers=headers)
        assert response.status_code == 400
        assert response.json["error"]["code"] == "invalid_request"
    missing = client.post(
        "/api/v1/auth/login", json={"email": "only@example.test"}, headers=headers
    )
    non_json = client.post(
        "/api/v1/auth/login", data="email=x", headers={"X-CSRFToken": token}
    )
    assert missing.status_code == non_json.status_code == 400
    assert "Traceback" not in missing.get_data(as_text=True)


def test_auth_api_cookie_attributes_in_development_and_production(
    app, tracked_api_emails
) -> None:
    client = app.test_client()
    with app.app_context():
        email = _email()
        tracked_api_emails(email)
        _create_user(email, "Valid-CloudDesk-Pass-123!")
    response = _post_login(client, email, "Valid-CloudDesk-Pass-123!")
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert "Secure" not in cookie

    from app import create_app

    production_app = create_app(
        {
            "APP_ENV": "production",
            "SECRET_KEY": "production-session-key-8f7e6d5c4b3a2910!@#$%^&*",
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": app.config["SQLALCHEMY_DATABASE_URI"],
        }
    )
    secure_cookie = production_app.test_client().get("/api/v1/auth/csrf").headers["Set-Cookie"]
    assert "HttpOnly" in secure_cookie
    assert "Secure" in secure_cookie
    assert "SameSite=Lax" in secure_cookie
