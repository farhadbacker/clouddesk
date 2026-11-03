"""Tests for the signed-cookie session and CSRF foundation."""

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from flask import g, jsonify, session
from flask_wtf.csrf import generate_csrf
from sqlalchemy import delete, select

from app import create_app
from app.extensions import db
from app.models import AdministrativeAudit, PasswordSetupToken, Role, User, UserRole
from app.security.authentication import AuthenticatedUser
from app.security.sessions import (
    SESSION_ISSUED_AT_CLAIM,
    SESSION_LIFETIME,
    SESSION_VERSION_CLAIM,
    USER_ID_CLAIM,
    CurrentUser,
    current_user_roles,
    establish_authenticated_session,
    login_required,
)
from app.security import sessions as sessions_module
from app.services.session_lifecycle import (
    SessionInvalidationError,
    invalidate_user_sessions,
)
from app.services.users import deactivate_user


@pytest.fixture()
def tracked_session_users(app) -> Iterator[Callable[[str], None]]:
    emails: list[str] = []
    yield emails.append
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("session-test-%@example.test"))
        db.session.execute(delete(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id.in_(user_ids)
        ))
        db.session.execute(delete(PasswordSetupToken).where(
            PasswordSetupToken.user_id.in_(user_ids)
        ))
        db.session.execute(delete(UserRole).where(UserRole.user_id.in_(user_ids)))
        db.session.execute(delete(User).where(
            User.email.like("session-test-%@example.test")
        ))
        db.session.commit()


def _email() -> str:
    return f"session-test-{uuid4()}@example.test"


def _create_user(email: str, *, active: bool = True, version: int = 1) -> User:
    user = User(
        email=email,
        display_name="Session Test User",
        password_hash="unused-test-hash",
        is_active=active,
        session_version=version,
    )
    db.session.add(user)
    db.session.commit()
    return user


def _register_test_routes(app) -> None:
    def protected_probe():
        user: CurrentUser = g.current_user
        return jsonify(
            user_id=str(user.user_id),
            display_name=user.display_name,
            session_version=user.session_version,
            roles=sorted(current_user_roles()),
        )

    def establish_probe():
        session["old_identity"] = "untrusted"
        establish_authenticated_session(AuthenticatedUser(UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), 1))
        return "created", 200

    def csrf_token_probe():
        return jsonify(token=generate_csrf())

    def csrf_mutation_probe():
        return jsonify(changed=True), 200

    app.add_url_rule(
        "/_test/protected",
        endpoint="_test_protected",
        view_func=login_required(protected_probe),
        methods=["GET"],
    )
    app.add_url_rule(
        "/_test/establish",
        endpoint="_test_establish",
        view_func=establish_probe,
        methods=["GET"],
    )
    app.add_url_rule(
        "/_test/csrf-token",
        endpoint="_test_csrf_token",
        view_func=csrf_token_probe,
        methods=["GET"],
    )
    app.add_url_rule(
        "/_test/change",
        endpoint="_test_change",
        view_func=csrf_mutation_probe,
        methods=["POST"],
    )


def _set_claims(client, user_id: UUID, *, version: object = 1, issued_at: object | None = None):
    with client.session_transaction() as stored:
        stored[USER_ID_CLAIM] = str(user_id)
        stored[SESSION_VERSION_CLAIM] = version
        stored[SESSION_ISSUED_AT_CLAIM] = (
            issued_at if issued_at is not None else datetime.now(UTC).isoformat(timespec="microseconds")
        )
        stored.permanent = True


def test_session_creation_clears_old_data_and_stores_minimal_claims(app) -> None:
    _register_test_routes(app)
    client = app.test_client()
    user_id = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    response = client.get("/_test/establish")
    assert response.status_code == 200

    cookie_value = client.get_cookie(app.config["SESSION_COOKIE_NAME"]).value
    decoded = app.session_interface.get_signing_serializer(app).loads(cookie_value)
    assert set(decoded) == {
        USER_ID_CLAIM,
        SESSION_VERSION_CLAIM,
        SESSION_ISSUED_AT_CLAIM,
        "_permanent",
    }
    assert decoded[USER_ID_CLAIM] == str(user_id)
    assert decoded[SESSION_VERSION_CLAIM] == 1
    assert "old_identity" not in decoded
    assert "email" not in decoded and "password_hash" not in decoded and "roles" not in decoded
    assert decoded["_permanent"] is True


def test_session_has_exact_absolute_eight_hour_expiry(app, tracked_session_users, monkeypatch) -> None:
    _register_test_routes(app)
    client = app.test_client()
    with app.app_context():
        email = _email()
        tracked_session_users(email)
        user = _create_user(email)
        fixed_now = datetime(2026, 8, 1, 12, 0, tzinfo=UTC)
        monkeypatch.setattr(sessions_module, "_utc_now", lambda: fixed_now)
        with client.session_transaction() as stored:
            _set_claims(
                client,
                user.id,
                version=user.session_version,
                issued_at=(fixed_now - SESSION_LIFETIME).isoformat(timespec="microseconds"),
            )
        assert client.get("/_test/protected").status_code == 401


def test_session_valid_just_before_absolute_expiry(app, tracked_session_users, monkeypatch) -> None:
    _register_test_routes(app)
    client = app.test_client()
    with app.app_context():
        email = _email()
        tracked_session_users(email)
        user = _create_user(email)
        fixed_now = datetime(2026, 8, 1, 12, 0, tzinfo=UTC)
        monkeypatch.setattr(sessions_module, "_utc_now", lambda: fixed_now)
        with client.session_transaction() as stored:
            _set_claims(
                client,
                user.id,
                version=user.session_version,
                issued_at=(
                    fixed_now - SESSION_LIFETIME + timedelta(microseconds=1)
                ).isoformat(timespec="microseconds"),
            )
        response = client.get("/_test/protected")
        assert response.status_code == 200
        assert response.json["user_id"] == str(user.id)


@pytest.mark.parametrize(
    "claims",
    [
        {USER_ID_CLAIM: "not-a-uuid", SESSION_VERSION_CLAIM: 1, SESSION_ISSUED_AT_CLAIM: "2026-01-01T00:00:00+00:00"},
        {USER_ID_CLAIM: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", SESSION_VERSION_CLAIM: True, SESSION_ISSUED_AT_CLAIM: "2026-01-01T00:00:00+00:00"},
        {USER_ID_CLAIM: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", SESSION_VERSION_CLAIM: 1, SESSION_ISSUED_AT_CLAIM: "not-a-time"},
        {USER_ID_CLAIM: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
    ],
)
def test_malformed_claims_fail_closed_and_clear_session(app, claims) -> None:
    _register_test_routes(app)
    client = app.test_client()
    with client.session_transaction() as stored:
        stored.update(claims)
        stored.permanent = True
    response = client.get("/_test/protected")
    assert response.status_code == 401


def test_invalid_signature_is_rejected(app) -> None:
    _register_test_routes(app)
    client = app.test_client()
    client.set_cookie(app.config["SESSION_COOKIE_NAME"], "invalid.signature.value")
    assert client.get("/_test/protected").status_code == 401


def test_missing_inactive_and_stale_users_are_rejected(app, tracked_session_users) -> None:
    _register_test_routes(app)
    client = app.test_client()
    with app.app_context():
        missing_id = uuid4()
        _set_claims(client, missing_id)
        assert client.get("/_test/protected").status_code == 401

        inactive_email = _email()
        tracked_session_users(inactive_email)
        inactive = _create_user(inactive_email, active=False)
        _set_claims(client, inactive.id)
        assert client.get("/_test/protected").status_code == 401

        stale_email = _email()
        tracked_session_users(stale_email)
        current = _create_user(stale_email, version=4)
        _set_claims(client, current.id, version=3)
        assert client.get("/_test/protected").status_code == 401


def test_roles_are_loaded_from_database_not_cookie_claims(app, tracked_session_users) -> None:
    _register_test_routes(app)
    client = app.test_client()
    with app.app_context():
        email = _email()
        tracked_session_users(email)
        user = _create_user(email)
        role = db.session.scalar(select(Role).where(Role.name == "requester"))
        assert role is not None
        db.session.add(UserRole(user_id=user.id, role_id=role.id))
        db.session.commit()
        _set_claims(client, user.id, version=user.session_version)
        with client.session_transaction() as stored:
            stored["roles"] = ["administrator"]

        response = client.get("/_test/protected")
        assert response.status_code == 200
        assert response.json["roles"] == ["requester"]
        db.session.rollback()


def test_logout_service_invalidates_all_existing_cookies(app, tracked_session_users) -> None:
    _register_test_routes(app)
    first_client = app.test_client()
    second_client = app.test_client()
    with app.app_context():
        email = _email()
        tracked_session_users(email)
        user = _create_user(email, version=2)
        _set_claims(first_client, user.id, version=2)
        _set_claims(second_client, user.id, version=2)

        assert first_client.get("/_test/protected").status_code == 200
        assert second_client.get("/_test/protected").status_code == 200
        next_version = invalidate_user_sessions(user.id)
        assert next_version == 3
        db.session.rollback()
        assert first_client.get("/_test/protected").status_code == 401
        assert second_client.get("/_test/protected").status_code == 401


def test_cookie_attributes_in_development_and_production(app) -> None:
    _register_test_routes(app)
    local_response = app.test_client().get("/_test/establish")
    local_cookie = local_response.headers["Set-Cookie"]
    assert "HttpOnly" in local_cookie
    assert "SameSite=Lax" in local_cookie
    assert "Secure" not in local_cookie
    assert app.config["PERMANENT_SESSION_LIFETIME"] == timedelta(hours=8)
    assert app.config["SESSION_REFRESH_EACH_REQUEST"] is False

    production_app = create_app(
        {
            "APP_ENV": "production",
            "SECRET_KEY": "production-session-key-8f7e6d5c4b3a2910!@#$%^&*",
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": app.config["SQLALCHEMY_DATABASE_URI"],
        }
    )
    _register_test_routes(production_app)
    production_cookie = production_app.test_client().get("/_test/establish").headers["Set-Cookie"]
    assert "HttpOnly" in production_cookie
    assert "Secure" in production_cookie
    assert "SameSite=Lax" in production_cookie


def test_production_requires_strong_secret_key() -> None:
    database_uri = "postgresql+psycopg://unused:unused@localhost/unused"
    with pytest.raises(RuntimeError, match="strong SECRET_KEY"):
        create_app({"APP_ENV": "production", "SECRET_KEY": None, "SQLALCHEMY_DATABASE_URI": database_uri})
    with pytest.raises(RuntimeError, match="strong SECRET_KEY"):
        create_app({"APP_ENV": "production", "SECRET_KEY": "local-development-only-change-me", "SQLALCHEMY_DATABASE_URI": database_uri})


def test_csrf_protects_json_mutations_and_accepts_standard_header(app) -> None:
    _register_test_routes(app)
    client = app.test_client()
    assert client.post("/_test/change", json={"value": 1}).status_code == 400
    assert client.post(
        "/_test/change", json={"value": 1}, headers={"X-CSRFToken": "invalid-token"}
    ).status_code == 400

    token_response = client.get("/_test/csrf-token")
    token = token_response.json["token"]
    accepted = client.post(
        "/_test/change",
        json={"value": 1},
        headers={"X-CSRFToken": token},
    )
    assert accepted.status_code == 200
    assert accepted.json == {"changed": True}


def test_concurrent_logout_and_deactivation_both_invalidate_sessions(
    app, tracked_session_users
) -> None:
    with app.app_context():
        email = _email()
        tracked_session_users(email)
        user = _create_user(email, version=1)
        user_id = user.id
        db.session.rollback()

    def logout() -> int:
        with app.app_context():
            return invalidate_user_sessions(user_id)

    def deactivate() -> None:
        with app.app_context():
            deactivate_user(user_id, actor_user_id=user_id)

    with ThreadPoolExecutor(max_workers=2) as pool:
        logout_future = pool.submit(logout)
        deactivate_future = pool.submit(deactivate)
        logout_version = logout_future.result(timeout=10)
        deactivate_future.result(timeout=10)

    with app.app_context():
        db.session.rollback()
        user = db.session.get(User, user_id)
        assert user is not None
        assert user.is_active is False
        assert user.session_version == 3
        assert logout_version in (2, 3)
        db.session.rollback()


def test_session_invalidation_rejects_unknown_user(app) -> None:
    with app.app_context(), pytest.raises(SessionInvalidationError):
        invalidate_user_sessions(uuid4())
