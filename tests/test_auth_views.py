"""Tests for HTML authentication views and Jinja templates."""

from __future__ import annotations

import re
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from app.extensions import db
from app.models import Role, User, UserRole
from app.security.passwords import hash_password

PASSWORD = "Valid-Password-123!"


@pytest.fixture()
def auth_view_user(app):
    with app.app_context():
        user = User(
            email=f"view-user-{uuid4().hex[:8]}@technova.test",
            display_name="View Test User",
            password_hash=hash_password(PASSWORD),
            is_active=True,
            session_version=1,
        )
        role = db.session.scalar(select(Role).where(Role.name == "requester"))
        db.session.add(user)
        db.session.flush()
        db.session.add(UserRole(user_id=user.id, role_id=role.id))
        db.session.commit()
        user_id = user.id
        user_email = user.email

    yield {"id": user_id, "email": user_email}

    with app.app_context():
        db.session.rollback()
        db.session.execute(delete(UserRole).where(UserRole.user_id == user_id))
        db.session.execute(delete(User).where(User.id == user_id))
        db.session.commit()


def test_login_page_renders_with_csrf_meta_and_form(client):
    response = client.get("/login")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    # Check CSRF meta tag
    assert '<meta name="csrf-token" content="' in html
    match = re.search(r'<meta name="csrf-token" content="([^"]+)">', html)
    assert match is not None
    assert len(match.group(1)) > 10

    # Check form elements
    assert 'id="login-form"' in html
    assert 'name="email"' in html
    assert 'name="password"' in html
    assert "TechNova" in html
    assert "CloudDesk" in html


def test_setup_password_page_renders_with_token(client):
    # Without token parameter
    resp_blank = client.get("/setup-password")
    assert resp_blank.status_code == 200
    assert 'id="setup-password-form"' in resp_blank.get_data(as_text=True)

    # With token query parameter
    resp_token = client.get("/setup-password?token=sample-setup-token-123")
    assert resp_token.status_code == 200
    html = resp_token.get_data(as_text=True)
    assert 'value="sample-setup-token-123"' in html

    # Alias /password-setup
    resp_alias = client.get("/password-setup?token=alias-token")
    assert resp_alias.status_code == 200
    assert 'value="alias-token"' in resp_alias.get_data(as_text=True)


def test_reset_password_views_render_forms(client):
    # Request page
    resp_req = client.get("/reset-password")
    assert resp_req.status_code == 200
    assert 'id="reset-request-form"' in resp_req.get_data(as_text=True)

    # Confirm page with token
    resp_conf = client.get("/reset-password/confirm?token=sample-reset-token-456")
    assert resp_conf.status_code == 200
    assert 'value="sample-reset-token-456"' in resp_conf.get_data(as_text=True)
    assert 'id="reset-confirm-form"' in resp_conf.get_data(as_text=True)

    # Query param token on /reset-password renders confirm view
    resp_auto = client.get("/reset-password?token=sample-reset-token-789")
    assert resp_auto.status_code == 200
    assert 'value="sample-reset-token-789"' in resp_auto.get_data(as_text=True)


def test_index_redirects_anonymous_to_login(client):
    response = client.get("/")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_authenticated_user_redirected_to_tickets(client, auth_view_user):
    # Log in first
    csrf_resp = client.get("/api/v1/auth/csrf")
    csrf_token = csrf_resp.json["data"]["csrf_token"]
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": auth_view_user["email"], "password": PASSWORD},
        headers={"X-CSRFToken": csrf_token},
    )
    assert login_resp.status_code == 200

    # Attempting to visit auth pages redirects to /tickets
    for path in ("/login", "/setup-password", "/reset-password", "/"):
        resp = client.get(path)
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith("/tickets")


def test_logout_view_clears_session_and_redirects(client, auth_view_user):
    # Log in
    csrf_resp = client.get("/api/v1/auth/csrf")
    csrf_token = csrf_resp.json["data"]["csrf_token"]
    client.post(
        "/api/v1/auth/login",
        json={"email": auth_view_user["email"], "password": PASSWORD},
        headers={"X-CSRFToken": csrf_token},
    )

    # Calling /logout
    logout_resp = client.get("/logout")
    assert logout_resp.status_code == 302
    assert logout_resp.headers["Location"].endswith("/login")

    # Following redirect or visiting /login shows the login page (not redirected to /tickets)
    login_page = client.get("/login")
    assert login_page.status_code == 200
    assert 'id="login-form"' in login_page.get_data(as_text=True)


@pytest.mark.parametrize("role_name", ["agent", "administrator"])
def test_authenticated_staff_redirected_to_support_queue(app, client, role_name):
    with app.app_context():
        user = User(
            email=f"view-{role_name}-{uuid4().hex[:8]}@technova.test",
            display_name=f"View Test {role_name}",
            password_hash=hash_password(PASSWORD),
            is_active=True,
            session_version=1,
        )
        role = db.session.scalar(select(Role).where(Role.name == role_name))
        db.session.add(user)
        db.session.flush()
        db.session.add(UserRole(user_id=user.id, role_id=role.id))
        db.session.commit()
        user_id = user.id
        user_email = user.email

    try:
        csrf_token = client.get("/api/v1/auth/csrf").json["data"]["csrf_token"]
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"email": user_email, "password": PASSWORD},
            headers={"X-CSRFToken": csrf_token},
        )
        assert login_resp.status_code == 200

        for path in ("/login", "/setup-password", "/reset-password", "/"):
            resp = client.get(path)
            assert resp.status_code == 302
            assert resp.headers["Location"].endswith("/agent/queue")
    finally:
        with app.app_context():
            db.session.rollback()
            db.session.execute(delete(UserRole).where(UserRole.user_id == user_id))
            db.session.execute(delete(User).where(User.id == user_id))
            db.session.commit()
