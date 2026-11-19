"""Integration tests for Administrator Console HTML web views (/admin/*)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from flask.testing import FlaskClient
from sqlalchemy import delete, select

from app.extensions import db
from app.models import (
    AdministrativeAudit,
    PasswordSetupToken,
    Role,
    User,
    UserRole,
)
from app.security.passwords import hash_password

PASSWORD = "Valid-Admin-Views-Password-123!"


@dataclass(frozen=True)
class AdminViewUser:
    id: UUID
    email: str


def login(client: FlaskClient, email: str) -> None:
    resp = client.get("/api/v1/auth/csrf")
    token = resp.json["data"]["csrf_token"]
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": PASSWORD},
        headers={"X-CSRFToken": token},
    )
    assert login_resp.status_code == 200


@pytest.fixture()
def admin_view_users(app) -> Iterator[dict[str, AdminViewUser]]:
    created: dict[str, AdminViewUser] = {}
    roles_map = {
        "requester": ("requester",),
        "agent": ("agent",),
        "admin": ("administrator",),
    }
    with app.app_context():
        with db.session.begin():
            roles = {r.name: r for r in db.session.scalars(select(Role)).all()}
            for label, names in roles_map.items():
                u = User(
                    email=f"admin-view-{label}-{uuid4().hex}@example.test",
                    display_name=f"Admin View {label.title()}",
                    password_hash=hash_password(PASSWORD),
                    is_active=True,
                )
                db.session.add(u)
                db.session.flush()
                for n in names:
                    db.session.add(UserRole(user_id=u.id, role_id=roles[n].id))
                created[label] = AdminViewUser(u.id, u.email)
        db.session.commit()

    yield created

    with app.app_context():
        db.session.rollback()
        ids = [v.id for v in created.values()]
        db.session.execute(
            delete(AdministrativeAudit).where(
                (AdministrativeAudit.target_user_id.in_(ids))
                | (AdministrativeAudit.actor_user_id.in_(ids))
            )
        )
        db.session.execute(
            delete(PasswordSetupToken).where(
                (PasswordSetupToken.user_id.in_(ids))
                | (PasswordSetupToken.created_by_user_id.in_(ids))
            )
        )
        db.session.execute(
            delete(UserRole).where(
                (UserRole.user_id.in_(ids)) | (UserRole.assigned_by_user_id.in_(ids))
            )
        )
        db.session.execute(delete(User).where(User.id.in_(ids)))
        db.session.commit()


def test_anonymous_redirected_from_admin_console(app):
    client = app.test_client()
    resp = client.get("/admin/users")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_requester_and_agent_forbidden_from_admin_console(app, admin_view_users):
    for role_name in ("requester", "agent"):
        client = app.test_client()
        login(client, admin_view_users[role_name].email)
        resp = client.get("/admin/users")
        assert resp.status_code == 403

        resp = client.get("/admin/audit")
        assert resp.status_code == 403


def test_admin_can_view_user_governance_page(app, admin_view_users):
    client = app.test_client()
    login(client, admin_view_users["admin"].email)

    resp = client.get("/admin/users")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "User Governance" in html
    assert "Provision New Employee" in html
    assert "Employees" in html


def test_admin_can_view_audit_trail_page(app, admin_view_users):
    client = app.test_client()
    login(client, admin_view_users["admin"].email)

    resp = client.get("/admin/audit")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Administrative Audit Trail" in html
    assert "Audit Trail" in html
