"""Integration tests for the Administrator REST API (/api/v1/admin/*)."""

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
    Ticket,
    TicketActivity,
    TicketComment,
    User,
    UserRole,
)
from app.security.passwords import hash_password

PASSWORD = "Valid-Admin-API-Password-123!"


@dataclass(frozen=True)
class AdminAccount:
    id: UUID
    email: str


def csrf_token(client: FlaskClient) -> str:
    response = client.get("/api/v1/auth/csrf")
    assert response.status_code == 200
    return response.json["data"]["csrf_token"]


def login(client: FlaskClient, email: str) -> str:
    token = csrf_token(client)
    response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": PASSWORD},
        headers={"X-CSRFToken": token},
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    return response.json["data"]["csrf_token"]


@pytest.fixture()
def admin_api_users(app) -> Iterator[dict[str, AdminAccount]]:
    """Create test accounts with specific roles in the isolated test database."""
    created: dict[str, AdminAccount] = {}
    role_specs = {
        "admin": ("administrator",),
        "admin_two": ("administrator",),
        "agent": ("agent",),
        "requester": ("requester",),
    }
    with app.app_context():
        with db.session.begin():
            roles = {role.name: role for role in db.session.scalars(select(Role)).all()}
            for label, names in role_specs.items():
                user = User(
                    email=f"admin-api-{label}-{uuid4().hex}@example.test",
                    display_name=f"Admin API {label.title()}",
                    password_hash=hash_password(PASSWORD),
                    is_active=True,
                )
                db.session.add(user)
                db.session.flush()
                for name in names:
                    db.session.add(UserRole(user_id=user.id, role_id=roles[name].id))
                created[label] = AdminAccount(user.id, user.email)
        db.session.commit()

    yield created

    with app.app_context():
        db.session.rollback()
        # Clean up any users created with the test domain
        test_user_ids = db.session.scalars(
            select(User.id).where(User.email.like("%@example.test"))
        ).all()
        if test_user_ids:
            # Delete tickets created or assigned to test users
            ticket_ids = db.session.scalars(
                select(Ticket.id).where(
                    (Ticket.requester_id.in_(test_user_ids))
                    | (Ticket.assignee_id.in_(test_user_ids))
                )
            ).all()
            if ticket_ids:
                db.session.execute(
                    delete(TicketActivity).where(TicketActivity.ticket_id.in_(ticket_ids))
                )
                db.session.execute(
                    delete(TicketComment).where(TicketComment.ticket_id.in_(ticket_ids))
                )
                db.session.execute(
                    delete(Ticket).where(Ticket.id.in_(ticket_ids))
                )
            db.session.execute(
                delete(TicketComment).where(TicketComment.author_id.in_(test_user_ids))
            )
            db.session.execute(
                delete(TicketActivity).where(TicketActivity.actor_user_id.in_(test_user_ids))
            )
            db.session.execute(
                delete(AdministrativeAudit).where(
                    (AdministrativeAudit.target_user_id.in_(test_user_ids))
                    | (AdministrativeAudit.actor_user_id.in_(test_user_ids))
                )
            )
            db.session.execute(
                delete(PasswordSetupToken).where(
                    (PasswordSetupToken.user_id.in_(test_user_ids))
                    | (PasswordSetupToken.created_by_user_id.in_(test_user_ids))
                )
            )
            db.session.execute(
                delete(UserRole).where(
                    (UserRole.user_id.in_(test_user_ids))
                    | (UserRole.assigned_by_user_id.in_(test_user_ids))
                )
            )
            db.session.execute(delete(User).where(User.id.in_(test_user_ids)))
            db.session.commit()


# ---------------------------------------------------------------------------
# Authorization & Access Control
# ---------------------------------------------------------------------------

def test_unauthenticated_request_rejected(app):
    client = app.test_client()
    response = client.get("/api/v1/admin/users")
    assert response.status_code == 401
    assert response.json["error"]["code"] == "authentication_required"


def test_requester_forbidden_from_admin_endpoints(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["requester"].email)

    endpoints = [
        ("GET", "/api/v1/admin/users"),
        ("POST", "/api/v1/admin/users"),
        ("GET", f"/api/v1/admin/users/{admin_api_users['requester'].id}"),
        ("PATCH", f"/api/v1/admin/users/{admin_api_users['requester'].id}"),
        ("GET", "/api/v1/admin/roles"),
        ("PUT", f"/api/v1/admin/users/{admin_api_users['requester'].id}/roles/agent"),
        ("DELETE", f"/api/v1/admin/users/{admin_api_users['requester'].id}/roles/requester"),
        ("GET", "/api/v1/admin/audit"),
    ]

    for method, url in endpoints:
        resp = client.open(url, method=method, json={}, headers={"X-CSRFToken": csrf})
        assert resp.status_code == 403, f"{method} {url} should return 403, got {resp.status_code}"
        assert resp.json["error"]["code"] == "permission_denied"


def test_agent_forbidden_from_admin_endpoints(app, admin_api_users):
    client = app.test_client()
    login(client, admin_api_users["agent"].email)

    resp = client.get("/api/v1/admin/users")
    assert resp.status_code == 403
    assert resp.json["error"]["code"] == "permission_denied"

    resp = client.get("/api/v1/admin/roles")
    assert resp.status_code == 403

    resp = client.get("/api/v1/admin/audit")
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# User Listing
# ---------------------------------------------------------------------------

def test_admin_can_list_users_with_pagination(app, admin_api_users):
    client = app.test_client()
    login(client, admin_api_users["admin"].email)

    response = client.get("/api/v1/admin/users?page=1&per_page=10")
    assert response.status_code == 200
    data = response.json["data"]
    assert "items" in data
    assert "pagination" in data
    assert data["pagination"]["page"] == 1
    assert data["pagination"]["per_page"] == 10
    assert data["pagination"]["total"] >= 4

    user_ids = [u["id"] for u in data["items"]]
    assert str(admin_api_users["admin"].id) in user_ids


def test_admin_can_filter_users_by_active_status(app, admin_api_users):
    client = app.test_client()
    login(client, admin_api_users["admin"].email)

    response = client.get("/api/v1/admin/users?is_active=true")
    assert response.status_code == 200
    for u in response.json["data"]["items"]:
        assert u["is_active"] is True

    response = client.get("/api/v1/admin/users?is_active=false")
    assert response.status_code == 200
    for u in response.json["data"]["items"]:
        assert u["is_active"] is False


def test_list_users_rejects_invalid_query_parameters(app, admin_api_users):
    client = app.test_client()
    login(client, admin_api_users["admin"].email)

    resp = client.get("/api/v1/admin/users?unknown_param=true")
    assert resp.status_code == 400

    resp = client.get("/api/v1/admin/users?page=0")
    assert resp.status_code == 400

    resp = client.get("/api/v1/admin/users?per_page=101")
    assert resp.status_code == 400

    resp = client.get("/api/v1/admin/users?is_active=not_a_bool")
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# User Creation
# ---------------------------------------------------------------------------

def test_admin_can_create_user_with_setup_token(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["admin"].email)

    new_email = f"new-user-{uuid4().hex}@example.test"
    response = client.post(
        "/api/v1/admin/users",
        json={
            "email": new_email,
            "display_name": "New Test Employee",
            "initial_role": "requester",
        },
        headers={"X-CSRFToken": csrf},
    )
    assert response.status_code == 201
    assert "Location" in response.headers
    data = response.json["data"]
    assert "user" in data
    assert "setup_token" in data
    assert data["user"]["email"] == new_email.lower()
    assert data["user"]["display_name"] == "New Test Employee"
    assert data["user"]["roles"] == ["requester"]
    assert isinstance(data["setup_token"], str)
    assert len(data["setup_token"]) > 20


def test_create_user_requires_csrf(app, admin_api_users):
    client = app.test_client()
    login(client, admin_api_users["admin"].email)

    response = client.post(
        "/api/v1/admin/users",
        json={
            "email": f"nocsrf-{uuid4().hex}@example.test",
            "display_name": "No CSRF",
            "initial_role": "requester",
        },
    )
    assert response.status_code == 400
    assert response.json["error"]["code"] == "csrf_failed"


def test_create_user_rejects_duplicate_email(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["admin"].email)

    response = client.post(
        "/api/v1/admin/users",
        json={
            "email": admin_api_users["requester"].email,
            "display_name": "Duplicate Requester",
            "initial_role": "requester",
        },
        headers={"X-CSRFToken": csrf},
    )
    assert response.status_code == 409
    assert response.json["error"]["code"] == "duplicate_email"


def test_create_user_rejects_invalid_roles(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["admin"].email)

    # Initial role cannot be administrator (only requester or agent)
    response = client.post(
        "/api/v1/admin/users",
        json={
            "email": f"badrole-{uuid4().hex}@example.test",
            "display_name": "Bad Role",
            "initial_role": "administrator",
        },
        headers={"X-CSRFToken": csrf},
    )
    assert response.status_code == 400
    assert response.json["error"]["code"] == "invalid_request"


# ---------------------------------------------------------------------------
# User Detail & Activation / Deactivation
# ---------------------------------------------------------------------------

def test_admin_can_get_user_detail(app, admin_api_users):
    client = app.test_client()
    login(client, admin_api_users["admin"].email)

    target_id = admin_api_users["agent"].id
    response = client.get(f"/api/v1/admin/users/{target_id}")
    assert response.status_code == 200
    user = response.json["data"]["user"]
    assert user["id"] == str(target_id)
    assert user["email"] == admin_api_users["agent"].email
    assert "agent" in user["roles"]


def test_get_nonexistent_user_returns_404(app, admin_api_users):
    client = app.test_client()
    login(client, admin_api_users["admin"].email)

    random_id = uuid4()
    response = client.get(f"/api/v1/admin/users/{random_id}")
    assert response.status_code == 404
    assert response.json["error"]["code"] == "resource_not_found"


def test_admin_can_deactivate_and_reactivate_user(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["admin"].email)

    target_id = admin_api_users["requester"].id

    # Deactivate
    resp = client.patch(
        f"/api/v1/admin/users/{target_id}",
        json={"is_active": False},
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 200
    assert resp.json["data"]["user"]["is_active"] is False

    # Reactivate
    resp = client.patch(
        f"/api/v1/admin/users/{target_id}",
        json={"is_active": True},
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 200
    assert resp.json["data"]["user"]["is_active"] is True


# ---------------------------------------------------------------------------
# Role Management
# ---------------------------------------------------------------------------

def test_admin_can_list_roles(app, admin_api_users):
    client = app.test_client()
    login(client, admin_api_users["admin"].email)

    response = client.get("/api/v1/admin/roles")
    assert response.status_code == 200
    role_names = [r["name"] for r in response.json["data"]["roles"]]
    assert "administrator" in role_names
    assert "agent" in role_names
    assert "requester" in role_names


def test_admin_can_assign_and_remove_role(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["admin"].email)

    target_id = admin_api_users["requester"].id

    # Assign agent role
    resp = client.put(
        f"/api/v1/admin/users/{target_id}/roles/agent",
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 200
    roles = resp.json["data"]["user"]["roles"]
    assert "agent" in roles
    assert "requester" in roles

    # Remove agent role
    resp = client.delete(
        f"/api/v1/admin/users/{target_id}/roles/agent",
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 200
    roles = resp.json["data"]["user"]["roles"]
    assert "agent" not in roles
    assert "requester" in roles


def test_cannot_remove_last_role_from_user(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["admin"].email)

    target_id = admin_api_users["requester"].id
    # Requester currently has only 'requester' role
    resp = client.delete(
        f"/api/v1/admin/users/{target_id}/roles/requester",
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 409
    assert resp.json["error"]["code"] == "role_conflict"


def test_cannot_remove_last_active_administrator(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["admin"].email)

    admin_two_id = admin_api_users["admin_two"].id
    # First demote admin_two
    resp = client.put(
        f"/api/v1/admin/users/{admin_two_id}/roles/requester",
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 200

    resp = client.delete(
        f"/api/v1/admin/users/{admin_two_id}/roles/administrator",
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 200

    # Now admin is the only active administrator in the system
    # Trying to remove admin role from self should fail with 409
    admin_id = admin_api_users["admin"].id
    resp = client.put(
        f"/api/v1/admin/users/{admin_id}/roles/requester",
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 200

    resp = client.delete(
        f"/api/v1/admin/users/{admin_id}/roles/administrator",
        headers={"X-CSRFToken": csrf},
    )
    assert resp.status_code == 409
    assert resp.json["error"]["code"] == "admin_conflict"


# ---------------------------------------------------------------------------
# Audit Logs
# ---------------------------------------------------------------------------

def test_admin_can_view_audit_logs(app, admin_api_users):
    client = app.test_client()
    csrf = login(client, admin_api_users["admin"].email)

    # Perform an audited action (create a user)
    new_email = f"audit-test-{uuid4().hex}@example.test"
    create_resp = client.post(
        "/api/v1/admin/users",
        json={
            "email": new_email,
            "display_name": "Audit Test",
            "initial_role": "requester",
        },
        headers={"X-CSRFToken": csrf},
    )
    assert create_resp.status_code == 201

    # Read audit logs
    audit_resp = client.get("/api/v1/admin/audit?page=1&per_page=20")
    assert audit_resp.status_code == 200
    data = audit_resp.json["data"]
    assert "items" in data
    assert len(data["items"]) > 0

    event_types = [item["event_type"] for item in data["items"]]
    assert "user_created" in event_types
