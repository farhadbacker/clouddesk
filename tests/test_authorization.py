"""Tests for the shared CloudDesk authorization foundation."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from flask import g, jsonify, session
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import Role, User, UserRole
from app.security import authorization
from app.security.authorization import (
    ROLE_PERMISSIONS,
    has_permission,
    permission_required,
    require_permission,
    roles_required,
)
from app.security.sessions import (
    SESSION_ISSUED_AT_CLAIM,
    SESSION_VERSION_CLAIM,
    USER_ID_CLAIM,
)


EXPECTED_PERMISSIONS = {
    "requester": {
        "profile.read",
        "ticket.create",
        "ticket.read_own",
        "ticket.comment_own",
        "ticket.close_own",
        "ticket.reopen_own",
    },
    "agent": {
        "profile.read",
        "ticket.read_own",
        "ticket.read_any",
        "ticket.assign",
        "ticket.change_priority",
        "ticket.change_status",
        "ticket.resolve",
        "ticket.comment_support",
    },
    "administrator": {
        "profile.read",
        "ticket.read_own",
        "ticket.read_any",
        "ticket.assign",
        "ticket.change_priority",
        "ticket.change_status",
        "ticket.resolve",
        "ticket.comment_support",
        "user.manage",
        "role.manage",
        "audit.read",
    },
}


@pytest.fixture()
def authz_user(app):
    email = f"authz-test-{uuid4()}@example.test"
    with app.app_context():
        user = User(
            email=email,
            display_name="Authorization Test",
            password_hash="test-hash",
            is_active=True,
            session_version=1,
        )
        db.session.add(user)
        db.session.commit()
        user_id = user.id
    yield user_id
    with app.app_context():
        db.session.rollback()
        user_id_query = select(User.id).where(User.email == email)
        db.session.execute(delete(UserRole).where(UserRole.user_id.in_(user_id_query)))
        db.session.execute(delete(User).where(User.email == email))
        db.session.commit()


def _assign_role(user_id, role_name: str) -> None:
    role = db.session.scalar(select(Role).where(Role.name == role_name))
    assert role is not None
    if db.session.get(UserRole, (user_id, role.id)) is None:
        db.session.add(UserRole(user_id=user_id, role_id=role.id))
        db.session.commit()


def _set_identity(client, user_id) -> None:
    with client.session_transaction() as stored:
        stored[USER_ID_CLAIM] = str(user_id)
        stored[SESSION_VERSION_CLAIM] = 1
        stored[SESSION_ISSUED_AT_CLAIM] = datetime.now(UTC).isoformat(timespec="microseconds")
        stored.permanent = True


def _register_probe_routes(app) -> None:
    app.add_url_rule(
        "/api/test/assign",
        endpoint="test_permission_assign",
        view_func=permission_required("ticket.assign")(
            lambda: (jsonify(status="ok"), 200)
        ),
        methods=["GET"],
    )
    app.add_url_rule(
        "/api/test/admin",
        endpoint="test_permission_admin",
        view_func=permission_required("user.manage")(
            lambda: (jsonify(status="ok"), 200)
        ),
        methods=["GET"],
    )
    app.add_url_rule(
        "/api/test/admin-role",
        endpoint="test_role_admin",
        view_func=roles_required("administrator")(
            lambda: (jsonify(status="ok"), 200)
        ),
        methods=["GET"],
    )

    def service_probe():
        require_permission("audit.read")
        return jsonify(status="ok"), 200

    app.add_url_rule(
        "/api/test/service",
        endpoint="test_service_permission",
        view_func=service_probe,
        methods=["GET"],
    )


def test_permission_map_matches_approved_policy() -> None:
    assert {role: set(permissions) for role, permissions in ROLE_PERMISSIONS.items()} == EXPECTED_PERMISSIONS
    for role, permissions in EXPECTED_PERMISSIONS.items():
        for permission in permissions:
            assert has_permission({role}, permission)
    for role, permissions in EXPECTED_PERMISSIONS.items():
        for permission in set().union(*EXPECTED_PERMISSIONS.values()) - permissions:
            assert not has_permission({role}, permission)


def test_administrator_inherits_agent_but_not_requester_only_permissions() -> None:
    for permission in EXPECTED_PERMISSIONS["agent"]:
        assert has_permission({"administrator"}, permission)
    for permission in (
        "ticket.create",
        "ticket.comment_own",
        "ticket.close_own",
        "ticket.reopen_own",
    ):
        assert not has_permission({"administrator"}, permission)


def test_multiple_roles_receive_union_and_unknown_values_are_denied() -> None:
    assert has_permission({"requester", "agent"}, "ticket.create")
    assert has_permission({"requester", "agent"}, "ticket.resolve")
    assert not has_permission({"unknown"}, "ticket.resolve")
    assert not has_permission({"administrator"}, "ticket.not_a_permission")
    assert not has_permission({"unknown", "requester"}, "ticket.resolve")
    assert not has_permission(None, "ticket.resolve")


def test_permission_decorator_returns_401_without_identity(app) -> None:
    _register_probe_routes(app)
    response = app.test_client().get("/api/test/assign")
    assert response.status_code == 401
    assert response.json == {
        "error": {
            "code": "authentication_required",
            "message": "Authentication is required.",
        }
    }


def test_permission_and_role_decorators_deny_insufficient_role(app, authz_user) -> None:
    _register_probe_routes(app)
    with app.app_context():
        _assign_role(authz_user, "requester")
    client = app.test_client()
    _set_identity(client, authz_user)

    permission_denied = client.get("/api/test/assign")
    role_denied = client.get("/api/test/admin-role")
    assert permission_denied.status_code == role_denied.status_code == 403
    assert permission_denied.json["error"]["code"] == "permission_denied"
    assert role_denied.json["error"]["code"] == "permission_denied"


def test_authorized_agent_and_administrator_routes(app, authz_user) -> None:
    _register_probe_routes(app)
    with app.app_context():
        _assign_role(authz_user, "agent")
    client = app.test_client()
    _set_identity(client, authz_user)
    assert client.get("/api/test/assign").status_code == 200
    assert client.get("/api/test/admin").status_code == 403

    with app.app_context():
        _assign_role(authz_user, "administrator")
    assert client.get("/api/test/admin").status_code == 200
    assert client.get("/api/test/admin-role").status_code == 200


def test_role_change_in_database_applies_to_next_request_with_same_cookie(app, authz_user) -> None:
    _register_probe_routes(app)
    client = app.test_client()
    with app.app_context():
        _assign_role(authz_user, "requester")
    _set_identity(client, authz_user)

    assert client.get("/api/test/assign").status_code == 403
    with app.app_context():
        _assign_role(authz_user, "agent")
    assert client.get("/api/test/assign").status_code == 200

    with app.app_context():
        agent = db.session.scalar(select(Role).where(Role.name == "agent"))
        assert agent is not None
        db.session.execute(
            delete(UserRole).where(
                UserRole.user_id == authz_user,
                UserRole.role_id == agent.id,
            )
        )
        db.session.commit()
    assert client.get("/api/test/assign").status_code == 403


def test_forged_cookie_role_claim_does_not_grant_permission(app, authz_user) -> None:
    _register_probe_routes(app)
    with app.app_context():
        _assign_role(authz_user, "requester")
    client = app.test_client()
    _set_identity(client, authz_user)
    with client.session_transaction() as stored:
        stored["roles"] = ["administrator"]
    response = client.get("/api/test/admin")
    assert response.status_code == 403


def test_role_database_failure_fails_closed_as_503(app, authz_user, monkeypatch) -> None:
    _register_probe_routes(app)
    with app.app_context():
        _assign_role(authz_user, "administrator")
    client = app.test_client()
    _set_identity(client, authz_user)

    def failed_role_lookup():
        raise SQLAlchemyError("private database diagnostic")

    monkeypatch.setattr(authorization, "current_user_roles", failed_role_lookup)
    response = client.get("/api/test/admin")
    assert response.status_code == 503
    assert response.json == {
        "error": {
            "code": "service_unavailable",
            "message": "The service is temporarily unavailable.",
        }
    }
    assert "private database diagnostic" not in response.get_data(as_text=True)


def test_service_level_permission_uses_same_database_backed_policy(app, authz_user) -> None:
    _register_probe_routes(app)
    with app.app_context():
        _assign_role(authz_user, "administrator")
    client = app.test_client()
    _set_identity(client, authz_user)
    assert client.get("/api/test/service").status_code == 200


def test_shared_api_handler_returns_json_for_hidden_or_missing_resources(app) -> None:
    response = app.test_client().get("/api/test/absent")
    assert response.status_code == 404
    assert response.json == {
        "error": {
            "code": "resource_not_found",
            "message": "The requested resource was not found.",
        }
    }
