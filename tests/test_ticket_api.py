"""Isolated-PostgreSQL integration tests for the ticket REST API."""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from uuid import uuid4

import pytest
from flask.testing import FlaskClient
from sqlalchemy import delete, select
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import (
    Ticket,
    TicketActivity,
    TicketComment,
    Role,
    User,
    UserRole,
)
from app.security.passwords import hash_password


PASSWORD = "Valid-CloudDesk-API-Password-123!"


@dataclass(frozen=True)
class APIAccount:
    id: object
    email: str


@pytest.fixture()
def ticket_api_users(app) -> Iterator[dict[str, TestAccount]]:
    """Create distinct role accounts in the isolated PostgreSQL test database."""
    created: dict[str, APIAccount] = {}
    role_names = {
        "requester": ("requester",),
        "requester_two": ("requester",),
        "agent": ("agent",),
        "administrator": ("administrator",),
        "multi": ("requester", "agent"),
        "inactive_agent": ("agent",),
    }
    with app.app_context():
        with db.session.begin():
            roles = {role.name: role for role in db.session.scalars(select(Role)).all()}
            for label, names in role_names.items():
                user = User(
                    email=f"ticket-api-{label}-{uuid4().hex}@example.test",
                    display_name=f"Ticket API {label}",
                    password_hash=hash_password(PASSWORD),
                    is_active=label != "inactive_agent",
                )
                db.session.add(user)
                db.session.flush()
                for name in names:
                    db.session.add(UserRole(user_id=user.id, role_id=roles[name].id))
                created[label] = APIAccount(user.id, user.email)
        db.session.commit()

    yield created

    ids = [account.id for account in created.values()]
    with app.app_context():
        db.session.rollback()
        ticket_ids = select(Ticket.id).where(
            (Ticket.requester_id.in_(ids)) | (Ticket.assignee_id.in_(ids))
        )
        ids_of_tickets = db.session.scalars(ticket_ids).all()
        if ids_of_tickets:
            db.session.execute(
                delete(TicketActivity).where(
                    TicketActivity.ticket_id.in_(ids_of_tickets)
                )
            )
            db.session.execute(
                delete(TicketComment).where(
                    TicketComment.ticket_id.in_(ids_of_tickets)
                )
            )
            db.session.execute(
                delete(Ticket).where(Ticket.id.in_(ids_of_tickets))
            )
        db.session.execute(
            delete(TicketComment).where(TicketComment.author_id.in_(ids))
        )
        db.session.execute(
            delete(TicketActivity).where(TicketActivity.actor_user_id.in_(ids))
        )
        db.session.execute(
            delete(UserRole).where(
                (UserRole.user_id.in_(ids))
                | (UserRole.assigned_by_user_id.in_(ids))
            )
        )
        db.session.execute(delete(User).where(User.id.in_(ids)))
        db.session.commit()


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


def create_ticket(client: FlaskClient, csrf: str, *, title: str = "API ticket") -> dict:
    response = client.post(
        "/api/v1/tickets",
        json={
            "title": title,
            "description": "Ticket description",
            "category": "Software",
        },
        headers={"X-CSRFToken": csrf},
    )
    assert response.status_code == 201, response.get_data(as_text=True)
    return response.json["data"]["ticket"]


def test_protected_endpoints_require_authentication_and_json_mutations_require_csrf(
    app, ticket_api_users
):
    anonymous = app.test_client()
    assert anonymous.get("/api/v1/tickets").status_code == 401
    assert anonymous.get(f"/api/v1/tickets/{uuid4()}").status_code == 401

    # A valid anonymous CSRF token allows the request to reach authentication.
    token = csrf_token(anonymous)
    no_session = anonymous.post(
        "/api/v1/tickets",
        json={"title": "x", "description": "y", "category": "Other"},
        headers={"X-CSRFToken": token},
    )
    assert no_session.status_code == 401

    client = app.test_client()
    csrf = login(client, ticket_api_users["requester"].email)
    ticket = create_ticket(client, csrf)
    missing = client.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "A comment"},
    )
    invalid = client.patch(
        f"/api/v1/tickets/{ticket['id']}/priority",
        json={"priority": "high"},
        headers={"X-CSRFToken": "invalid"},
    )
    assert missing.status_code == invalid.status_code == 400
    assert missing.json["error"]["code"] == invalid.json["error"]["code"] == "csrf_failed"


def test_create_ticket_dto_and_protected_fields(app, ticket_api_users):
    client = app.test_client()
    csrf = login(client, ticket_api_users["requester"].email)
    ticket = create_ticket(client, csrf, title="New laptop")
    assert ticket["ticket_number"].startswith("CD-")
    assert ticket["requester_id"] == str(ticket_api_users["requester"].id)
    assert ticket["status"] == "open"
    assert set(ticket) == {
        "id", "ticket_number", "requester_id", "assignee_id", "title",
        "description", "category", "priority", "status", "created_at",
        "updated_at", "resolved_at", "closed_at",
    }
    assert "password_hash" not in ticket and "roles" not in ticket

    forbidden_fields = (
        {"title": "x", "description": "y", "category": "Other", "requester_id": str(ticket_api_users["agent"].id)},
        {"title": "x", "description": "y", "category": "Other", "actor_id": str(ticket_api_users["agent"].id)},
        {"title": "x", "description": "y", "category": "Other", "ticket_number": "CD-999999"},
    )
    for payload in forbidden_fields:
        response = client.post(
            "/api/v1/tickets", json=payload, headers={"X-CSRFToken": csrf}
        )
        assert response.status_code == 400
        assert "requester_id" not in response.get_data(as_text=True)


@pytest.mark.parametrize("raw,content_type", [
    ("{broken", "application/json"),
    ("[]", "application/json"),
    ('{"title":"x"}', "application/json"),
    ("title=x", "application/x-www-form-urlencoded"),
])
def test_malformed_json_and_content_types_are_rejected(
    app, ticket_api_users, raw, content_type
):
    client = app.test_client()
    csrf = login(client, ticket_api_users["requester"].email)
    response = client.post(
        "/api/v1/tickets",
        data=raw,
        headers={"Content-Type": content_type, "X-CSRFToken": csrf},
    )
    assert response.status_code == 400
    assert response.json["error"]["code"] == "invalid_request"
    assert "Traceback" not in response.get_data(as_text=True)


def test_request_body_limit_is_enforced(app, ticket_api_users):
    client = app.test_client()
    csrf = login(client, ticket_api_users["requester"].email)
    response = client.post(
        "/api/v1/tickets",
        json={"title": "Too large", "description": "x" * (1024 * 1024), "category": "Other"},
        headers={"X-CSRFToken": csrf},
    )
    assert response.status_code == 413
    assert response.json["error"]["code"] == "request_too_large"


def test_ticket_creation_validates_category_and_lengths(app, ticket_api_users):
    client = app.test_client()
    csrf = login(client, ticket_api_users["requester"].email)
    for payload in (
        {"title": "x", "description": "y", "category": "Unknown"},
        {"title": "x" * 151, "description": "y", "category": "Other"},
        {"title": "x", "description": "y" * 10001, "category": "Other"},
        {"title": " ", "description": "y", "category": "Other"},
    ):
        response = client.post(
            "/api/v1/tickets", json=payload, headers={"X-CSRFToken": csrf}
        )
        assert response.status_code == 400


def test_requester_lists_only_own_tickets_and_foreign_ids_are_concealed(
    app, ticket_api_users
):
    requester = app.test_client()
    requester_csrf = login(requester, ticket_api_users["requester"].email)
    own = create_ticket(requester, requester_csrf)

    other_requester = app.test_client()
    other_csrf = login(other_requester, ticket_api_users["requester_two"].email)
    foreign = create_ticket(other_requester, other_csrf)

    listing = requester.get("/api/v1/tickets")
    assert listing.status_code == 200
    assert {row["id"] for row in listing.json["data"]["items"]} == {own["id"]}

    inaccessible = requester.get(f"/api/v1/tickets/{foreign['id']}")
    nonexistent = requester.get(f"/api/v1/tickets/{uuid4()}")
    assert inaccessible.status_code == nonexistent.status_code == 404
    assert inaccessible.json == nonexistent.json
    assert inaccessible.json["error"]["code"] == "resource_not_found"


def test_agents_and_administrators_get_queue_and_forged_cookie_roles_do_not_grant_access(
    app, ticket_api_users
):
    requester = app.test_client()
    requester_csrf = login(requester, ticket_api_users["requester"].email)
    first = create_ticket(requester, requester_csrf)
    second_requester = app.test_client()
    second_csrf = login(second_requester, ticket_api_users["requester_two"].email)
    second = create_ticket(second_requester, second_csrf)

    agent = app.test_client()
    login(agent, ticket_api_users["agent"].email)
    response = agent.get("/api/v1/tickets")
    assert response.status_code == 200
    assert {row["id"] for row in response.json["data"]["items"]} >= {
        first["id"], second["id"]
    }

    administrator = app.test_client()
    login(administrator, ticket_api_users["administrator"].email)
    admin_response = administrator.get("/api/v1/tickets")
    assert {row["id"] for row in admin_response.json["data"]["items"]} >= {
        first["id"], second["id"]
    }

    multi = app.test_client()
    multi_csrf = login(multi, ticket_api_users["multi"].email)
    multi_queue = multi.get("/api/v1/tickets")
    assert {row["id"] for row in multi_queue.json["data"]["items"]} >= {
        first["id"], second["id"]
    }
    own_multi = create_ticket(multi, multi_csrf, title="Multi-role ticket")
    assert own_multi["requester_id"] == str(ticket_api_users["multi"].id)

    with requester.session_transaction() as cookie_session:
        cookie_session["roles"] = ["administrator"]
    forged_view = requester.get("/api/v1/tickets")
    assert forged_view.status_code == 200
    assert {row["id"] for row in forged_view.json["data"]["items"]} == {first["id"]}


def test_support_queue_can_filter_by_requester_id(app, ticket_api_users):
    requester = app.test_client()
    requester_csrf = login(requester, ticket_api_users["requester"].email)
    req_ticket = create_ticket(requester, requester_csrf, title="Requester issue")

    other = app.test_client()
    other_csrf = login(other, ticket_api_users["requester_two"].email)
    other_ticket = create_ticket(other, other_csrf, title="Other issue")

    agent = app.test_client()
    login(agent, ticket_api_users["agent"].email)

    resp = agent.get(f"/api/v1/tickets?requester_id={ticket_api_users['requester'].id}")
    assert resp.status_code == 200
    items = resp.json["data"]["items"]
    assert req_ticket["id"] in {row["id"] for row in items}
    assert other_ticket["id"] not in {row["id"] for row in items}
    assert all(row["requester_id"] == str(ticket_api_users["requester"].id) for row in items)

    resp2 = agent.get(f"/api/v1/tickets?requester_id={ticket_api_users['requester_two'].id}")
    assert resp2.status_code == 200
    items2 = resp2.json["data"]["items"]
    assert other_ticket["id"] in {row["id"] for row in items2}
    assert req_ticket["id"] not in {row["id"] for row in items2}
    assert all(row["requester_id"] == str(ticket_api_users["requester_two"].id) for row in items2)

    resp_empty = agent.get(f"/api/v1/tickets?requester_id={uuid4()}")
    assert resp_empty.status_code == 200
    assert resp_empty.json["data"]["items"] == []
    assert resp_empty.json["data"]["pagination"]["total"] == 0

    resp_bad = agent.get("/api/v1/tickets?requester_id=not-a-uuid")
    assert resp_bad.status_code == 400
    assert resp_bad.json["error"]["code"] == "invalid_request"


def test_user_without_ticket_permission_is_forbidden(app, ticket_api_users):
    with app.app_context():
        user = User(
            email=f"ticket-api-no-role-{uuid4().hex}@example.test",
            display_name="No role",
            password_hash=hash_password(PASSWORD),
        )
        db.session.add(user)
        db.session.commit()
        user_id, user_email = user.id, user.email
    try:
        client = app.test_client()
        login(client, user_email)
        response = client.get("/api/v1/tickets")
        assert response.status_code == 403
        assert response.json["error"]["code"] == "permission_denied"
    finally:
        with app.app_context():
            db.session.rollback()
            db.session.execute(delete(User).where(User.id == user_id))
            db.session.commit()


def test_assignment_eligibility_unassignment_and_permissions(app, ticket_api_users):
    requester = app.test_client()
    requester_csrf = login(requester, ticket_api_users["requester"].email)
    ticket = create_ticket(requester, requester_csrf)

    denied = requester.post(
        f"/api/v1/tickets/{ticket['id']}/assign",
        json={"assignee_id": str(ticket_api_users["agent"].id)},
        headers={"X-CSRFToken": requester_csrf},
    )
    assert denied.status_code == 403

    admin = app.test_client()
    admin_csrf = login(admin, ticket_api_users["administrator"].email)
    assigned = admin.post(
        f"/api/v1/tickets/{ticket['id']}/assign",
        json={"assignee_id": str(ticket_api_users["agent"].id)},
        headers={"X-CSRFToken": admin_csrf},
    )
    assert assigned.status_code == 200
    assert assigned.json["data"]["ticket"]["assignee_id"] == str(ticket_api_users["agent"].id)

    ineligible = admin.post(
        f"/api/v1/tickets/{ticket['id']}/assign",
        json={"assignee_id": str(ticket_api_users["requester"].id)},
        headers={"X-CSRFToken": admin_csrf},
    )
    inactive = admin.post(
        f"/api/v1/tickets/{ticket['id']}/assign",
        json={"assignee_id": str(ticket_api_users["inactive_agent"].id)},
        headers={"X-CSRFToken": admin_csrf},
    )
    assert ineligible.status_code == inactive.status_code == 400
    unassigned = admin.post(
        f"/api/v1/tickets/{ticket['id']}/assign",
        json={"assignee_id": None},
        headers={"X-CSRFToken": admin_csrf},
    )
    assert unassigned.status_code == 200
    assert unassigned.json["data"]["ticket"]["assignee_id"] is None


def test_priority_and_status_dispatch_use_dedicated_permissions_and_services(
    app, ticket_api_users
):
    requester = app.test_client()
    requester_csrf = login(requester, ticket_api_users["requester"].email)
    ticket = create_ticket(requester, requester_csrf)

    agent = app.test_client()
    agent_csrf = login(agent, ticket_api_users["agent"].email)
    priority = agent.patch(
        f"/api/v1/tickets/{ticket['id']}/priority",
        json={"priority": "urgent"},
        headers={"X-CSRFToken": agent_csrf},
    )
    assert priority.status_code == 200
    assert priority.json["data"]["ticket"]["priority"] == "urgent"

    for target in ("in_progress", "waiting_for_requester", "in_progress"):
        changed = agent.patch(
            f"/api/v1/tickets/{ticket['id']}/status",
            json={"status": target},
            headers={"X-CSRFToken": agent_csrf},
        )
        assert changed.status_code == 200
        assert changed.json["data"]["ticket"]["status"] == target

    resolved = agent.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "resolved"},
        headers={"X-CSRFToken": agent_csrf},
    )
    assert resolved.status_code == 200
    resolved_at = resolved.json["data"]["ticket"]["resolved_at"]
    assert resolved_at is not None

    closed_by_agent = agent.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "closed"},
        headers={"X-CSRFToken": agent_csrf},
    )
    assert closed_by_agent.status_code == 403

    closed = requester.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "closed"},
        headers={"X-CSRFToken": requester_csrf},
    )
    assert closed.status_code == 200
    assert closed.json["data"]["ticket"]["resolved_at"] == resolved_at
    assert closed.json["data"]["ticket"]["closed_at"] is not None

    reopened_closed = requester.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "open"},
        headers={"X-CSRFToken": requester_csrf},
    )
    assert reopened_closed.status_code == 409


def test_requester_reopens_resolved_ticket_and_closed_ticket_is_read_only(
    app, ticket_api_users
):
    requester = app.test_client()
    requester_csrf = login(requester, ticket_api_users["requester"].email)
    ticket = create_ticket(requester, requester_csrf)
    agent = app.test_client()
    agent_csrf = login(agent, ticket_api_users["agent"].email)
    agent.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "in_progress"},
        headers={"X-CSRFToken": agent_csrf},
    )
    agent.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "resolved"},
        headers={"X-CSRFToken": agent_csrf},
    )
    reopened = requester.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "open"},
        headers={"X-CSRFToken": requester_csrf},
    )
    assert reopened.status_code == 200
    assert reopened.json["data"]["ticket"]["resolved_at"] is None
    assert reopened.json["data"]["ticket"]["closed_at"] is None

    agent.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "in_progress"},
        headers={"X-CSRFToken": agent_csrf},
    )
    agent.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "resolved"},
        headers={"X-CSRFToken": agent_csrf},
    )
    requester.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "closed"},
        headers={"X-CSRFToken": requester_csrf},
    )
    comment = requester.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "This must not be added after closure."},
        headers={"X-CSRFToken": requester_csrf},
    )
    update = agent.patch(
        f"/api/v1/tickets/{ticket['id']}/priority",
        json={"priority": "high"},
        headers={"X-CSRFToken": agent_csrf},
    )
    assert comment.status_code == update.status_code == 409


def test_comments_activity_pagination_and_explicit_dtos(app, ticket_api_users):
    requester = app.test_client()
    csrf = login(requester, ticket_api_users["requester"].email)
    ticket = create_ticket(requester, csrf)
    added = requester.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "Please review this."},
        headers={"X-CSRFToken": csrf},
    )
    assert added.status_code == 201
    comment = added.json["data"]["comment"]
    assert set(comment) == {
        "id", "ticket_id", "author_id", "author_display_name", "body", "created_at"
    }
    assert "password_hash" not in comment

    comments = requester.get(f"/api/v1/tickets/{ticket['id']}/comments?per_page=1")
    activity = requester.get(f"/api/v1/tickets/{ticket['id']}/activity")
    assert comments.status_code == activity.status_code == 200
    assert comments.json["data"]["pagination"]["per_page"] == 1
    events = activity.json["data"]["items"]
    assert events[0]["event_type"] == "created"
    comment_event = next(event for event in events if event["event_type"] == "comment_added")
    assert "body" not in (comment_event.get("new_value") or {})
    assert "Please review this." not in activity.get_data(as_text=True)


def test_comments_and_activity_conceal_foreign_requester_ticket(app, ticket_api_users):
    owner = app.test_client()
    owner_csrf = login(owner, ticket_api_users["requester_two"].email)
    foreign = create_ticket(owner, owner_csrf)
    requester = app.test_client()
    login(requester, ticket_api_users["requester"].email)

    for suffix in ("comments", "activity"):
        denied = requester.get(f"/api/v1/tickets/{foreign['id']}/{suffix}")
        missing = requester.get(f"/api/v1/tickets/{uuid4()}/{suffix}")
        assert denied.status_code == missing.status_code == 404
        assert denied.json == missing.json


def test_invalid_ids_filters_pagination_and_unknown_query_params(app, ticket_api_users):
    client = app.test_client()
    csrf = login(client, ticket_api_users["requester"].email)
    malformed_id = client.get("/api/v1/tickets/not-a-uuid")
    assert malformed_id.status_code == 400
    assert malformed_id.json["error"]["code"] == "invalid_request"

    ticket = create_ticket(client, csrf)
    for url in (
        "/api/v1/tickets?page=0",
        "/api/v1/tickets?page=1001",
        "/api/v1/tickets?page=9999999999",
        "/api/v1/tickets?per_page=101",
        "/api/v1/tickets?page=1&page=2",
        "/api/v1/tickets?requester_id=" + str(ticket_api_users["requester"].id),
        "/api/v1/tickets?status=unknown",
        "/api/v1/tickets?unexpected=x",
        f"/api/v1/tickets/{ticket['id']}/comments?limit=1",
        f"/api/v1/tickets/{ticket['id']}/activity?per_page=0",
    ):
        response = client.get(url)
        assert response.status_code == 400, url
        assert response.json["error"]["code"] == "invalid_request"


def test_pagination_page_limit_applies_to_tickets_comments_and_activity(
    app, ticket_api_users
):
    client = app.test_client()
    csrf = login(client, ticket_api_users["requester"].email)
    ticket = create_ticket(client, csrf)

    valid_urls = (
        "/api/v1/tickets?page=1000",
        f"/api/v1/tickets/{ticket['id']}/comments?page=1000",
        f"/api/v1/tickets/{ticket['id']}/activity?page=1000",
    )
    for url in valid_urls:
        response = client.get(url)
        assert response.status_code == 200, url
        assert response.json["data"]["pagination"]["page"] == 1000

    invalid_urls = (
        "/api/v1/tickets?page=1001",
        f"/api/v1/tickets/{ticket['id']}/comments?page=1001",
        f"/api/v1/tickets/{ticket['id']}/activity?page=1001",
        "/api/v1/tickets?page=999999999999999999999999",
        f"/api/v1/tickets/{ticket['id']}/comments?page=999999999999999999999999",
        f"/api/v1/tickets/{ticket['id']}/activity?page=999999999999999999999999",
    )
    for url in invalid_urls:
        response = client.get(url)
        assert response.status_code == 400, url
        assert response.json["error"]["code"] == "invalid_request"


def test_malformed_mutation_fields_and_ineligible_values(app, ticket_api_users):
    client = app.test_client()
    csrf = login(client, ticket_api_users["requester"].email)
    ticket = create_ticket(client, csrf)
    for payload in (
        {"priority": "invalid"},
        {"priority": "high", "actor_id": str(ticket_api_users["agent"].id)},
    ):
        response = client.patch(
            f"/api/v1/tickets/{ticket['id']}/priority",
            json=payload,
            headers={"X-CSRFToken": csrf},
        )
        assert response.status_code == 400
    invalid_status = client.patch(
        f"/api/v1/tickets/{ticket['id']}/status",
        json={"status": "unknown"},
        headers={"X-CSRFToken": csrf},
    )
    assert invalid_status.status_code == 400
    empty_comment = client.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": " "},
        headers={"X-CSRFToken": csrf},
    )
    assert empty_comment.status_code == 400


def test_database_and_unexpected_failures_are_safe(app, ticket_api_users, monkeypatch):
    from app.api import tickets as ticket_api

    client = app.test_client()
    login(client, ticket_api_users["agent"].email)

    def fail_roles():
        raise SQLAlchemyError("database-secret-detail")
    monkeypatch.setattr(ticket_api, "current_user_roles", fail_roles)
    response = client.get("/api/v1/tickets")
    assert response.status_code == 503
    assert "database-secret-detail" not in response.get_data(as_text=True)

    monkeypatch.undo()

    def unexpected(_ticket_id):
        raise RuntimeError("internal-stack-detail")
    monkeypatch.setattr(ticket_api.tickets, "get_ticket", unexpected)
    response = client.get(f"/api/v1/tickets/{uuid4()}")
    assert response.status_code == 500
    assert "internal-stack-detail" not in response.get_data(as_text=True)
    assert "Traceback" not in response.get_data(as_text=True)
