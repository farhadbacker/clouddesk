"""Integration tests for Support Staff HTML web views (/agent/*)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from flask.testing import FlaskClient
from sqlalchemy import delete, select

from app.extensions import db
from app.models import (
    Role,
    Ticket,
    TicketActivity,
    TicketComment,
    User,
    UserRole,
)
from app.security.passwords import hash_password

PASSWORD = "Valid-Agent-Views-Password-123!"


@dataclass(frozen=True)
class AgentViewUser:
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
def agent_view_users(app) -> Iterator[dict[str, AgentViewUser]]:
    created: dict[str, AgentViewUser] = {}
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
                    email=f"agent-view-{label}-{uuid4().hex}@example.test",
                    display_name=f"Agent View {label.title()}",
                    password_hash=hash_password(PASSWORD),
                    is_active=True,
                )
                db.session.add(u)
                db.session.flush()
                for n in names:
                    db.session.add(UserRole(user_id=u.id, role_id=roles[n].id))
                created[label] = AgentViewUser(u.id, u.email)
        db.session.commit()

    yield created

    with app.app_context():
        db.session.rollback()
        ids = [v.id for v in created.values()]
        ticket_ids = db.session.scalars(
            select(Ticket.id).where(
                (Ticket.requester_id.in_(ids)) | (Ticket.assignee_id.in_(ids))
            )
        ).all()
        if ticket_ids:
            db.session.execute(delete(TicketActivity).where(TicketActivity.ticket_id.in_(ticket_ids)))
            db.session.execute(delete(TicketComment).where(TicketComment.ticket_id.in_(ticket_ids)))
            db.session.execute(delete(Ticket).where(Ticket.id.in_(ticket_ids)))
        db.session.execute(delete(TicketComment).where(TicketComment.author_id.in_(ids)))
        db.session.execute(delete(TicketActivity).where(TicketActivity.actor_user_id.in_(ids)))
        db.session.execute(delete(UserRole).where(UserRole.user_id.in_(ids)))
        db.session.execute(delete(User).where(User.id.in_(ids)))
        db.session.commit()


def test_anonymous_redirected_from_agent_queue(app):
    client = app.test_client()
    resp = client.get("/agent/queue")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_requester_forbidden_from_agent_queue(app, agent_view_users):
    client = app.test_client()
    login(client, agent_view_users["requester"].email)

    resp = client.get("/agent/queue")
    assert resp.status_code == 403


def test_agent_can_view_support_queue(app, agent_view_users):
    client = app.test_client()
    login(client, agent_view_users["agent"].email)

    resp = client.get("/agent/queue")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "IT Support Queue" in html
    assert "Status" in html
    assert "Priority" in html
    assert "Category" in html
    assert "Assignee" in html


def test_agent_can_filter_support_queue(app, agent_view_users):
    client = app.test_client()
    login(client, agent_view_users["agent"].email)

    resp = client.get("/agent/queue?status=open&priority=high")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "IT Support Queue" in html


def test_agent_can_view_ticket_management_page(app, agent_view_users):
    requester_client = app.test_client()
    login(requester_client, agent_view_users["requester"].email)
    csrf = requester_client.get("/api/v1/auth/csrf").json["data"]["csrf_token"]

    ticket_resp = requester_client.post(
        "/api/v1/tickets",
        json={"title": "VPN Failure", "category": "Network", "description": "Cannot connect to internal VPN."},
        headers={"X-CSRFToken": csrf},
    )
    assert ticket_resp.status_code == 201
    ticket_id = ticket_resp.json["data"]["ticket"]["id"]

    agent_client = app.test_client()
    login(agent_client, agent_view_users["agent"].email)

    resp = agent_client.get(f"/agent/tickets/{ticket_id}")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "VPN Failure" in html
    assert "Triage & Management" in html
    assert "Workflow Actions" in html
    assert "Activity Audit Trail" in html

