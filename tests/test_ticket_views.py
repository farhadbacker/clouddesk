"""Integration tests for Requester HTML web views (/tickets/*)."""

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

PASSWORD = "Valid-Views-Password-123!"


@dataclass(frozen=True)
class ViewUser:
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
def view_users(app) -> Iterator[dict[str, ViewUser]]:
    created: dict[str, ViewUser] = {}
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
                    email=f"view-{label}-{uuid4().hex}@example.test",
                    display_name=f"View User {label.title()}",
                    password_hash=hash_password(PASSWORD),
                    is_active=True,
                )
                db.session.add(u)
                db.session.flush()
                for n in names:
                    db.session.add(UserRole(user_id=u.id, role_id=roles[n].id))
                created[label] = ViewUser(u.id, u.email)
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


def test_anonymous_redirected_to_login(app):
    client = app.test_client()
    resp = client.get("/tickets")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    resp = client.get("/tickets/new")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_requester_can_view_tickets_list(app, view_users):
    client = app.test_client()
    login(client, view_users["requester"].email)

    resp = client.get("/tickets")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "My Tickets" in html
    assert "Create New Ticket" in html


def test_requester_can_view_create_page(app, view_users):
    client = app.test_client()
    login(client, view_users["requester"].email)

    resp = client.get("/tickets/new")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Submit Support Request" in html
    assert "Detailed Description" in html


def test_requester_can_view_ticket_detail(app, view_users):
    client = app.test_client()
    login(client, view_users["requester"].email)

    # Create a ticket first via API
    csrf_resp = client.get("/api/v1/auth/csrf")
    csrf = csrf_resp.json["data"]["csrf_token"]
    ticket_resp = client.post(
        "/api/v1/tickets",
        json={
            "title": "Broken Keyboard",
            "category": "Hardware",
            "description": "Spacebar is sticky and unresponsive.",
        },
        headers={"X-CSRFToken": csrf},
    )
    assert ticket_resp.status_code == 201
    ticket_id = ticket_resp.json["data"]["ticket"]["id"]

    # View ticket detail page
    detail_resp = client.get(f"/tickets/{ticket_id}")
    assert detail_resp.status_code == 200
    html = detail_resp.get_data(as_text=True)
    assert "Broken Keyboard" in html
    assert "Hardware" in html
    assert "Spacebar is sticky" in html
    assert "Communication & Updates" in html


@pytest.mark.parametrize("role_key", ["agent", "admin"])
def test_staff_cannot_access_create_ticket_view(app, view_users, role_key):
    client = app.test_client()
    login(client, view_users[role_key].email)

    list_resp = client.get("/tickets")
    assert list_resp.status_code == 200
    html = list_resp.get_data(as_text=True)
    assert "Create New Ticket" not in html
    assert "Support Queue" in html

    create_resp = client.get("/tickets/new")
    assert create_resp.status_code == 403

