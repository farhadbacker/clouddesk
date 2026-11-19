"""Integration tests for Operational Helpdesk Dashboard views and API."""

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

PASSWORD = "Valid-Dashboard-Password-123!"


@dataclass(frozen=True)
class DashUser:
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
def dash_users(app) -> Iterator[dict[str, DashUser]]:
    created: dict[str, DashUser] = {}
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
                    email=f"dash-{label}-{uuid4().hex}@example.test",
                    display_name=f"Dash {label.title()}",
                    password_hash=hash_password(PASSWORD),
                    is_active=True,
                )
                db.session.add(u)
                db.session.flush()
                for n in names:
                    db.session.add(UserRole(user_id=u.id, role_id=roles[n].id))
                created[label] = DashUser(u.id, u.email)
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
        db.session.execute(delete(UserRole).where(UserRole.user_id.in_(ids)))
        db.session.execute(delete(User).where(User.id.in_(ids)))
        db.session.commit()


def test_anonymous_redirected_from_dashboard(app):
    client = app.test_client()
    resp = client.get("/dashboard")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_requester_forbidden_from_dashboard(app, dash_users):
    client = app.test_client()
    login(client, dash_users["requester"].email)

    resp = client.get("/dashboard")
    assert resp.status_code == 403

    api_resp = client.get("/api/v1/dashboard/metrics")
    assert api_resp.status_code == 403


def test_agent_can_view_dashboard_html(app, dash_users):
    client = app.test_client()
    login(client, dash_users["agent"].email)

    resp = client.get("/dashboard")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Operational Helpdesk Dashboard" in html
    assert "Total Incidents" in html
    assert "Incidents by Priority" in html
    assert "Support Team Workload" in html


def test_agent_can_query_dashboard_metrics_api(app, dash_users):
    client = app.test_client()
    login(client, dash_users["agent"].email)

    resp = client.get("/api/v1/dashboard/metrics")
    assert resp.status_code == 200
    data = resp.json["data"]
    assert "tickets" in data
    assert "by_priority" in data
    assert "by_category" in data
    assert "agent_workloads" in data
    assert "users" in data

