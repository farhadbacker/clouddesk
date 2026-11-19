"""Versioned REST API for operational helpdesk metrics."""

from __future__ import annotations

from flask import Blueprint, jsonify
from flask.typing import ResponseReturnValue

from app.security.authorization import roles_required
from app.security.sessions import login_required
from app.services.dashboard import get_dashboard_metrics

dashboard_blueprint = Blueprint("dashboard_api", __name__, url_prefix="/api/v1/dashboard")


@dashboard_blueprint.get("/metrics")
@login_required
@roles_required("agent", "administrator")
def get_metrics() -> ResponseReturnValue:
    metrics = get_dashboard_metrics()
    return jsonify(
        status="ok",
        data={
            "tickets": {
                "total": metrics.total_tickets,
                "open": metrics.open_tickets,
                "in_progress": metrics.in_progress_tickets,
                "waiting_for_requester": metrics.waiting_tickets,
                "resolved": metrics.resolved_tickets,
                "closed": metrics.closed_tickets,
            },
            "by_priority": metrics.by_priority,
            "by_category": metrics.by_category,
            "agent_workloads": [
                {
                    "agent_id": str(w.agent_id),
                    "display_name": w.display_name,
                    "email": w.email,
                    "active_ticket_count": w.active_ticket_count,
                }
                for w in metrics.agent_workloads
            ],
            "users": {
                "total": metrics.total_users,
                "active": metrics.active_users,
            },
        },
    )

