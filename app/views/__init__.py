"""Web page views package."""

from __future__ import annotations

from app.views.admin import views_admin_blueprint
from app.views.agent import views_agent_blueprint
from app.views.auth import views_auth_blueprint
from app.views.dashboard import views_dashboard_blueprint
from app.views.tickets import views_tickets_blueprint

__all__ = [
    "views_admin_blueprint",
    "views_agent_blueprint",
    "views_auth_blueprint",
    "views_dashboard_blueprint",
    "views_tickets_blueprint",
]
