"""Versioned HTTP API blueprints."""

from app.api.admin import admin_blueprint
from app.api.auth import auth_blueprint
from app.api.dashboard import dashboard_blueprint
from app.api.tickets import tickets_blueprint

__all__ = ["admin_blueprint", "auth_blueprint", "dashboard_blueprint", "tickets_blueprint"]
