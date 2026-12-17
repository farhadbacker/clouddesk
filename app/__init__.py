"""CloudDesk Flask application factory."""

import os
from collections.abc import Mapping
from typing import Any

from flask import Flask, jsonify
from flask_wtf.csrf import CSRFError

from app import models  # noqa: F401 - register models for Flask-Migrate
from app.api.admin import admin_blueprint
from app.api.auth import auth_blueprint
from app.api.dashboard import dashboard_blueprint
from app.api.errors import register_api_error_handlers
from app.api.tickets import tickets_blueprint
from app.cli import account_cli
from app.config import Config
from app.extensions import csrf, db, migrate
from app.health import health_blueprint
from app.security.sessions import init_session_management
from app.views.admin import views_admin_blueprint
from app.views.agent import views_agent_blueprint
from app.views.auth import views_auth_blueprint
from app.views.dashboard import views_dashboard_blueprint
from app.views.tickets import views_tickets_blueprint


def create_app(config_overrides: Mapping[str, Any] | None = None) -> Flask:
    """Create and configure a CloudDesk application instance."""
    app = Flask(__name__)
    app.config.from_object(Config)

    if config_overrides is not None:
        app.config.from_mapping(config_overrides)
        if "SESSION_COOKIE_SECURE" not in config_overrides:
            env_override = os.environ.get("SESSION_COOKIE_SECURE")
            if env_override is not None and env_override != "":
                app.config["SESSION_COOKIE_SECURE"] = env_override.strip().lower() in ("true", "1", "yes")
            else:
                app.config["SESSION_COOKIE_SECURE"] = (
                    str(app.config.get("APP_ENV", "development")).lower() == "production"
                )

    Config.validate_secret_key(app.config)

    if not app.config.get("SQLALCHEMY_DATABASE_URI"):
        app.config["SQLALCHEMY_DATABASE_URI"] = Config.database_uri_from_environment()

    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    init_session_management(app)
    app.register_blueprint(health_blueprint)
    app.register_blueprint(auth_blueprint)
    app.register_blueprint(admin_blueprint)
    app.register_blueprint(dashboard_blueprint)
    app.register_blueprint(tickets_blueprint)
    app.register_blueprint(views_auth_blueprint)
    app.register_blueprint(views_tickets_blueprint)
    app.register_blueprint(views_agent_blueprint)
    app.register_blueprint(views_admin_blueprint)
    app.register_blueprint(views_dashboard_blueprint)
    register_api_error_handlers(app)
    app.cli.add_command(account_cli)

    @app.errorhandler(CSRFError)
    def handle_csrf_error(_error: CSRFError):
        # Do not reflect CSRF tokens or framework validation details.
        return jsonify(
            error={
                "code": "csrf_failed",
                "message": "A valid CSRF token is required.",
            }
        ), 400

    return app
