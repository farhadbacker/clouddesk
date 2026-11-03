"""Database-backed readiness endpoint."""

from flask import Blueprint, Response, current_app, jsonify
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db

health_blueprint = Blueprint("health", __name__)


def check_database() -> None:
    """Run a lightweight query to confirm PostgreSQL is reachable."""
    db.session.execute(text("SELECT 1"))


@health_blueprint.get("/health")
def health() -> tuple[Response, int]:
    """Return a generic readiness response without database details."""
    try:
        check_database()
    except SQLAlchemyError:
        current_app.logger.warning("Health check failed; PostgreSQL unavailable.")
        db.session.remove()
        return jsonify(status="unavailable"), 503

    return jsonify(status="ok"), 200
