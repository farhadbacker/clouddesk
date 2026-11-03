"""Shared pytest fixtures for the backend foundation."""

from collections.abc import Iterator

import pytest
from flask import Flask
from flask_migrate import upgrade
from flask.testing import FlaskClient

from app import create_app
from app.extensions import db


@pytest.fixture()
def app() -> Iterator[Flask]:
    """Create a test-configured app connected to local PostgreSQL."""
    app = create_app({"TESTING": True, "SECRET_KEY": "test-only-secret"})
    with app.app_context():
        upgrade(directory="migrations")
    yield app
    with app.app_context():
        db.session.remove()


@pytest.fixture()
def client(app: Flask) -> FlaskClient:
    """Provide Flask's test client."""
    return app.test_client()
