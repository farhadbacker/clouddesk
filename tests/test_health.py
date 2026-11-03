"""Tests for the app factory and PostgreSQL health endpoint."""

from flask import Flask
import pytest
from flask.testing import FlaskClient
from sqlalchemy.exc import SQLAlchemyError

import app.health as health_module
from app.extensions import db


def test_application_factory_initializes_extensions(app: Flask) -> None:
    assert app.config["TESTING"] is True
    assert "migrate" in app.extensions

    with app.app_context():
        assert db.engine.dialect.name == "postgresql"


def test_health_returns_ok_when_database_is_available(client: FlaskClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {"status": "ok"}


def test_health_returns_generic_503_when_database_is_unavailable(
    client: FlaskClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    internal_detail = "INTERNAL_DB_DETAIL_SHOULD_NOT_LEAK"

    def fail_database_check() -> None:
        raise SQLAlchemyError(internal_detail)

    monkeypatch.setattr(health_module, "check_database", fail_database_check)

    response = client.get("/health")
    body = response.get_data(as_text=True)

    assert response.status_code == 503
    assert response.get_json() == {"status": "unavailable"}
    assert internal_detail not in body
    assert "Traceback" not in body
