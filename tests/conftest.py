"""Shared pytest fixtures bound to a dedicated PostgreSQL test database."""
from __future__ import annotations

from collections.abc import Iterator
import os

import pytest
from flask import Flask
from flask_migrate import upgrade
from flask.testing import FlaskClient
from sqlalchemy.engine import make_url

from app import create_app


_TEST_DATABASE_NAME = "clouddesk_test"
_ALLOWED_TEST_HOSTS = frozenset({"test-db", "127.0.0.1", "localhost"})
_TEST_DATABASE_USER = "clouddesk_test_user"


def _test_database_uri() -> str:
    """Require and validate the isolated database before creating the app."""
    raw_url = os.environ.get("CLOUDDESK_TEST_DATABASE_URL")
    if not raw_url:
        raise RuntimeError(
            "CLOUDDESK_TEST_DATABASE_URL is required; refusing to use the development database."
        )

    try:
        test_url = make_url(raw_url)
    except (TypeError, ValueError):
        raise RuntimeError("CLOUDDESK_TEST_DATABASE_URL is invalid.") from None

    if (
        test_url.drivername not in {"postgresql", "postgresql+psycopg"}
        or test_url.database != _TEST_DATABASE_NAME
        or test_url.host not in _ALLOWED_TEST_HOSTS
        or test_url.username != _TEST_DATABASE_USER
    ):
        raise RuntimeError(
            "Tests require the dedicated PostgreSQL test endpoint; refusing this database target."
        )

    # If development connection settings are also present, compare identities
    # without ever displaying either connection URL or its password.
    dev_required = ("POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD")
    if all(os.environ.get(name) for name in dev_required):
        from sqlalchemy.engine import URL

        dev_url = URL.create(
            drivername="postgresql+psycopg",
            username=os.environ["POSTGRES_USER"],
            password=os.environ["POSTGRES_PASSWORD"],
            host=os.environ.get("POSTGRES_HOST", "localhost"),
            port=int(os.environ.get("POSTGRES_PORT", "5432")),
            database=os.environ["POSTGRES_DB"],
        )
        same_target = (
            test_url.host == dev_url.host
            and (test_url.port or 5432) == (dev_url.port or 5432)
            and test_url.database == dev_url.database
            and test_url.username == dev_url.username
        )
        if same_target:
            raise RuntimeError(
                "The test database matches the development database; refusing to continue."
            )

    return raw_url


@pytest.fixture()
def app() -> Iterator[Flask]:
    """Create a test app and run migrations only against the test database."""
    test_database_uri = _test_database_uri()
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test-only-secret",
            "SQLALCHEMY_DATABASE_URI": test_database_uri,
        }
    )
    with app.app_context():
        upgrade(directory="migrations")
    yield app
    with app.app_context():
        from app.extensions import db

        db.session.remove()


@pytest.fixture()
def client(app: Flask) -> FlaskClient:
    """Provide Flask's test client."""
    return app.test_client()
