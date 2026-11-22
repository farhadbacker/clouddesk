"""Environment-based application configuration."""

from __future__ import annotations

from datetime import timedelta
import os

from sqlalchemy.engine import URL


class Config:
    """Default configuration for local development and secure cookies."""

    APP_ENV = os.environ.get("APP_ENV", "development").strip().lower()
    DEBUG = False
    TESTING = False
    SECRET_KEY = os.environ.get("SECRET_KEY")
    PASSWORD_RESET_BASE_URL = os.environ.get(
        "PASSWORD_RESET_BASE_URL", "http://127.0.0.1:5000"
    ).rstrip("/")
    MAX_CONTENT_LENGTH = 1_048_576
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_NAME = "clouddesk_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = (
        os.environ.get("SESSION_COOKIE_SECURE", "").strip().lower() in ("true", "1", "yes")
        if os.environ.get("SESSION_COOKIE_SECURE") is not None and os.environ.get("SESSION_COOKIE_SECURE") != ""
        else APP_ENV == "production"
    )
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_PATH = "/"
    SESSION_COOKIE_DOMAIN = None
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    SESSION_REFRESH_EACH_REQUEST = False

    WTF_CSRF_ENABLED = True
    WTF_CSRF_CHECK_DEFAULT = True
    WTF_CSRF_HEADERS = ["X-CSRFToken", "X-CSRF-Token"]

    @staticmethod
    def validate_secret_key(app_config: dict[str, object]) -> None:
        """Fail closed in production when the signing key is absent or weak."""
        if str(app_config.get("APP_ENV", "development")).lower() != "production":
            return
        secret = app_config.get("SECRET_KEY")
        weak_markers = ("change-me", "changeme", "local-development", "test-only", "example")
        if (
            not isinstance(secret, str)
            or len(secret) < 32
            or len(set(secret)) < 12
            or any(marker in secret.lower() for marker in weak_markers)
        ):
            raise RuntimeError(
                "Production requires a strong SECRET_KEY of at least 32 characters."
            )

    @staticmethod
    def database_uri_from_environment() -> URL:
        """Build a safely escaped PostgreSQL URL from environment variables."""
        required = ("POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD")
        missing = [name for name in required if not os.environ.get(name)]
        if missing:
            raise RuntimeError(
                "Missing required database environment variables: "
                + ", ".join(missing)
            )

        try:
            port = int(os.environ.get("POSTGRES_PORT", "5432"))
        except ValueError:
            raise RuntimeError("POSTGRES_PORT must be an integer") from None

        return URL.create(
            drivername="postgresql+psycopg",
            username=os.environ["POSTGRES_USER"],
            password=os.environ["POSTGRES_PASSWORD"],
            host=os.environ.get("POSTGRES_HOST", "localhost"),
            port=port,
            database=os.environ["POSTGRES_DB"],
        )
