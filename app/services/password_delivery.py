"""Local terminal delivery for development-only password reset links."""

from __future__ import annotations

from urllib.parse import urlsplit

import click
from flask import current_app


def deliver_local_reset_link(raw_token: str) -> None:
    """Print a reset link only in an attached local development process.

    The token is placed in the URL fragment so browsers do not send it in the
    HTTP request or Referer header. This output is sensitive; Docker output
    must be treated as sensitive development data.
    """
    if (
        str(current_app.config.get("APP_ENV", "development")).lower() != "development"
        or current_app.testing
    ):
        return

    base_url = current_app.config.get("PASSWORD_RESET_BASE_URL")
    if not isinstance(base_url, str):
        return
    parsed = urlsplit(base_url)
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname not in {"localhost", "127.0.0.1", "::1"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        return

    reset_url = f"{base_url.rstrip('/')}/password-reset#token={raw_token}"
    click.echo(f"CloudDesk password reset link: {reset_url}")
