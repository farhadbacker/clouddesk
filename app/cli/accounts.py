"""Interactive account bootstrap CLI commands."""

from __future__ import annotations

import click
from flask import current_app

from app.services.bootstrap import (
    BootstrapError,
    create_first_administrator,
)

account_cli = click.Group(name="account", help="Account administration commands.")


@account_cli.command("create-admin")
def create_admin() -> None:
    """Interactively create the first administrator account."""
    email = click.prompt("Administrator email", type=str)
    display_name = click.prompt("Display name", type=str)
    password = click.prompt("Password", hide_input=True, type=str)
    confirmation = click.prompt("Confirm password", hide_input=True, type=str)

    if password != confirmation:
        raise click.ClickException("password confirmation does not match")

    try:
        user_id = create_first_administrator(
            email=email,
            display_name=display_name,
            password=password,
        )
    except BootstrapError as exc:
        raise click.ClickException(str(exc)) from None
    finally:
        # Drop local references promptly; no credential value is emitted.
        password = ""
        confirmation = ""

    current_app.logger.info("First administrator bootstrap completed (user_id=%s)", user_id)
    click.echo("First administrator account created successfully.")
