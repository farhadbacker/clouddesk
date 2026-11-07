"""Exercise the ticket migration upgrade/downgrade in an isolated schema."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from uuid import uuid4

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations

from app.extensions import db


def test_ticket_migration_upgrade_and_downgrade(app) -> None:
    migration_path = (
        Path(__file__).parents[1]
        / "migrations"
        / "versions"
        / "c01f4e8a9b72_create_ticket_management_tables.py"
    )
    spec = spec_from_file_location("clouddesk_ticket_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = module_from_spec(spec)
    spec.loader.exec_module(migration)

    schema_name = f"ticket_migration_test_{uuid4().hex}"
    with app.app_context(), db.engine.connect() as connection:
        try:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema_name}"')
            connection.commit()
            connection.exec_driver_sql(f'SET search_path TO "{schema_name}"')
            connection.commit()
            connection.exec_driver_sql(
                "CREATE TABLE users (id uuid PRIMARY KEY)"
            )
            connection.exec_driver_sql(
                "CREATE TABLE roles (id uuid PRIMARY KEY)"
            )
            connection.commit()

            migration_context = MigrationContext.configure(connection)
            with Operations.context(migration_context):
                migration.upgrade()
            connection.commit()

            inspector = sa.inspect(connection)
            assert {"tickets", "ticket_comments", "ticket_activity"} <= set(
                inspector.get_table_names(schema=schema_name)
            )
            reference_value = connection.scalar(
                sa.text("SELECT nextval('ticket_reference_seq')")
            )
            assert reference_value == 1

            migration_context = MigrationContext.configure(connection)
            with Operations.context(migration_context):
                migration.downgrade()
            connection.commit()

            inspector = sa.inspect(connection)
            assert not {
                "tickets",
                "ticket_comments",
                "ticket_activity",
            } & set(inspector.get_table_names(schema=schema_name))
            sequence_exists = connection.scalar(
                sa.text(
                    "SELECT EXISTS ("
                    "SELECT 1 FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = :schema AND c.relname = 'ticket_reference_seq'"
                    ")"
                ),
                {"schema": schema_name},
            )
            assert sequence_exists is False
        finally:
            connection.exec_driver_sql("SET search_path TO public")
            connection.commit()
            connection.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{schema_name}" CASCADE')
            connection.commit()
