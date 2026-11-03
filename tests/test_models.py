"""Database tests for user and role models."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy import insert
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import Role, User, UserRole


def test_user_uuid_and_session_version_defaults(app) -> None:
    with app.app_context():
        user = User(email="id-default@example.test", display_name="ID Test")
        db.session.add(user)
        db.session.flush()
        assert isinstance(user.id, UUID)
        assert user.session_version == 1
        assert user.is_active is True


def test_email_is_normalized_and_unique(app) -> None:
    with app.app_context():
        user = User(email="  Person@Example.Test  ", display_name="Person")
        db.session.add(user)
        db.session.flush()
        assert user.email == "person@example.test"
        db.session.add(User(email="PERSON@example.test", display_name="Duplicate"))
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_database_rejects_uppercase_email_when_validator_is_bypassed(app) -> None:
    with app.app_context():
        statement = insert(User.__table__).values(
            id=uuid4(),
            email="Uppercase@example.test",
            display_name="Uppercase",
        )
        with pytest.raises(IntegrityError):
            db.session.execute(statement)
        db.session.rollback()


def test_database_restricts_unapproved_role_names(app) -> None:
    with app.app_context():
        db.session.add(Role(name="superuser"))
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_user_role_relationships_and_assignment_actor(app) -> None:
    with app.app_context():
        user = User(email="role-user@example.test", display_name="Role User")
        actor = User(email="role-admin@example.test", display_name="Role Admin")
        role = db.session.query(Role).filter_by(name="agent").one()
        assignment = UserRole(user=user, role=role, assigned_by_user=actor)
        db.session.add(assignment)
        db.session.flush()
        assert assignment in user.role_assignments
        assert assignment in role.user_roles
        assert assignment in actor.assigned_role_changes
        assert assignment.assigned_by_user is actor
        assert assignment.assigned_at.tzinfo is not None


def test_initial_roles_are_seeded_repeatably(app) -> None:
    from flask_migrate import upgrade

    with app.app_context():
        upgrade(directory="migrations")
        migration_path = next(
            (Path(__file__).parents[1] / "migrations" / "versions").glob(
                "*create_user_and_role_tables.py"
            )
        )
        spec = spec_from_file_location("clouddesk_initial_migration", migration_path)
        assert spec is not None and spec.loader is not None
        migration_module = module_from_spec(spec)
        spec.loader.exec_module(migration_module)

        with db.engine.begin() as connection:
            migration_module.seed_initial_roles(connection)
            migration_module.seed_initial_roles(connection)

        names = {role.name for role in db.session.query(Role).all()}
        assert names == {"requester", "agent", "administrator"}
