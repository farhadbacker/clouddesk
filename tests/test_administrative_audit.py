"""Database tests for administrative audit records."""

from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import AdministrativeAudit, Role, User


VALID_EVENTS = (
    ("user_created", False),
    ("user_activated", False),
    ("user_deactivated", False),
    ("role_assigned", True),
    ("role_removed", True),
)


def _user(name: str) -> User:
    user = User(
        email=f"audit-{name}-{uuid4()}@example.test",
        display_name=f"Audit {name}",
    )
    db.session.add(user)
    db.session.flush()
    return user


@pytest.mark.parametrize(("event_type", "has_role"), VALID_EVENTS)
def test_valid_audit_action_types_can_be_created(app, event_type: str, has_role: bool) -> None:
    with app.app_context():
        target = _user("target")
        actor = _user("actor")
        role = db.session.scalar(select(Role).where(Role.name == "agent")) if has_role else None
        audit = AdministrativeAudit(
            actor_user_id=actor.id,
            target_user_id=target.id,
            role_id=role.id if role else None,
            event_type=event_type,
            details={"source": "test"},
        )
        db.session.add(audit)
        db.session.flush()

        assert isinstance(audit.id, UUID)
        assert audit.created_at is not None
        assert audit.created_at.tzinfo is not None
        assert audit.details == {"source": "test"}


def test_invalid_action_type_is_rejected_by_database(app) -> None:
    with app.app_context():
        target = _user("invalid-event")
        actor = _user("actor")
        db.session.add(
            AdministrativeAudit(
                actor_user_id=actor.id,
                target_user_id=target.id,
                event_type="password_changed",
            )
        )
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_null_actor_is_allowed_for_bootstrap_creation(app) -> None:
    with app.app_context():
        target = _user("bootstrap")
        audit = AdministrativeAudit(
            actor_user_id=None,
            target_user_id=target.id,
            event_type="user_created",
        )
        db.session.add(audit)
        db.session.flush()

        assert audit.actor is None
        assert audit.target_user is target


def test_null_actor_is_rejected_for_non_bootstrap_actions(app) -> None:
    with app.app_context():
        target = _user("missing-actor")
        db.session.add(
            AdministrativeAudit(
                actor_user_id=None,
                target_user_id=target.id,
                event_type="user_deactivated",
            )
        )
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_role_relationship_and_event_role_constraint(app) -> None:
    with app.app_context():
        target = _user("role-target")
        actor = _user("role-actor")
        role = db.session.scalar(select(Role).where(Role.name == "agent"))
        assert role is not None
        audit = AdministrativeAudit(
            actor_user_id=actor.id,
            target_user_id=target.id,
            role_id=role.id,
            event_type="role_assigned",
        )
        db.session.add(audit)
        db.session.flush()

        assert audit.actor is actor
        assert audit.target_user is target
        assert audit.role is role

        db.session.add(
            AdministrativeAudit(
                actor_user_id=actor.id,
                target_user_id=target.id,
                role_id=None,
                event_type="role_removed",
            )
        )
        with pytest.raises(IntegrityError):
            db.session.flush()
        db.session.rollback()


def test_foreign_keys_restrict_deletion_of_referenced_users_and_roles(app) -> None:
    with app.app_context():
        target = _user("restricted-target")
        actor = _user("restricted-actor")
        role = db.session.scalar(select(Role).where(Role.name == "agent"))
        assert role is not None
        audit = AdministrativeAudit(
            actor_user_id=actor.id,
            target_user_id=target.id,
            role_id=role.id,
            event_type="role_assigned",
        )
        db.session.add(audit)
        db.session.flush()
        target_id, actor_id, role_id, audit_id = (
            target.id,
            actor.id,
            role.id,
            audit.id,
        )
        db.session.commit()

        try:
            with pytest.raises(IntegrityError):
                db.session.execute(delete(User).where(User.id == target_id))
            db.session.rollback()

            with pytest.raises(IntegrityError):
                db.session.execute(delete(Role).where(Role.id == role_id))
            db.session.rollback()
        finally:
            with db.engine.begin() as connection:
                connection.execute(
                    delete(AdministrativeAudit).where(
                        AdministrativeAudit.id == audit_id
                    )
                )
                connection.execute(
                    delete(User).where(User.id.in_([target_id, actor_id]))
                )
