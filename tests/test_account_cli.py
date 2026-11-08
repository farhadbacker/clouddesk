"""Tests for the secure first-administrator Flask CLI."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete, select

from app.extensions import db
from app.models import AdministrativeAudit, PasswordSetupToken, Role, User, UserRole
from app.security.passwords import verify_password
from app.services import bootstrap as bootstrap_service


@pytest.fixture()
def cleanup_bootstrap_users(app) -> Iterator[None]:
    yield
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("bootstrap-%@example.test"))
        db.session.execute(delete(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id.in_(user_ids)
        ))
        db.session.execute(delete(PasswordSetupToken).where(
            PasswordSetupToken.user_id.in_(user_ids)
        ))
        db.session.execute(delete(UserRole).where(UserRole.user_id.in_(user_ids)))
        db.session.execute(delete(User).where(
            User.email.like("bootstrap-%@example.test")
        ))
        db.session.commit()


def _input(email: str, display_name: str, password: str, confirmation: str | None = None) -> str:
    return "\n".join((email, display_name, password, confirmation or password)) + "\n"


def _runner(app, input_text: str):
    return app.test_cli_runner().invoke(args=["account", "create-admin"], input=input_text)


def test_successful_bootstrap_normalizes_email_hashes_password_and_audits(app, cleanup_bootstrap_users) -> None:
    with app.app_context():
        password = "Very-Secure-Passphrase-42!"
        result = _runner(app, _input("  BOOTSTRAP-ADMIN@EXAMPLE.TEST  ", "  CloudDesk Admin  ", password))
        assert result.exit_code == 0, result.output
        assert "created successfully" in result.output
        assert password not in result.output

        user = db.session.scalar(select(User).where(
            User.email == "bootstrap-admin@example.test"
        ))
        assert user is not None
        assert user.display_name == "CloudDesk Admin"
        assert user.password_hash is not None and user.password_hash != password
        assert verify_password(password, user.password_hash)
        assert user.is_active is True
        assert user.session_version == 1

        role = db.session.scalar(select(Role).where(Role.name == "administrator"))
        assert role is not None
        assert db.session.get(UserRole, (user.id, role.id)) is not None
        events = db.session.scalars(select(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id == user.id
        )).all()
        assert {event.event_type for event in events} == {"user_created", "role_assigned"}
        created = next(event for event in events if event.event_type == "user_created")
        assigned = next(event for event in events if event.event_type == "role_assigned")
        assert created.actor_user_id is None and created.role_id is None
        assert created.details == {"source": "flask_cli_bootstrap"}
        assert assigned.actor_user_id is None and assigned.role_id == role.id
        assert assigned.details == {"source": "flask_cli_bootstrap"}
        assert password not in repr(created.details)
        assert password not in repr(assigned.details)
        assert db.session.scalar(select(PasswordSetupToken.id).where(
            PasswordSetupToken.user_id == user.id
        )) is None
        db.session.rollback()


@pytest.mark.parametrize("password", ["short-pass", "x" * 129])
def test_invalid_password_length_is_rejected_without_creating_user(
    app, cleanup_bootstrap_users, password: str
) -> None:
    with app.app_context():
        result = _runner(app, _input("bootstrap-invalid@example.test", "Admin", password))
        assert result.exit_code != 0
        assert "password" in result.output.lower()
        assert password not in result.output
        assert db.session.scalar(select(User.id).where(
            User.email == "bootstrap-invalid@example.test"
        )) is None
        db.session.rollback()


def test_password_confirmation_mismatch_is_rejected(app, cleanup_bootstrap_users) -> None:
    with app.app_context():
        password = "Good-Password-123!"
        result = _runner(app, _input(
            "bootstrap-mismatch@example.test", "Admin", password, "Different-Password-123!"
        ))
        assert result.exit_code != 0
        assert "confirmation does not match" in result.output
        assert password not in result.output
        assert "Different-Password-123!" not in result.output
        assert db.session.scalar(select(User.id).where(
            User.email == "bootstrap-mismatch@example.test"
        )) is None
        db.session.rollback()


@pytest.mark.parametrize(
    ("email", "display_name"),
    [
        ("", "Admin"),
        ("bootstrap-missing-name@example.test", "  "),
        ("x" * 321, "Admin"),
        ("bootstrap-long-name@example.test", "x" * 121),
    ],
)
def test_missing_or_invalid_fields_are_rejected(
    app, cleanup_bootstrap_users, email: str, display_name: str
) -> None:
    with app.app_context():
        result = _runner(app, _input(email, display_name, "Valid-Password-123!"))
        assert result.exit_code != 0
        assert db.session.scalar(select(User.id).where(
            User.email == email.strip().lower()
        )) is None
        db.session.rollback()


def test_duplicate_email_is_rejected_safely(app, cleanup_bootstrap_users) -> None:
    with app.app_context():
        existing = User(
            email="bootstrap-duplicate@example.test",
            display_name="Existing Account",
            password_hash="already-hashed",
        )
        db.session.add(existing)
        db.session.commit()

        result = _runner(app, _input(
            " BOOTSTRAP-DUPLICATE@EXAMPLE.TEST ", "Admin", "Valid-Password-123!"
        ))
        assert result.exit_code != 0
        assert "already in use" in result.output
        assert "IntegrityError" not in result.output
        db.session.rollback()


def test_bootstrap_refuses_when_active_administrator_exists(app, cleanup_bootstrap_users) -> None:
    with app.app_context():
        existing = User(
            email="bootstrap-active-existing@example.test",
            display_name="Existing Admin",
            password_hash="already-hashed",
            is_active=True,
        )
        admin_role = db.session.scalar(select(Role).where(Role.name == "administrator"))
        assert admin_role is not None
        db.session.add(existing)
        db.session.flush()
        db.session.add(UserRole(user_id=existing.id, role_id=admin_role.id))
        db.session.commit()

        result = _runner(app, _input(
            "bootstrap-second@example.test", "Second Admin", "Valid-Password-123!"
        ))
        assert result.exit_code != 0
        assert "active administrator already exists" in result.output
        assert db.session.scalar(select(User.id).where(
            User.email == "bootstrap-second@example.test"
        )) is None
        db.session.rollback()


def test_inactive_administrator_does_not_block_bootstrap(app, cleanup_bootstrap_users) -> None:
    with app.app_context():
        inactive = User(
            email="bootstrap-inactive-existing@example.test",
            display_name="Inactive Admin",
            password_hash="already-hashed",
            is_active=False,
        )
        admin_role = db.session.scalar(select(Role).where(Role.name == "administrator"))
        assert admin_role is not None
        db.session.add(inactive)
        db.session.flush()
        db.session.add(UserRole(user_id=inactive.id, role_id=admin_role.id))
        db.session.commit()

        result = _runner(app, _input(
            "bootstrap-after-inactive@example.test", "New Admin", "Valid-Password-123!"
        ))
        assert result.exit_code == 0, result.output
        assert db.session.scalar(select(User.id).where(
            User.email == "bootstrap-after-inactive@example.test"
        )) is not None
        db.session.rollback()


def test_audit_failure_rolls_back_all_bootstrap_records(
    app, cleanup_bootstrap_users, monkeypatch
) -> None:
    with app.app_context():
        original_model = bootstrap_service.AdministrativeAudit

        def fail_role_assignment(**kwargs):
            if kwargs.get("event_type") == "role_assigned":
                raise RuntimeError("private database detail")
            return original_model(**kwargs)

        monkeypatch.setattr(bootstrap_service, "AdministrativeAudit", fail_role_assignment)
        result = _runner(app, _input(
            "bootstrap-rollback@example.test", "Rollback Admin", "Valid-Password-123!"
        ))
        assert result.exit_code != 0
        assert "private database detail" not in result.output
        assert db.session.scalar(select(User.id).where(
            User.email == "bootstrap-rollback@example.test"
        )) is None
        db.session.rollback()


def test_concurrent_bootstraps_create_only_one_active_administrator(
    app, cleanup_bootstrap_users
) -> None:
    emails = (
        "bootstrap-concurrent-1@example.test",
        "bootstrap-concurrent-2@example.test",
    )
    gate = Barrier(2)

    with app.app_context():
        admin_role = db.session.scalar(select(Role).where(Role.name == "administrator"))
        assert admin_role is not None
        admin_role_id = admin_role.id
        existing_admins = db.session.scalars(
            select(User.id)
            .join(UserRole, UserRole.user_id == User.id)
            .where(User.is_active.is_(True), UserRole.role_id == admin_role.id)
        ).all()
        assert existing_admins == []
        db.session.rollback()

    def invoke(index: int) -> tuple[str, UUID | None]:
        email = emails[index - 1]
        with app.app_context():
            gate.wait(timeout=15)
            try:
                user_id = bootstrap_service.create_first_administrator(
                    email=email,
                    display_name=f"Concurrent Admin {index}",
                    password="Valid-Password-123!",
                )
            except bootstrap_service.BootstrapAlreadyCompletedError:
                return "already_completed", None
            return "created", user_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(invoke, (1, 2)))

    outcomes = [outcome for outcome, _user_id in results]
    assert outcomes.count("created") == 1
    assert outcomes.count("already_completed") == 1
    winner_id = next(user_id for outcome, user_id in results if outcome == "created")
    assert winner_id is not None

    with app.app_context():
        admin_ids = db.session.scalars(
            select(User.id)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(User.is_active.is_(True), Role.name == "administrator")
        ).all()
        assert admin_ids == [winner_id]

        candidate_users = db.session.scalars(
            select(User).where(User.email.in_(emails))
        ).all()
        assert len(candidate_users) == 1
        assert candidate_users[0].id == winner_id

        assignments = db.session.scalars(
            select(UserRole).where(UserRole.user_id.in_([user.id for user in candidate_users]))
        ).all()
        assert len(assignments) == 1
        assert assignments[0].role_id == admin_role_id

        audit_events = db.session.scalars(
            select(AdministrativeAudit).where(
                AdministrativeAudit.target_user_id.in_(
                    [user.id for user in candidate_users]
                )
            )
        ).all()
        assert {event.event_type for event in audit_events} == {
            "user_created",
            "role_assigned",
        }
        assert all(event.target_user_id == winner_id for event in audit_events)
        db.session.rollback()
