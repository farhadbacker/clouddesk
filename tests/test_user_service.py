"""Integration tests for atomic administrative user creation."""

from collections.abc import Iterator
from hashlib import sha256
from uuid import uuid4

import pytest
from sqlalchemy import delete, select

from app.extensions import db
from app.models import AdministrativeAudit, PasswordSetupToken, Role, User, UserRole
from app.services import users as user_service
from app.services.users import (
    DuplicateEmailError,
    InvalidUserDataError,
    UserCreationFailedError,
    create_user,
)


@pytest.fixture()
def cleanup_created_users(app) -> Iterator[None]:
    yield
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("service-%@example.test"))
        db.session.execute(delete(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id.in_(user_ids)
        ))
        db.session.execute(delete(PasswordSetupToken).where(
            PasswordSetupToken.user_id.in_(user_ids)
        ))
        db.session.execute(delete(UserRole).where(UserRole.user_id.in_(user_ids)))
        db.session.execute(delete(User).where(User.email.like("service-%@example.test")))
        db.session.commit()


def _email() -> str:
    return f"service-{uuid4()}@example.test"


@pytest.mark.parametrize("role_name", ["requester", "agent"])
def test_creates_user_role_setup_token_and_audit(app, cleanup_created_users, role_name: str) -> None:
    with app.app_context():
        email = _email()
        token = create_user(
            email=f"  {email.upper()}  ",
            display_name="  New CloudDesk User  ",
            initial_role=role_name,
        )
        user = db.session.scalar(select(User).where(User.email == email))
        assert user is not None
        assert user.display_name == "New CloudDesk User"
        assert user.password_hash is None

        role = db.session.scalar(select(Role).where(Role.name == role_name))
        assert role is not None
        assignment = db.session.get(UserRole, (user.id, role.id))
        assert assignment is not None
        assert assignment.assigned_by_user_id is None

        token_row = db.session.scalar(select(PasswordSetupToken).where(
            PasswordSetupToken.user_id == user.id
        ))
        assert token_row is not None
        assert token_row.token_hash == sha256(token.encode("ascii")).hexdigest()
        assert token_row.token_hash != token

        events = db.session.scalars(select(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id == user.id
        )).all()
        assert {event.event_type for event in events} == {"user_created", "role_assigned"}
        assert all(event.actor_user_id is None for event in events)
        db.session.rollback()


def test_duplicate_normalized_email_is_rejected(app, cleanup_created_users) -> None:
    with app.app_context():
        email = _email()
        create_user(email=email, display_name="Existing", initial_role="requester")
        with pytest.raises(DuplicateEmailError, match="already in use"):
            create_user(email=f" {email.upper()} ", display_name="Duplicate", initial_role="agent")
        db.session.rollback()


def test_invalid_role_including_administrator_is_rejected(app, cleanup_created_users) -> None:
    with app.app_context():
        for role in ("administrator", "owner", ""):
            with pytest.raises(InvalidUserDataError):
                create_user(email=_email(), display_name="Test", initial_role=role)


@pytest.mark.parametrize(
    ("email", "display_name", "role"),
    [
        (None, "Valid Name", "requester"),
        ("   ", "Valid Name", "requester"),
        ("a" * 321, "Valid Name", "requester"),
        ("valid@example.test", "  ", "requester"),
        ("valid@example.test", "x" * 121, "requester"),
        ("valid@example.test", "Valid Name", None),
    ],
)
def test_missing_or_invalid_input_is_rejected(app, cleanup_created_users, email, display_name, role) -> None:
    with app.app_context(), pytest.raises(InvalidUserDataError):
        create_user(email=email, display_name=display_name, initial_role=role)


def test_token_issuance_failure_rolls_back_all_user_changes(app, cleanup_created_users, monkeypatch) -> None:
    with app.app_context():
        email = _email()

        def fail_issue(*args, **kwargs):
            raise RuntimeError("sensitive internal token failure")

        monkeypatch.setattr(user_service, "issue_password_token", fail_issue)
        with pytest.raises(UserCreationFailedError) as raised:
            create_user(email=email, display_name="Rollback", initial_role="agent")
        assert "sensitive internal token failure" not in str(raised.value)
        db.session.rollback()
        assert db.session.scalar(select(User.id).where(User.email == email)) is None


def test_audit_failure_rolls_back_user_role_and_token(app, cleanup_created_users, monkeypatch) -> None:
    with app.app_context():
        email = _email()
        real_audit_model = user_service.AdministrativeAudit

        def fail_creation_audit(**kwargs):
            if kwargs.get("event_type") == "user_created":
                raise RuntimeError("audit storage detail")
            return real_audit_model(**kwargs)

        monkeypatch.setattr(user_service, "AdministrativeAudit", fail_creation_audit)
        with pytest.raises(UserCreationFailedError) as raised:
            create_user(email=email, display_name="Rollback", initial_role="requester")
        assert "audit storage detail" not in str(raised.value)
        db.session.rollback()
        assert db.session.scalar(select(User.id).where(User.email == email)) is None
        assert db.session.scalar(select(PasswordSetupToken.id).where(
            PasswordSetupToken.user_id.in_(select(User.id).where(User.email == email))
        )) is None


from app.services.users import (
    AccountStateChangeFailedError,
    UserNotFoundError,
    activate_user,
    deactivate_user,
)


def _make_account_for_state_test() -> User:
    create_user(email=_email(), display_name="State Test", initial_role="requester")
    db.session.rollback()
    return db.session.scalar(select(User).where(User.email.like("service-%@example.test")))


def test_deactivate_disables_account_invalidates_session_and_tokens_and_audits(app, cleanup_created_users) -> None:
    from datetime import UTC, datetime, timedelta
    from uuid import uuid4

    with app.app_context():
        token = create_user(email=_email(), display_name="Deactivate", initial_role="agent")
        db.session.rollback()
        user = db.session.scalar(select(User).where(User.email.like("service-%@example.test")))
        assert user is not None
        user_id = user.id
        original_version = user.session_version
        db.session.rollback()
        # Add a reset token as well; deactivation invalidates every purpose.
        db.session.add(PasswordSetupToken(
            user_id=user_id, token_hash=sha256((token + "reset").encode()).hexdigest(),
            purpose="reset", created_at=datetime.now(UTC),
            expires_at=datetime.now(UTC) + timedelta(minutes=30),
        ))
        db.session.commit()

        deactivate_user(user_id, actor_user_id=user_id)
        db.session.rollback()
        user = db.session.get(User, user_id)
        assert user is not None and user.is_active is False
        assert user.session_version == original_version + 1
        tokens = db.session.scalars(select(PasswordSetupToken).where(
            PasswordSetupToken.user_id == user_id
        )).all()
        assert len(tokens) == 2
        assert all(item.consumed_at is not None for item in tokens)
        events = db.session.scalars(select(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id == user_id,
            AdministrativeAudit.event_type == "user_deactivated",
        )).all()
        assert len(events) == 1
        db.session.rollback()

        deactivate_user(user_id, actor_user_id=user_id)
        db.session.rollback()
        user = db.session.get(User, user_id)
        assert user is not None and user.session_version == original_version + 1
        assert len(db.session.scalars(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user_id,
            AdministrativeAudit.event_type == "user_deactivated",
        )).all()) == 1


def test_activate_records_once_and_does_not_issue_tokens(app, cleanup_created_users) -> None:
    with app.app_context():
        create_user(email=_email(), display_name="Activate", initial_role="requester")
        db.session.rollback()
        user = db.session.scalar(select(User).where(User.email.like("service-%@example.test")))
        assert user is not None
        user_id = user.id
        db.session.rollback()
        deactivate_user(user_id, actor_user_id=user_id)
        db.session.rollback()
        before = db.session.scalar(select(PasswordSetupToken.id).where(
            PasswordSetupToken.user_id == user_id
        ))
        token_count_before = len(db.session.scalars(select(PasswordSetupToken.id).where(
            PasswordSetupToken.user_id == user_id
        )).all())
        db.session.rollback()

        activate_user(user_id, actor_user_id=user_id)
        activate_user(user_id, actor_user_id=user_id)
        db.session.rollback()
        user = db.session.get(User, user_id)
        assert user is not None and user.is_active is True
        assert len(db.session.scalars(select(PasswordSetupToken.id).where(
            PasswordSetupToken.user_id == user_id
        )).all()) == token_count_before
        assert len(db.session.scalars(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user_id,
            AdministrativeAudit.event_type == "user_activated",
        )).all()) == 1
        assert before is not None
        db.session.rollback()


def test_activation_and_deactivation_reject_nonexistent_users(app) -> None:
    with app.app_context():
        missing_id = uuid4()
        with pytest.raises(UserNotFoundError, match="not found"):
            activate_user(missing_id, actor_user_id=missing_id)
        with pytest.raises(UserNotFoundError, match="not found"):
            deactivate_user(missing_id, actor_user_id=missing_id)


@pytest.mark.parametrize(("initially_active", "operation", "event"), [
    (True, "deactivate", "user_deactivated"),
    (False, "activate", "user_activated"),
])
def test_audit_failure_rolls_back_account_state_and_token_changes(
    app, cleanup_created_users, monkeypatch, initially_active: bool, operation: str, event: str
) -> None:
    with app.app_context():
        create_user(email=_email(), display_name="Audit Failure", initial_role="agent")
        db.session.rollback()
        user = db.session.scalar(select(User).where(User.email.like("service-%@example.test")))
        assert user is not None
        user_id = user.id
        if not initially_active:
            user.is_active = False
            db.session.commit()
        else:
            db.session.rollback()
        original_version = db.session.get(User, user_id).session_version
        db.session.rollback()
        real_audit_model = user_service.AdministrativeAudit

        def fail_audit(**kwargs):
            if kwargs.get("event_type") == event:
                raise RuntimeError("private database detail")
            return real_audit_model(**kwargs)

        monkeypatch.setattr(user_service, "AdministrativeAudit", fail_audit)
        operation_fn = deactivate_user if operation == "deactivate" else activate_user
        with pytest.raises(AccountStateChangeFailedError) as raised:
            operation_fn(user_id, actor_user_id=user_id)
        assert "private database detail" not in str(raised.value)
        db.session.rollback()
        user = db.session.get(User, user_id)
        assert user is not None and user.is_active is initially_active
        assert user.session_version == original_version
        if initially_active:
            setup_token = db.session.scalar(select(PasswordSetupToken).where(
                PasswordSetupToken.user_id == user_id
            ))
            assert setup_token is not None and setup_token.consumed_at is None
        assert db.session.scalar(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user_id,
            AdministrativeAudit.event_type == event,
        )) is None
        db.session.rollback()
