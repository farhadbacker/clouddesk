"""Integration tests for transactional user role management."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import (
    AdministrativeAudit, PasswordSetupToken, Role, Ticket, User, UserRole,
)
from app.services import users as user_service
from app.services.users import (
    ActiveTicketAssignmentError,
    InvalidRoleManagementInputError,
    LastAdministratorRemovalError,
    LastRoleRemovalError,
    RoleNotFoundError,
    UserNotFoundError,
    assign_role,
    create_user,
    remove_role,
)


@pytest.fixture()
def cleanup_role_test_users(app) -> Iterator[None]:
    yield
    with app.app_context():
        db.session.rollback()
        user_ids = select(User.id).where(User.email.like("role-service-%@example.test"))
        db.session.execute(delete(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id.in_(user_ids)
        ))
        db.session.execute(delete(PasswordSetupToken).where(
            PasswordSetupToken.user_id.in_(user_ids)
        ))
        db.session.execute(delete(Ticket).where(
            (Ticket.requester_id.in_(user_ids)) | (Ticket.assignee_id.in_(user_ids))
        ))
        db.session.execute(delete(UserRole).where(UserRole.user_id.in_(user_ids)))
        db.session.execute(delete(User).where(
            User.email.like("role-service-%@example.test")
        ))
        db.session.commit()


def _create_account(base_role: str = "requester") -> tuple[User, str]:
    email = f"role-service-{uuid4()}@example.test"
    token = create_user(
        email=email,
        display_name="Role Service Test",
        initial_role=base_role,
    )
    db.session.rollback()
    user = db.session.scalar(select(User).where(User.email == email))
    assert user is not None
    db.session.rollback()
    return user, token


def _role(role_name: str) -> Role:
    role = db.session.scalar(select(Role).where(Role.name == role_name))
    assert role is not None
    return role


@pytest.mark.parametrize("role_name", ["requester", "agent", "administrator"])
def test_assigns_each_controlled_role_and_records_audit(
    app, cleanup_role_test_users, role_name: str
) -> None:
    with app.app_context():
        base_role = "agent" if role_name == "requester" else "requester"
        user, _ = _create_account(base_role)
        actor_id = user.id
        role_id = _role(role_name).id

        assign_role(user.id, role_name, actor_id)
        db.session.rollback()

        assert db.session.get(UserRole, (user.id, role_id)) is not None
        audits = db.session.scalars(select(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id == user.id,
            AdministrativeAudit.role_id == role_id,
            AdministrativeAudit.event_type == "role_assigned",
        )).all()
        assert len(audits) == 1
        assert audits[0].actor_user_id == actor_id
        db.session.rollback()


@pytest.mark.parametrize("role_name", ["requester", "agent", "administrator"])
def test_removes_each_role_when_user_and_system_remain_safe(
    app, cleanup_role_test_users, role_name: str
) -> None:
    with app.app_context():
        if role_name == "requester":
            user, _ = _create_account("requester")
            assign_role(user.id, "agent", user.id)
        elif role_name == "agent":
            user, _ = _create_account("agent")
            assign_role(user.id, "requester", user.id)
        else:
            user, _ = _create_account("requester")
            second_admin, _ = _create_account("requester")
            assign_role(user.id, "agent", user.id)
            assign_role(user.id, "administrator", user.id)
            assign_role(second_admin.id, "administrator", second_admin.id)
        db.session.rollback()

        target_role_id = _role(role_name).id
        remove_role(user.id, role_name, user.id)
        db.session.rollback()

        assert db.session.get(UserRole, (user.id, target_role_id)) is None
        audit = db.session.scalar(select(AdministrativeAudit).where(
            AdministrativeAudit.target_user_id == user.id,
            AdministrativeAudit.role_id == target_role_id,
            AdministrativeAudit.event_type == "role_removed",
        ))
        assert audit is not None and audit.actor_user_id == user.id
        db.session.rollback()


def test_duplicate_assignment_and_repeated_removal_are_noops(app, cleanup_role_test_users) -> None:
    with app.app_context():
        user, _ = _create_account("requester")
        assign_role(user.id, "agent", user.id)
        db.session.rollback()
        agent_role_id = _role("agent").id

        assign_role(user.id, "agent", user.id)
        db.session.rollback()
        assigned_audits = db.session.scalars(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user.id,
            AdministrativeAudit.role_id == agent_role_id,
            AdministrativeAudit.event_type == "role_assigned",
        )).all()
        assert len(assigned_audits) == 1
        remove_role(user.id, "agent", user.id)
        remove_role(user.id, "agent", user.id)
        db.session.rollback()
        removed_audits = db.session.scalars(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user.id,
            AdministrativeAudit.role_id == agent_role_id,
            AdministrativeAudit.event_type == "role_removed",
        )).all()
        assert len(removed_audits) == 1
        db.session.rollback()


def test_invalid_role_nonexistent_user_and_nonexistent_seeded_role_are_rejected(
    app, cleanup_role_test_users, monkeypatch
) -> None:
    with app.app_context():
        user, _ = _create_account()
        with pytest.raises(InvalidRoleManagementInputError):
            assign_role(user.id, "owner", user.id)
        with pytest.raises(InvalidRoleManagementInputError):
            remove_role(user.id, None, user.id)
        missing_id = uuid4()
        with pytest.raises(UserNotFoundError):
            assign_role(missing_id, "agent", user.id)

        class MissingAgentQuerySession(Session):
            def scalar(self, statement, *args, **kwargs):
                descriptions = getattr(statement, "column_descriptions", ())
                compiled_values = getattr(statement.compile(), "params", {}).values()
                if (
                    descriptions
                    and descriptions[0].get("entity") is Role
                    and "agent" in compiled_values
                ):
                    return None
                return super().scalar(statement, *args, **kwargs)

        monkeypatch.setattr(user_service, "Session", MissingAgentQuerySession)
        with pytest.raises(RoleNotFoundError):
            assign_role(user.id, "agent", user.id)


def test_cannot_remove_users_last_role_or_system_last_active_administrator(
    app, cleanup_role_test_users
) -> None:
    with app.app_context():
        only_role_user, _ = _create_account("requester")
        with pytest.raises(LastRoleRemovalError):
            remove_role(only_role_user.id, "requester", only_role_user.id)

        first_admin, _ = _create_account("requester")
        second_admin, _ = _create_account("requester")
        assign_role(first_admin.id, "administrator", first_admin.id)
        assign_role(second_admin.id, "administrator", second_admin.id)
        db.session.rollback()

        remove_role(first_admin.id, "administrator", first_admin.id)
        db.session.rollback()
        with pytest.raises(LastAdministratorRemovalError):
            remove_role(second_admin.id, "administrator", second_admin.id)


def test_concurrent_duplicate_assignment_and_removal_create_one_audit_each(
    app, cleanup_role_test_users
) -> None:
    with app.app_context():
        user, _ = _create_account("requester")
        user_id = user.id
        engine = db.engine
        db.session.rollback()

    def concurrently(operation: str, role_name: str) -> list[None]:
        barrier = Barrier(2)

        def invoke(_index: int) -> None:
            with app.app_context():
                barrier.wait(timeout=10)
                if operation == "assign":
                    assign_role(user_id, role_name, user_id)
                else:
                    remove_role(user_id, role_name, user_id)

        with ThreadPoolExecutor(max_workers=2) as pool:
            return list(pool.map(invoke, range(2)))

    concurrently("assign", "agent")
    concurrently("remove", "agent")
    with app.app_context():
        db.session.rollback()
        agent_id = _role("agent").id
        assigned_count = db.session.scalar(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user_id,
            AdministrativeAudit.role_id == agent_id,
            AdministrativeAudit.event_type == "role_assigned",
        ))
        assigned_rows = db.session.scalars(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user_id,
            AdministrativeAudit.role_id == agent_id,
            AdministrativeAudit.event_type == "role_assigned",
        )).all()
        removed_rows = db.session.scalars(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user_id,
            AdministrativeAudit.role_id == agent_id,
            AdministrativeAudit.event_type == "role_removed",
        )).all()
        assert len(assigned_rows) == 1
        assert len(removed_rows) == 1
        db.session.rollback()


@pytest.mark.parametrize("operation", ["assign", "remove"])
def test_database_failure_rolls_back_role_change_and_audit(
    app, cleanup_role_test_users, monkeypatch, operation: str
) -> None:
    with app.app_context():
        user, _ = _create_account("requester")
        if operation == "remove":
            assign_role(user.id, "agent", user.id)
            db.session.rollback()
        target_role_id = _role("agent").id
        users_module = __import__("app.services.users", fromlist=["AdministrativeAudit"])
        actual_audit = users_module.AdministrativeAudit

        def fail_role_audit(**kwargs):
            if kwargs.get("event_type") == ("role_assigned" if operation == "assign" else "role_removed"):
                raise RuntimeError("private database error")
            return actual_audit(**kwargs)

        monkeypatch.setattr(users_module, "AdministrativeAudit", fail_role_audit)
        operation_fn = assign_role if operation == "assign" else remove_role
        with pytest.raises(users_module.RoleManagementFailedError) as raised:
            operation_fn(user.id, "agent", user.id)
        assert "private database error" not in str(raised.value)
        db.session.rollback()
        assignment = db.session.get(UserRole, (user.id, target_role_id))
        assert (assignment is None) is (operation == "assign")
        audit_rows = db.session.scalars(select(AdministrativeAudit.id).where(
            AdministrativeAudit.target_user_id == user.id,
            AdministrativeAudit.role_id == target_role_id,
            AdministrativeAudit.event_type == ("role_assigned" if operation == "assign" else "role_removed"),
        )).all()
        assert audit_rows == []
        db.session.rollback()


@pytest.mark.parametrize(
    "status",
    ["open", "in_progress", "waiting_for_requester", "resolved"],
)
def test_agent_role_removal_is_rejected_while_active_tickets_are_assigned(
    app, cleanup_role_test_users, status: str
) -> None:
    with app.app_context():
        user, _ = _create_account("agent")
        assign_role(user.id, "requester", user.id)
        db.session.rollback()
        ticket = Ticket(
            ticket_number=f"CD-{uuid4().int % 1000000:06d}",
            requester_id=user.id,
            assignee_id=user.id,
            title="Assigned work",
            description="This assigned ticket is still active.",
            category="Software",
            priority="medium",
            status=status,
        )
        if status == "resolved":
            from datetime import UTC, datetime

            ticket.resolved_at = datetime.now(UTC)
        db.session.add(ticket)
        db.session.commit()

        with pytest.raises(ActiveTicketAssignmentError):
            remove_role(user.id, "agent", user.id)

        db.session.rollback()
        assert db.session.scalar(
            select(UserRole).where(
                UserRole.user_id == user.id,
                UserRole.role_id == _role("agent").id,
            )
        ) is not None
        assert db.session.scalar(
            select(AdministrativeAudit.id).where(
                AdministrativeAudit.target_user_id == user.id,
                AdministrativeAudit.role_id == _role("agent").id,
                AdministrativeAudit.event_type == "role_removed",
            )
        ) is None
        db.session.rollback()


def test_agent_role_removal_allows_only_closed_assigned_tickets(
    app, cleanup_role_test_users
) -> None:
    from datetime import UTC, datetime

    with app.app_context():
        user, _ = _create_account("agent")
        assign_role(user.id, "requester", user.id)
        db.session.rollback()
        now = datetime.now(UTC)
        created = now - __import__("datetime").timedelta(seconds=1)
        db.session.add(
            Ticket(
                ticket_number=f"CD-{uuid4().int % 1000000:06d}",
                requester_id=user.id,
                assignee_id=user.id,
                title="Closed assigned work",
                description="Closed tickets do not block role removal.",
                category="Software",
                priority="medium",
                status="closed",
                created_at=created,
                resolved_at=now,
                closed_at=now,
            )
        )
        db.session.commit()

        remove_role(user.id, "agent", user.id)
        db.session.rollback()
        assert db.session.scalar(
            select(UserRole).where(
                UserRole.user_id == user.id,
                UserRole.role_id == _role("agent").id,
            )
        ) is None
        db.session.rollback()
