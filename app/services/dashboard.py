"""Operational helpdesk dashboard aggregation queries."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.extensions import db
from app.models import Role, Ticket, User, UserRole


@dataclass(frozen=True, slots=True)
class AgentWorkload:
    agent_id: UUID
    display_name: str
    email: str
    active_ticket_count: int


@dataclass(frozen=True, slots=True)
class DashboardMetrics:
    total_tickets: int
    open_tickets: int
    in_progress_tickets: int
    waiting_tickets: int
    resolved_tickets: int
    closed_tickets: int
    by_priority: dict[str, int]
    by_category: dict[str, int]
    agent_workloads: tuple[AgentWorkload, ...]
    total_users: int
    active_users: int


def get_dashboard_metrics() -> DashboardMetrics:
    """Compute aggregate helpdesk metrics in one isolated read session."""
    with Session(bind=db.engine, expire_on_commit=False) as session:
        # Ticket counts by status
        status_rows = session.execute(
            select(Ticket.status, func.count(Ticket.id)).group_by(Ticket.status)
        ).all()
        status_counts = {row[0]: row[1] for row in status_rows}

        total_tickets = sum(status_counts.values())
        open_tickets = status_counts.get("open", 0)
        in_progress_tickets = status_counts.get("in_progress", 0)
        waiting_tickets = status_counts.get("waiting_for_requester", 0)
        resolved_tickets = status_counts.get("resolved", 0)
        closed_tickets = status_counts.get("closed", 0)

        # Ticket counts by priority
        priority_rows = session.execute(
            select(Ticket.priority, func.count(Ticket.id)).group_by(Ticket.priority)
        ).all()
        by_priority = {row[0]: row[1] for row in priority_rows}
        for prio in ("urgent", "high", "medium", "low"):
            by_priority.setdefault(prio, 0)

        # Ticket counts by category
        category_rows = session.execute(
            select(Ticket.category, func.count(Ticket.id)).group_by(Ticket.category)
        ).all()
        by_category = {row[0]: row[1] for row in category_rows}
        for cat in ("Hardware", "Software", "Network", "Access", "Other"):
            by_category.setdefault(cat, 0)

        # Agent workloads (active tickets where status != 'closed')
        agents = session.scalars(
            select(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(Role.name.in_(("agent", "administrator")), User.is_active.is_(True))
            .distinct()
            .order_by(User.display_name)
        ).all()

        workload_rows = session.execute(
            select(Ticket.assignee_id, func.count(Ticket.id))
            .where(Ticket.assignee_id.is_not(None), Ticket.status != "closed")
            .group_by(Ticket.assignee_id)
        ).all()
        active_counts_by_agent = {row[0]: row[1] for row in workload_rows}

        agent_workloads = tuple(
            AgentWorkload(
                agent_id=agent.id,
                display_name=agent.display_name,
                email=agent.email,
                active_ticket_count=active_counts_by_agent.get(agent.id, 0),
            )
            for agent in agents
        )

        # User counts
        total_users = session.scalar(select(func.count(User.id))) or 0
        active_users = (
            session.scalar(select(func.count(User.id)).where(User.is_active.is_(True)))
            or 0
        )

        return DashboardMetrics(
            total_tickets=total_tickets,
            open_tickets=open_tickets,
            in_progress_tickets=in_progress_tickets,
            waiting_tickets=waiting_tickets,
            resolved_tickets=resolved_tickets,
            closed_tickets=closed_tickets,
            by_priority=by_priority,
            by_category=by_category,
            agent_workloads=agent_workloads,
            total_users=total_users,
            active_users=active_users,
        )

