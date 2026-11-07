"""Create ticket management tables and reference sequence."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "c01f4e8a9b72"
down_revision = "23d7c1329c30"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        sa.text(
            "CREATE SEQUENCE ticket_reference_seq "
            "START WITH 1 INCREMENT BY 1 MINVALUE 1 NO CYCLE"
        )
    )

    op.create_table(
        "tickets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("ticket_number", sa.String(length=20), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("assignee_id", sa.Uuid(), nullable=True),
        sa.Column("title", sa.String(length=150), nullable=False),
        sa.Column("description", sa.String(length=10000), nullable=False),
        sa.Column("category", sa.String(length=20), nullable=False),
        sa.Column(
            "priority",
            sa.String(length=16),
            server_default=sa.text("'medium'"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default=sa.text("'open'"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "ticket_number ~ '^CD-[0-9]{6,}$'",
            name="ck_tickets_ticket_number_format",
        ),
        sa.CheckConstraint(
            "length(trim(title)) > 0",
            name="ck_tickets_title_nonempty",
        ),
        sa.CheckConstraint(
            "length(trim(description)) > 0",
            name="ck_tickets_description_nonempty",
        ),
        sa.CheckConstraint(
            "category IN ('Hardware', 'Software', 'Network', 'Access', 'Other')",
            name="ck_tickets_category_allowed",
        ),
        sa.CheckConstraint(
            "priority IN ('low', 'medium', 'high', 'urgent')",
            name="ck_tickets_priority_allowed",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'waiting_for_requester', "
            "'resolved', 'closed')",
            name="ck_tickets_status_allowed",
        ),
        sa.CheckConstraint(
            "((status IN ('resolved', 'closed')) = (resolved_at IS NOT NULL)) "
            "AND ((status = 'closed') = (closed_at IS NOT NULL)) "
            "AND (closed_at IS NULL OR closed_at >= resolved_at)",
            name="ck_tickets_status_timestamps_consistent",
        ),
        sa.CheckConstraint(
            "resolved_at IS NULL OR resolved_at >= created_at",
            name="ck_tickets_resolved_at_after_creation",
        ),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["assignee_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ticket_number", name="uq_tickets_ticket_number"),
    )
    op.create_index(
        "ix_tickets_requester_updated_at",
        "tickets",
        ["requester_id", "updated_at", "id"],
    )
    op.create_index(
        "ix_tickets_assignee_status_updated_at",
        "tickets",
        ["assignee_id", "status", "updated_at", "id"],
    )
    op.create_index(
        "ix_tickets_queue_status_priority_updated_at",
        "tickets",
        ["status", "priority", "updated_at", "id"],
    )

    op.create_table(
        "ticket_comments",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("ticket_id", sa.Uuid(), nullable=False),
        sa.Column("author_id", sa.Uuid(), nullable=False),
        sa.Column("body", sa.String(length=5000), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "length(trim(body)) > 0",
            name="ck_ticket_comments_body_nonempty",
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["author_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "ticket_id",
            "id",
            name="uq_ticket_comments_ticket_id_id",
        ),
    )
    op.create_index(
        "ix_ticket_comments_ticket_created_at",
        "ticket_comments",
        ["ticket_id", "created_at", "id"],
    )

    op.create_table(
        "ticket_activity",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("ticket_id", sa.Uuid(), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("comment_id", sa.Uuid(), nullable=True),
        sa.Column("old_value", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("new_value", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "event_type IN ('created', 'assigned', 'status_changed', "
            "'priority_changed', 'comment_added')",
            name="ck_ticket_activity_event_type_allowed",
        ),
        sa.CheckConstraint(
            "(event_type = 'comment_added' AND comment_id IS NOT NULL) "
            "OR (event_type <> 'comment_added' AND comment_id IS NULL)",
            name="ck_ticket_activity_comment_matches_event",
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id"], ["tickets.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(
            ["ticket_id", "comment_id"],
            ["ticket_comments.ticket_id", "ticket_comments.id"],
            name="fk_ticket_activity_comment_same_ticket",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_ticket_activity_ticket_created_at",
        "ticket_activity",
        ["ticket_id", "created_at", "id"],
    )
    op.create_index(
        "ix_ticket_activity_actor_created_at",
        "ticket_activity",
        ["actor_user_id", "created_at"],
    )


def downgrade():
    op.drop_index(
        "ix_ticket_activity_actor_created_at", table_name="ticket_activity"
    )
    op.drop_index(
        "ix_ticket_activity_ticket_created_at", table_name="ticket_activity"
    )
    op.drop_table("ticket_activity")

    op.drop_index(
        "ix_ticket_comments_ticket_created_at", table_name="ticket_comments"
    )
    op.drop_table("ticket_comments")

    op.drop_index(
        "ix_tickets_queue_status_priority_updated_at", table_name="tickets"
    )
    op.drop_index(
        "ix_tickets_assignee_status_updated_at", table_name="tickets"
    )
    op.drop_index(
        "ix_tickets_requester_updated_at", table_name="tickets"
    )
    op.drop_table("tickets")
    op.execute(sa.text("DROP SEQUENCE ticket_reference_seq"))
