"""Add SaaS launch columns, tables, indexes, constraints, and RLS policies.

Revision ID: 0003_saas_launch_tables
Revises: 0002_rls_and_roles
Create Date: 2026-12-21 00:00:02
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_saas_launch_tables"
down_revision: str | Sequence[str] | None = "0002_rls_and_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TENANT_EXPR = "NULLIF(current_setting('app.current_user_id', true), '')"
_NEW_TENANT_TABLES = (
    "aws_webhook_events",
    "action_confirmations",
    "remediation_jobs",
    "scan_schedules",
)


def _has_column(inspector: sa.Inspector, table: str, column: str) -> bool:
    return column in {col["name"] for col in inspector.get_columns(table)}


def _ensure_index(
    inspector: sa.Inspector,
    table: str,
    index_name: str,
    columns: list[str],
    *,
    unique: bool = False,
) -> None:
    existing = {idx["name"] for idx in inspector.get_indexes(table)}
    if index_name not in existing:
        op.create_index(index_name, table, columns, unique=unique)


def _has_check_constraint(inspector: sa.Inspector, table: str, name: str) -> bool:
    return name in {ck.get("name") for ck in inspector.get_check_constraints(table)}


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    inspector = sa.inspect(bind)

    # 1. aws_connections webhook columns
    if inspector.has_table("aws_connections"):
        for name, col in (
            (
                "webhook_token_hash",
                sa.Column("webhook_token_hash", sa.String(), nullable=True),
            ),
            (
                "webhook_topic_arn",
                sa.Column("webhook_topic_arn", sa.String(), nullable=True),
            ),
            (
                "webhook_created_at",
                sa.Column("webhook_created_at", sa.DateTime(), nullable=True),
            ),
        ):
            if not _has_column(inspector, "aws_connections", name):
                op.add_column("aws_connections", col)
        inspector = sa.inspect(bind)
        _ensure_index(
            inspector,
            "aws_connections",
            "ix_aws_connections_webhook_token_hash",
            ["webhook_token_hash"],
            unique=True,
        )

    # 2. notification_channels encrypted storage + scoping + channel_type check
    if inspector.has_table("notification_channels"):
        with op.batch_alter_table("notification_channels") as batch_op:
            if not _has_column(
                inspector, "notification_channels", "webhook_url_encrypted"
            ):
                batch_op.add_column(
                    sa.Column("webhook_url_encrypted", sa.Text(), nullable=True)
                )
            if not _has_column(
                inspector, "notification_channels", "webhook_url_preview"
            ):
                batch_op.add_column(
                    sa.Column("webhook_url_preview", sa.String(), nullable=True)
                )
            if not _has_column(inspector, "notification_channels", "connection_id"):
                batch_op.add_column(
                    sa.Column("connection_id", sa.Integer(), nullable=True)
                )
            if not _has_column(inspector, "notification_channels", "role_arn"):
                batch_op.add_column(sa.Column("role_arn", sa.String(), nullable=True))
            batch_op.alter_column(
                "webhook_url", existing_type=sa.String(), nullable=True
            )
            if not _has_check_constraint(
                inspector, "notification_channels", "ck_notification_channels_type"
            ):
                batch_op.create_check_constraint(
                    "ck_notification_channels_type",
                    "channel_type IN ('email', 'slack', 'discord')",
                )
        inspector = sa.inspect(bind)
        _ensure_index(
            inspector,
            "notification_channels",
            "ix_notification_channels_connection_id",
            ["connection_id"],
        )

    # 3. Connection/role scoping on alerts and execution logs
    for table in ("alert_configs", "triggered_alerts", "execution_logs"):
        if not inspector.has_table(table):
            continue
        if not _has_column(inspector, table, "connection_id"):
            op.add_column(
                table, sa.Column("connection_id", sa.Integer(), nullable=True)
            )
        if not _has_column(inspector, table, "role_arn"):
            op.add_column(table, sa.Column("role_arn", sa.String(), nullable=True))
        inspector = sa.inspect(bind)
        _ensure_index(inspector, table, f"ix_{table}_connection_id", ["connection_id"])

    # 4. action_logs scoping + snooze/dismissal metadata
    if inspector.has_table("action_logs"):
        for name, col in (
            ("connection_id", sa.Column("connection_id", sa.Integer(), nullable=True)),
            ("role_arn", sa.Column("role_arn", sa.String(), nullable=True)),
            ("reason", sa.Column("reason", sa.Text(), nullable=True)),
            ("expires_at", sa.Column("expires_at", sa.DateTime(), nullable=True)),
        ):
            if not _has_column(inspector, "action_logs", name):
                op.add_column("action_logs", col)
        inspector = sa.inspect(bind)
        _ensure_index(
            inspector, "action_logs", "ix_action_logs_connection_id", ["connection_id"]
        )

    # 5. New tables
    if not inspector.has_table("aws_webhook_events"):
        op.create_table(
            "aws_webhook_events",
            sa.Column("message_id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("processed_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("message_id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector, "aws_webhook_events", "ix_aws_webhook_events_user_id", ["user_id"]
    )

    if not inspector.has_table("action_confirmations"):
        op.create_table(
            "action_confirmations",
            sa.Column("token_hash", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("connection_id", sa.Integer(), nullable=True),
            sa.Column("scan_id", sa.String(), nullable=True),
            sa.Column("resource_id", sa.String(), nullable=False),
            sa.Column("region", sa.String(), nullable=False),
            sa.Column("action_type", sa.String(), nullable=False),
            sa.Column("target_type", sa.String(), nullable=True),
            sa.Column(
                "is_destructive",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            ),
            sa.Column("rollback_note", sa.Text(), nullable=True),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("consumed_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("token_hash"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector,
        "action_confirmations",
        "ix_action_confirmations_user_id",
        ["user_id"],
    )

    if not inspector.has_table("remediation_jobs"):
        op.create_table(
            "remediation_jobs",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("connection_id", sa.Integer(), nullable=True),
            sa.Column("resource_id", sa.String(), nullable=False),
            sa.Column("region", sa.String(), nullable=False),
            sa.Column("action_type", sa.String(), nullable=False),
            sa.Column("target_type", sa.String(), nullable=True),
            sa.Column("status", sa.String(), nullable=False),
            sa.Column("message", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector, "remediation_jobs", "ix_remediation_jobs_user_id", ["user_id"]
    )

    if not inspector.has_table("scan_schedules"):
        op.create_table(
            "scan_schedules",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("connection_id", sa.Integer(), nullable=True),
            sa.Column("cadence", sa.String(), nullable=False),
            sa.Column("regions", sa.JSON(), nullable=False),
            sa.Column(
                "use_ai", sa.Boolean(), nullable=False, server_default=sa.text("false")
            ),
            sa.Column(
                "send_digest",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("true"),
            ),
            sa.Column(
                "enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")
            ),
            sa.Column("last_run_at", sa.DateTime(), nullable=True),
            sa.Column("next_run_at", sa.DateTime(), nullable=True),
            sa.Column("last_status", sa.String(), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(inspector, "scan_schedules", "ix_scan_schedules_user_id", ["user_id"])
    _ensure_index(
        inspector,
        "scan_schedules",
        "ix_scan_schedules_connection_id",
        ["connection_id"],
    )
    _ensure_index(
        inspector, "scan_schedules", "ix_scan_schedules_next_run_at", ["next_run_at"]
    )

    # Global non-tenant price cache (no RLS)
    if not inspector.has_table("aws_price_cache"):
        op.create_table(
            "aws_price_cache",
            sa.Column("service", sa.String(), nullable=False),
            sa.Column("region", sa.String(), nullable=False),
            sa.Column("sku_key", sa.String(), nullable=False),
            sa.Column("hourly_usd", sa.Float(), nullable=True),
            sa.Column("monthly_usd", sa.Float(), nullable=True),
            sa.Column("fetched_at", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("service", "region", "sku_key"),
        )

    # 6. Enable RLS + tenant isolation policies on the 4 new tenant tables (PG only)
    if is_pg:
        for table in _NEW_TENANT_TABLES:
            policy = f"tuff_tenant_isolation_{table}"
            op.execute(sa.text(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY"))
            op.execute(sa.text(f'DROP POLICY IF EXISTS "{policy}" ON public.{table}'))
            op.execute(
                sa.text(
                    f'CREATE POLICY "{policy}" ON public.{table} '
                    f"FOR ALL "
                    f"USING (user_id = {_TENANT_EXPR}) "
                    f"WITH CHECK (user_id = {_TENANT_EXPR})"
                )
            )

        op.execute(
            sa.text(
                """
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tuff_app') THEN
                        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
                            public.aws_webhook_events,
                            public.action_confirmations,
                            public.remediation_jobs,
                            public.scan_schedules,
                            public.aws_price_cache
                        TO tuff_app;
                    END IF;
                END
                $$;
                """
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    inspector = sa.inspect(bind)

    if is_pg:
        for table in _NEW_TENANT_TABLES:
            if inspector.has_table(table):
                policy = f"tuff_tenant_isolation_{table}"
                op.execute(
                    sa.text(f'DROP POLICY IF EXISTS "{policy}" ON public.{table}')
                )
                op.execute(
                    sa.text(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY")
                )

    for table in (
        "aws_price_cache",
        "scan_schedules",
        "remediation_jobs",
        "action_confirmations",
        "aws_webhook_events",
    ):
        if inspector.has_table(table):
            op.drop_table(table)

    inspector = sa.inspect(bind)
    if inspector.has_table("action_logs"):
        with op.batch_alter_table("action_logs") as batch_op:
            if "ix_action_logs_connection_id" in {
                idx["name"] for idx in inspector.get_indexes("action_logs")
            }:
                batch_op.drop_index("ix_action_logs_connection_id")
            for col in ("expires_at", "reason", "role_arn", "connection_id"):
                if _has_column(inspector, "action_logs", col):
                    batch_op.drop_column(col)

    for table in ("execution_logs", "triggered_alerts", "alert_configs"):
        inspector = sa.inspect(bind)
        if not inspector.has_table(table):
            continue
        with op.batch_alter_table(table) as batch_op:
            idx_name = f"ix_{table}_connection_id"
            if idx_name in {idx["name"] for idx in inspector.get_indexes(table)}:
                batch_op.drop_index(idx_name)
            for col in ("role_arn", "connection_id"):
                if _has_column(inspector, table, col):
                    batch_op.drop_column(col)

    inspector = sa.inspect(bind)
    if inspector.has_table("notification_channels"):
        with op.batch_alter_table("notification_channels") as batch_op:
            if "ix_notification_channels_connection_id" in {
                idx["name"] for idx in inspector.get_indexes("notification_channels")
            }:
                batch_op.drop_index("ix_notification_channels_connection_id")
            if _has_check_constraint(
                inspector, "notification_channels", "ck_notification_channels_type"
            ):
                batch_op.drop_constraint("ck_notification_channels_type", type_="check")
            for col in (
                "role_arn",
                "connection_id",
                "webhook_url_preview",
                "webhook_url_encrypted",
            ):
                if _has_column(inspector, "notification_channels", col):
                    batch_op.drop_column(col)

    inspector = sa.inspect(bind)
    if inspector.has_table("aws_connections"):
        with op.batch_alter_table("aws_connections") as batch_op:
            if "ix_aws_connections_webhook_token_hash" in {
                idx["name"] for idx in inspector.get_indexes("aws_connections")
            }:
                batch_op.drop_index("ix_aws_connections_webhook_token_hash")
            for col in (
                "webhook_created_at",
                "webhook_topic_arn",
                "webhook_token_hash",
            ):
                if _has_column(inspector, "aws_connections", col):
                    batch_op.drop_column(col)
