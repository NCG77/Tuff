"""Baseline schema capturing all pre-launch Tuff tables.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-21 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_baseline"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ensure_index(
    inspector: sa.Inspector,
    table_name: str,
    index_name: str,
    columns: list[str],
    *,
    unique: bool = False,
) -> None:
    existing = {idx["name"] for idx in inspector.get_indexes(table_name)}
    if index_name not in existing:
        op.create_index(index_name, table_name, columns, unique=unique)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    if not inspector.has_table("user_subscriptions"):
        op.create_table(
            "user_subscriptions",
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column(
                "subscription_tier", sa.String(), nullable=False, server_default="free"
            ),
            sa.Column("ai_month", sa.String(), nullable=True),
            sa.Column("ai_used", sa.Integer(), nullable=True),
            sa.Column("razorpay_customer_id", sa.String(), nullable=True),
            sa.Column("razorpay_subscription_id", sa.String(), nullable=True),
            sa.Column("paypal_subscription_id", sa.String(), nullable=True),
            sa.Column("paypal_approval_url", sa.String(), nullable=True),
            sa.Column("billing_plan_id", sa.String(), nullable=True),
            sa.Column("billing_tier", sa.String(), nullable=True),
            sa.Column("billing_currency", sa.String(), nullable=True),
            sa.Column("billing_cycle", sa.String(), nullable=True),
            sa.Column("billing_status", sa.String(), nullable=True),
            sa.Column("paid_cycles", sa.Integer(), nullable=True),
            sa.Column("paid_until", sa.DateTime(), nullable=True),
            sa.Column("cancel_requested", sa.Boolean(), nullable=True),
            sa.Column("credits", sa.Integer(), nullable=False, server_default="1000"),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("user_id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector, "user_subscriptions", "ix_user_subscriptions_user_id", ["user_id"]
    )

    if not inspector.has_table("paypal_sales"):
        op.create_table(
            "paypal_sales",
            sa.Column("sale_id", sa.String(), nullable=False),
            sa.Column("subscription_id", sa.String(), nullable=False),
            sa.Column("paid_until", sa.DateTime(), nullable=False),
            sa.PrimaryKeyConstraint("sale_id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector,
        "paypal_sales",
        "ix_paypal_sales_subscription_id",
        ["subscription_id"],
    )

    if not inspector.has_table("razorpay_plans"):
        op.create_table(
            "razorpay_plans",
            sa.Column("catalog_key", sa.String(), nullable=False),
            sa.Column("plan_id", sa.String(), nullable=False),
            sa.PrimaryKeyConstraint("catalog_key"),
        )

    if not inspector.has_table("payment_orders"):
        op.create_table(
            "payment_orders",
            sa.Column("order_id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("plan", sa.String(), nullable=False),
            sa.Column("amount", sa.Integer(), nullable=False),
            sa.Column("currency", sa.String(), nullable=False, server_default="INR"),
            sa.Column("status", sa.String(), nullable=False, server_default="created"),
            sa.Column("payment_id", sa.String(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("order_id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(inspector, "payment_orders", "ix_payment_orders_user_id", ["user_id"])

    if not inspector.has_table("alert_configs"):
        op.create_table(
            "alert_configs",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("resource_type", sa.String(), nullable=False),
            sa.Column("metric", sa.String(), nullable=False),
            sa.Column("threshold", sa.Float(), nullable=False),
            sa.Column("threshold_type", sa.String(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column(
                "active", sa.Boolean(), nullable=True, server_default=sa.text("true")
            ),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(inspector, "alert_configs", "ix_alert_configs_user_id", ["user_id"])

    if not inspector.has_table("triggered_alerts"):
        op.create_table(
            "triggered_alerts",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("config_id", sa.String(), nullable=False),
            sa.Column("resource_id", sa.String(), nullable=False),
            sa.Column("resource_type", sa.String(), nullable=False),
            sa.Column("metric", sa.String(), nullable=False),
            sa.Column("value", sa.Float(), nullable=False),
            sa.Column("threshold", sa.Float(), nullable=False),
            sa.Column("condition", sa.String(), nullable=False),
            sa.Column("timestamp", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector, "triggered_alerts", "ix_triggered_alerts_user_id", ["user_id"]
    )
    _ensure_index(
        inspector,
        "triggered_alerts",
        "ix_triggered_alerts_dedupe",
        ["user_id", "config_id", "resource_id", "timestamp"],
    )

    if not inspector.has_table("infrastructure_logs"):
        op.create_table(
            "infrastructure_logs",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("scan_id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("region", sa.String(), nullable=False),
            sa.Column("role_arn", sa.String(), nullable=True),
            sa.Column("findings", sa.JSON(), nullable=False),
            sa.Column(
                "findings_count", sa.Integer(), nullable=True, server_default="0"
            ),
            sa.Column("timestamp", sa.DateTime(), nullable=True),
            sa.Column("status", sa.String(), nullable=True, server_default="completed"),
            sa.Column("error_message", sa.String(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector,
        "infrastructure_logs",
        "ix_infrastructure_logs_scan_id",
        ["scan_id"],
        unique=True,
    )
    _ensure_index(
        inspector, "infrastructure_logs", "ix_infrastructure_logs_user_id", ["user_id"]
    )
    _ensure_index(
        inspector,
        "infrastructure_logs",
        "ix_infrastructure_logs_workspace_latest",
        ["user_id", "role_arn", "status", "timestamp", "id"],
    )

    if not inspector.has_table("execution_logs"):
        op.create_table(
            "execution_logs",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("resource_id", sa.String(), nullable=False),
            sa.Column("action_type", sa.String(), nullable=False),
            sa.Column("result", sa.JSON(), nullable=False),
            sa.Column("timestamp", sa.DateTime(), nullable=True),
            sa.Column(
                "execution_status", sa.String(), nullable=True, server_default="success"
            ),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(inspector, "execution_logs", "ix_execution_logs_user_id", ["user_id"])

    if not inspector.has_table("action_logs"):
        op.create_table(
            "action_logs",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("resource_id", sa.String(), nullable=False),
            sa.Column("action", sa.String(), nullable=False),
            sa.Column("resource_type", sa.String(), nullable=False),
            sa.Column("timestamp", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(inspector, "action_logs", "ix_action_logs_user_id", ["user_id"])

    if not inspector.has_table("aws_connections"):
        op.create_table(
            "aws_connections",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("external_id", sa.String(), nullable=False),
            sa.Column("role_arn", sa.String(), nullable=True),
            sa.Column(
                "region", sa.String(), nullable=False, server_default="us-east-1"
            ),
            sa.Column("account_alias", sa.String(), nullable=True),
            sa.Column(
                "is_default",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("true"),
            ),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector, "aws_connections", "ix_aws_connections_user_id", ["user_id"]
    )
    _ensure_index(
        inspector,
        "aws_connections",
        "ix_aws_connections_external_id",
        ["external_id"],
        unique=True,
    )

    if not inspector.has_table("payment_webhook_events"):
        op.create_table(
            "payment_webhook_events",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("provider", sa.String(), nullable=False),
            sa.Column("provider_event_id", sa.String(), nullable=False),
            sa.Column("event_type", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=True),
            sa.Column("payload_hash", sa.String(), nullable=False),
            sa.Column("processed_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector,
        "payment_webhook_events",
        "ix_payment_webhook_events_provider_event_id",
        ["provider_event_id"],
        unique=True,
    )
    _ensure_index(
        inspector,
        "payment_webhook_events",
        "ix_payment_webhook_events_user_id",
        ["user_id"],
    )

    if not inspector.has_table("notification_channels"):
        op.create_table(
            "notification_channels",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("channel_type", sa.String(), nullable=False),
            sa.Column("webhook_url", sa.String(), nullable=False),
            sa.Column(
                "enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")
            ),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )
    inspector = sa.inspect(bind)
    _ensure_index(
        inspector,
        "notification_channels",
        "ix_notification_channels_user_id",
        ["user_id"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    for table in (
        "notification_channels",
        "payment_webhook_events",
        "aws_connections",
        "action_logs",
        "execution_logs",
        "infrastructure_logs",
        "triggered_alerts",
        "alert_configs",
        "payment_orders",
        "razorpay_plans",
        "paypal_sales",
        "user_subscriptions",
    ):
        if inspector.has_table(table):
            op.drop_table(table)
