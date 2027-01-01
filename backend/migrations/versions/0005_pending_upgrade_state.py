"""Add pending upgrade state and prior subscription cancel tracking columns to user_subscriptions.

Revision ID: 0005_pending_upgrade_state
Revises: 0004_scan_schedule_leases
Create Date: 2026-12-31 00:00:01
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005_pending_upgrade_state"
down_revision: Union[str, Sequence[str], None] = "0004_scan_schedule_leases"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_NEW_COLUMNS: tuple[tuple[str, sa.types.TypeEngine], ...] = (
    ("pending_upgrade_provider", sa.String()),
    ("pending_upgrade_subscription_id", sa.String()),
    ("pending_upgrade_plan_id", sa.String()),
    ("pending_upgrade_tier", sa.String()),
    ("pending_upgrade_cycle", sa.String()),
    ("pending_upgrade_currency", sa.String()),
    ("pending_upgrade_approval_url", sa.String()),
    ("pending_upgrade_prior_provider", sa.String()),
    ("pending_upgrade_prior_subscription_id", sa.String()),
    ("pending_upgrade_created_at", sa.DateTime()),
    ("prior_subscription_provider", sa.String()),
    ("prior_subscription_id", sa.String()),
    ("prior_subscription_cancel_status", sa.String()),
)

_INDEX_NAME = "ix_user_subscriptions_pending_upgrade_subscription_id"

_UPDATED_LOOKUP_FUNCTIONS_SQL = (
    """
    CREATE OR REPLACE FUNCTION public.lookup_subscription_owner(rzp_sub_id text)
    RETURNS text
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
    DECLARE
        found_user_id text;
    BEGIN
        SELECT s.user_id::text
        INTO found_user_id
        FROM public.user_subscriptions s
        WHERE s.razorpay_subscription_id = lookup_subscription_owner.rzp_sub_id
           OR (
               s.pending_upgrade_provider = 'razorpay'
               AND s.pending_upgrade_subscription_id = lookup_subscription_owner.rzp_sub_id
           )
        LIMIT 1;
        RETURN found_user_id;
    END;
    $$;
    """,
    """
    CREATE OR REPLACE FUNCTION public.lookup_paypal_subscription_owner(pp_sub_id text)
    RETURNS text
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
    DECLARE
        found_user_id text;
    BEGIN
        SELECT s.user_id::text
        INTO found_user_id
        FROM public.user_subscriptions s
        WHERE s.paypal_subscription_id = lookup_paypal_subscription_owner.pp_sub_id
           OR (
               s.pending_upgrade_provider = 'paypal'
               AND s.pending_upgrade_subscription_id = lookup_paypal_subscription_owner.pp_sub_id
           )
        LIMIT 1;
        RETURN found_user_id;
    END;
    $$;
    """,
)

_PREVIOUS_LOOKUP_FUNCTIONS_SQL = (
    """
    CREATE OR REPLACE FUNCTION public.lookup_subscription_owner(rzp_sub_id text)
    RETURNS text
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
    DECLARE
        found_user_id text;
    BEGIN
        SELECT s.user_id::text
        INTO found_user_id
        FROM public.user_subscriptions s
        WHERE s.razorpay_subscription_id = lookup_subscription_owner.rzp_sub_id
        LIMIT 1;
        RETURN found_user_id;
    END;
    $$;
    """,
    """
    CREATE OR REPLACE FUNCTION public.lookup_paypal_subscription_owner(pp_sub_id text)
    RETURNS text
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
    DECLARE
        found_user_id text;
    BEGIN
        SELECT s.user_id::text
        INTO found_user_id
        FROM public.user_subscriptions s
        WHERE s.paypal_subscription_id = lookup_paypal_subscription_owner.pp_sub_id
        LIMIT 1;
        RETURN found_user_id;
    END;
    $$;
    """,
)


def _has_column(inspector: sa.Inspector, table: str, column: str) -> bool:
    return column in {col["name"] for col in inspector.get_columns(table)}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("user_subscriptions"):
        return

    for col_name, col_type in _NEW_COLUMNS:
        if not _has_column(inspector, "user_subscriptions", col_name):
            op.add_column("user_subscriptions", sa.Column(col_name, col_type, nullable=True))

    inspector = sa.inspect(bind)
    existing_indexes = {idx["name"] for idx in inspector.get_indexes("user_subscriptions")}
    if _INDEX_NAME not in existing_indexes:
        op.create_index(
            _INDEX_NAME,
            "user_subscriptions",
            ["pending_upgrade_subscription_id"],
            unique=False,
        )

    if bind.dialect.name == "postgresql":
        for fn_sql in _UPDATED_LOOKUP_FUNCTIONS_SQL:
            op.execute(sa.text(fn_sql))


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("user_subscriptions"):
        return

    if bind.dialect.name == "postgresql":
        for fn_sql in _PREVIOUS_LOOKUP_FUNCTIONS_SQL:
            op.execute(sa.text(fn_sql))

    with op.batch_alter_table("user_subscriptions") as batch_op:
        if _INDEX_NAME in {idx["name"] for idx in inspector.get_indexes("user_subscriptions")}:
            batch_op.drop_index(_INDEX_NAME)
        for col_name, _ in reversed(_NEW_COLUMNS):
            if _has_column(inspector, "user_subscriptions", col_name):
                batch_op.drop_column(col_name)
