"""Enable PostgreSQL RLS policies and SECURITY DEFINER webhook lookup functions.

Revision ID: 0002_rls_and_roles
Revises: 0001_baseline
Create Date: 2026-12-21 00:00:01
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_rls_and_roles"
down_revision: Union[str, Sequence[str], None] = "0001_baseline"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

TENANT_TABLES = (
    "user_subscriptions",
    "payment_orders",
    "alert_configs",
    "triggered_alerts",
    "infrastructure_logs",
    "execution_logs",
    "action_logs",
    "aws_connections",
    "notification_channels",
    "action_confirmations",
    "remediation_jobs",
    "scan_schedules",
    "aws_webhook_events",
)

_TENANT_EXPR = "NULLIF(current_setting('app.current_user_id', true), '')"

_LOOKUP_FUNCTIONS_SQL = (
    """
    CREATE OR REPLACE FUNCTION public.lookup_webhook_token(token_hash text)
    RETURNS TABLE(user_id text, connection_id integer, topic_arn text)
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
    BEGIN
        RETURN QUERY
        SELECT c.user_id::text, c.id::integer, c.webhook_topic_arn::text
        FROM public.aws_connections c
        WHERE c.webhook_token_hash = lookup_webhook_token.token_hash
        LIMIT 1;
    END;
    $$;
    """,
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
    """
    CREATE OR REPLACE FUNCTION public.lookup_order_owner(rzp_order_id text)
    RETURNS text
    LANGUAGE plpgsql
    STABLE
    SECURITY DEFINER
    SET search_path = public, pg_temp
    AS $$
    DECLARE
        found_user_id text;
    BEGIN
        SELECT o.user_id::text
        INTO found_user_id
        FROM public.payment_orders o
        WHERE o.order_id = lookup_order_owner.rzp_order_id
        LIMIT 1;
        RETURN found_user_id;
    END;
    $$;
    """,
)

_FUNCTION_SIGNATURES = (
    "public.lookup_webhook_token(text)",
    "public.lookup_subscription_owner(text)",
    "public.lookup_paypal_subscription_owner(text)",
    "public.lookup_order_owner(text)",
)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    inspector = sa.inspect(bind)
    for table in TENANT_TABLES:
        if not inspector.has_table(table):
            continue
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

    for fn_sql in _LOOKUP_FUNCTIONS_SQL:
        op.execute(sa.text(fn_sql))

    for signature in _FUNCTION_SIGNATURES:
        op.execute(sa.text(f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC"))

    op.execute(
        sa.text(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tuff_app') THEN
                    GRANT EXECUTE ON FUNCTION public.lookup_webhook_token(text) TO tuff_app;
                    GRANT EXECUTE ON FUNCTION public.lookup_subscription_owner(text) TO tuff_app;
                    GRANT EXECUTE ON FUNCTION public.lookup_paypal_subscription_owner(text) TO tuff_app;
                    GRANT EXECUTE ON FUNCTION public.lookup_order_owner(text) TO tuff_app;
                END IF;
            END
            $$;
            """
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    for signature in _FUNCTION_SIGNATURES:
        op.execute(sa.text(f"DROP FUNCTION IF EXISTS {signature}"))

    inspector = sa.inspect(bind)
    for table in TENANT_TABLES:
        if not inspector.has_table(table):
            continue
        policy = f"tuff_tenant_isolation_{table}"
        op.execute(sa.text(f'DROP POLICY IF EXISTS "{policy}" ON public.{table}'))
        op.execute(sa.text(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY"))
