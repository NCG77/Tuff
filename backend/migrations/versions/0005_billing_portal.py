"""Add billing portal tables, scheduled downgrade fields, and RLS policies.

Revision ID: 0005_billing_portal
Revises: 0004_scan_schedule_leases
Create Date: 2026-12-31 12:00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005_billing_portal"
down_revision: Union[str, Sequence[str], None] = "0004_scan_schedule_leases"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TENANT_EXPR = "NULLIF(current_setting('app.current_user_id', true), '')"
_NEW_TENANT_TABLES = (
    "billing_profiles",
    "billing_invoices",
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


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"
    inspector = sa.inspect(bind)

    # 1. Scheduled downgrade metadata on user_subscriptions
    if inspector.has_table("user_subscriptions"):
        for name, col in (
            ("scheduled_tier", sa.Column("scheduled_tier", sa.String(), nullable=True)),
            ("scheduled_cycle", sa.Column("scheduled_cycle", sa.String(), nullable=True)),
            ("scheduled_currency", sa.Column("scheduled_currency", sa.String(), nullable=True)),
            ("scheduled_effective_at", sa.Column("scheduled_effective_at", sa.DateTime(), nullable=True)),
        ):
            if not _has_column(inspector, "user_subscriptions", name):
                op.add_column("user_subscriptions", col)

    # 2. Tenant billing profiles (name, address, tax/VAT/GST ID)
    if not inspector.has_table("billing_profiles"):
        op.create_table(
            "billing_profiles",
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("billing_name", sa.String(), nullable=True),
            sa.Column("billing_email", sa.String(), nullable=True),
            sa.Column("address_line1", sa.String(), nullable=True),
            sa.Column("address_line2", sa.String(), nullable=True),
            sa.Column("city", sa.String(), nullable=True),
            sa.Column("state", sa.String(), nullable=True),
            sa.Column("postal_code", sa.String(), nullable=True),
            sa.Column("country", sa.String(), nullable=True),
            sa.Column("tax_id", sa.String(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("user_id"),
        )

    # 3. Tenant billing invoices / receipts
    if not inspector.has_table("billing_invoices"):
        op.create_table(
            "billing_invoices",
            sa.Column("id", sa.String(), nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("invoice_number", sa.String(), nullable=False),
            sa.Column("provider", sa.String(), nullable=False),
            sa.Column("provider_payment_id", sa.String(), nullable=True),
            sa.Column("subscription_id", sa.String(), nullable=True),
            sa.Column("tier", sa.String(), nullable=False),
            sa.Column("billing_cycle", sa.String(), nullable=False),
            sa.Column("amount_minor", sa.Integer(), nullable=False),
            sa.Column("currency", sa.String(), nullable=False),
            sa.Column("status", sa.String(), nullable=False, server_default=sa.text("'paid'")),
            sa.Column("period_start", sa.DateTime(), nullable=True),
            sa.Column("period_end", sa.DateTime(), nullable=True),
            sa.Column("issued_at", sa.DateTime(), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )

    inspector = sa.inspect(bind)
    _ensure_index(inspector, "billing_invoices", "ix_billing_invoices_user_id", ["user_id"])
    _ensure_index(
        inspector,
        "billing_invoices",
        "ix_billing_invoices_invoice_number",
        ["invoice_number"],
        unique=True,
    )
    _ensure_index(
        inspector,
        "billing_invoices",
        "ix_billing_invoices_provider_payment_id",
        ["provider_payment_id"],
    )

    # 4. Enable PostgreSQL RLS + tenant isolation policies on new tables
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
                            public.billing_profiles,
                            public.billing_invoices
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
                op.execute(sa.text(f'DROP POLICY IF EXISTS "{policy}" ON public.{table}'))
                op.execute(sa.text(f"ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY"))

    if inspector.has_table("billing_invoices"):
        op.drop_table("billing_invoices")
    if inspector.has_table("billing_profiles"):
        op.drop_table("billing_profiles")

    if inspector.has_table("user_subscriptions"):
        with op.batch_alter_table("user_subscriptions") as batch_op:
            for col in (
                "scheduled_effective_at",
                "scheduled_currency",
                "scheduled_cycle",
                "scheduled_tier",
            ):
                if _has_column(inspector, "user_subscriptions", col):
                    batch_op.drop_column(col)
