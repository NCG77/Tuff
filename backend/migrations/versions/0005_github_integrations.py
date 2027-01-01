"""Add github_integrations table for per-connection GitHub PR defaults and encrypted tokens.

Revision ID: 0005_github_integrations
Revises: 0004_scan_schedule_leases
Create Date: 2026-12-31 00:00:01
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005_github_integrations"
down_revision: Union[str, Sequence[str], None] = "0004_scan_schedule_leases"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TENANT_EXPR = "NULLIF(current_setting('app.current_user_id', true), '')"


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

    if not inspector.has_table("github_integrations"):
        op.create_table(
            "github_integrations",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("user_id", sa.String(), nullable=False),
            sa.Column("connection_id", sa.Integer(), nullable=True),
            sa.Column("role_arn", sa.String(), nullable=True),
            sa.Column("repo", sa.String(), nullable=True),
            sa.Column("base_branch", sa.String(), nullable=False, server_default=sa.text("'main'")),
            sa.Column("file_path", sa.String(), nullable=True),
            sa.Column("token_encrypted", sa.Text(), nullable=True),
            sa.Column("token_preview", sa.String(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=True),
            sa.Column("updated_at", sa.DateTime(), nullable=True),
            sa.PrimaryKeyConstraint("id"),
        )

    inspector = sa.inspect(bind)
    _ensure_index(
        inspector,
        "github_integrations",
        "ix_github_integrations_user_id",
        ["user_id"],
    )
    _ensure_index(
        inspector,
        "github_integrations",
        "ix_github_integrations_connection_id",
        ["connection_id"],
    )
    _ensure_index(
        inspector,
        "github_integrations",
        "ix_github_integrations_user_conn",
        ["user_id", "connection_id"],
    )

    if is_pg:
        policy = "tuff_tenant_isolation_github_integrations"
        op.execute(sa.text("ALTER TABLE public.github_integrations ENABLE ROW LEVEL SECURITY"))
        op.execute(sa.text(f'DROP POLICY IF EXISTS "{policy}" ON public.github_integrations'))
        op.execute(
            sa.text(
                f'CREATE POLICY "{policy}" ON public.github_integrations '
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
                            public.github_integrations
                        TO tuff_app;
                        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO tuff_app;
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

    if is_pg and inspector.has_table("github_integrations"):
        policy = "tuff_tenant_isolation_github_integrations"
        op.execute(sa.text(f'DROP POLICY IF EXISTS "{policy}" ON public.github_integrations'))
        op.execute(sa.text("ALTER TABLE public.github_integrations DISABLE ROW LEVEL SECURITY"))

    if inspector.has_table("github_integrations"):
        op.drop_table("github_integrations")
