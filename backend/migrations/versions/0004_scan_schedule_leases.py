"""Add lease_owner and lease_expires_at columns to scan_schedules.

Revision ID: 0004_scan_schedule_leases
Revises: 0003_saas_launch_tables
Create Date: 2026-12-31 00:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_scan_schedule_leases"
down_revision: str | Sequence[str] | None = "0003_saas_launch_tables"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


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
    inspector = sa.inspect(bind)
    if not inspector.has_table("scan_schedules"):
        return

    if not _has_column(inspector, "scan_schedules", "lease_owner"):
        op.add_column(
            "scan_schedules", sa.Column("lease_owner", sa.String(), nullable=True)
        )
    if not _has_column(inspector, "scan_schedules", "lease_expires_at"):
        op.add_column(
            "scan_schedules",
            sa.Column("lease_expires_at", sa.DateTime(), nullable=True),
        )

    inspector = sa.inspect(bind)
    _ensure_index(
        inspector,
        "scan_schedules",
        "ix_scan_schedules_lease_expires_at",
        ["lease_expires_at"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("scan_schedules"):
        return

    with op.batch_alter_table("scan_schedules") as batch_op:
        if "ix_scan_schedules_lease_expires_at" in {
            idx["name"] for idx in inspector.get_indexes("scan_schedules")
        }:
            batch_op.drop_index("ix_scan_schedules_lease_expires_at")
        for col in ("lease_expires_at", "lease_owner"):
            if _has_column(inspector, "scan_schedules", col):
                batch_op.drop_column(col)
