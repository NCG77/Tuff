"""Safe CLI script to prune expired Tuff retention rows.

Defaults to ``--dry-run``. Pass ``--apply`` to permanently delete matching rows.

Default retention windows:
- ``infrastructure_logs``: 90 days (column: ``timestamp``)
- ``execution_logs``: 180 days (column: ``timestamp``)
- ``triggered_alerts``: 90 days (column: ``timestamp``)
- ``payment_webhook_events``: 90 days (column: ``processed_at``)
- ``aws_webhook_events``: 30 days (column: ``processed_at``)
- ``action_confirmations``: 1 day past ``expires_at``
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import inspect, text

# Ensure backend/ is importable when invoked as `python backend/scripts/prune_retention.py`.
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from db import engine  # noqa: E402


@dataclass(frozen=True)
class RetentionRule:
    table: str
    column: str
    days: int


DEFAULT_RULES: tuple[RetentionRule, ...] = (
    RetentionRule("infrastructure_logs", "timestamp", 90),
    RetentionRule("execution_logs", "timestamp", 180),
    RetentionRule("triggered_alerts", "timestamp", 90),
    RetentionRule("payment_webhook_events", "processed_at", 90),
    RetentionRule("aws_webhook_events", "processed_at", 30),
    RetentionRule("action_confirmations", "expires_at", 1),
)


def _utcnow_naive() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def prune_retention(
    rules: Sequence[RetentionRule] = DEFAULT_RULES,
    *,
    dry_run: bool = True,
    now: datetime | None = None,
    target_engine=engine,
) -> dict[str, dict[str, object]]:
    """Inspect (and optionally delete) rows older than each rule's cutoff."""
    reference_now = now or _utcnow_naive()
    results: dict[str, dict[str, object]] = {}

    with target_engine.begin() as conn:
        inspector = inspect(conn)
        for rule in rules:
            if not inspector.has_table(rule.table):
                results[rule.table] = {"skipped": True, "reason": "table_missing"}
                continue

            columns = {col["name"] for col in inspector.get_columns(rule.table)}
            if rule.column not in columns:
                results[rule.table] = {
                    "skipped": True,
                    "reason": f"column_missing:{rule.column}",
                }
                continue

            cutoff = reference_now - timedelta(days=rule.days)
            count_stmt = text(
                f"SELECT COUNT(*) FROM {rule.table} WHERE {rule.column} < :cutoff"
            )
            matched = int(conn.execute(count_stmt, {"cutoff": cutoff}).scalar_one())

            deleted = 0
            if not dry_run and matched > 0:
                delete_stmt = text(
                    f"DELETE FROM {rule.table} WHERE {rule.column} < :cutoff"
                )
                deleted = int(
                    conn.execute(delete_stmt, {"cutoff": cutoff}).rowcount or 0
                )

            results[rule.table] = {
                "skipped": False,
                "column": rule.column,
                "retention_days": rule.days,
                "cutoff_utc": cutoff.isoformat() + "Z",
                "matched": matched,
                "deleted": deleted,
            }

    return results


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Report matching row counts without deleting anything (default).",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Delete matching rows instead of running in dry-run mode.",
    )
    parser.add_argument("--infra-days", type=int, default=90)
    parser.add_argument("--execution-days", type=int, default=180)
    parser.add_argument("--alerts-days", type=int, default=90)
    parser.add_argument("--payment-webhooks-days", type=int, default=90)
    parser.add_argument("--aws-webhooks-days", type=int, default=30)
    parser.add_argument("--confirmations-days", type=int, default=1)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    dry_run = not args.apply

    day_values = {
        "infrastructure_logs": args.infra_days,
        "execution_logs": args.execution_days,
        "triggered_alerts": args.alerts_days,
        "payment_webhook_events": args.payment_webhooks_days,
        "aws_webhook_events": args.aws_webhooks_days,
        "action_confirmations": args.confirmations_days,
    }
    for name, days in day_values.items():
        if days < 1:
            parser.error(f"Retention days for {name} must be >= 1.")

    rules = tuple(
        RetentionRule(rule.table, rule.column, day_values[rule.table])
        for rule in DEFAULT_RULES
    )

    summary = prune_retention(rules, dry_run=dry_run)
    output = {
        "mode": "dry_run" if dry_run else "apply",
        "tables": summary,
    }
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
