"""Run read-only AWS scans and optional digests from a trusted scheduler or cron job."""

from __future__ import annotations

import argparse
import concurrent.futures
import logging
import os
import uuid
from datetime import datetime, timedelta

from sqlalchemy import update
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from db import (
    AwsConnection,
    ScanSchedule,
    SessionLocal,
    UserSubscription,
    bind_rls_user,
    init_db,
    utcnow,
)
from redaction import redact_secrets_in_text
from scan_runner import execute_scan, normalize_tier
from security import validate_startup_security

logger = logging.getLogger(__name__)

_PAID_SCHEDULE_TIERS = {"indie", "startup", "agency"}
_DEFAULT_MAX_WORKERS = 4
_DEFAULT_LEASE_SECONDS = 900


def _get_positive_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError:
        logger.warning("Invalid %s=%r; falling back to %d.", name, raw, default)
        return default
    if parsed <= 0:
        logger.warning("Non-positive %s=%r; falling back to %d.", name, raw, default)
        return default
    return parsed


def _get_max_workers(override: int | None = None) -> int:
    if override is not None:
        return max(1, int(override))
    return _get_positive_int_env("SCHEDULED_SCAN_MAX_WORKERS", _DEFAULT_MAX_WORKERS)


def _get_lease_seconds(override: int | None = None) -> int:
    if override is not None:
        return max(1, int(override))
    return _get_positive_int_env("SCHEDULED_SCAN_LEASE_SECONDS", _DEFAULT_LEASE_SECONDS)


def _session_dialect_name(db: Session) -> str | None:
    try:
        bind = db.get_bind()
    except Exception:
        bind = getattr(db, "bind", None)
    return bind.dialect.name if bind is not None else None


def _uses_static_pool(factory) -> bool:
    bind = getattr(factory, "kw", {}).get("bind")
    if bind is None:
        return False
    return isinstance(getattr(bind, "pool", None), StaticPool)


def _end_read_transaction(db: Session) -> None:
    in_tx = getattr(db, "in_transaction", None)
    if callable(in_tx) and in_tx():
        db.rollback()


def _active_connection(
    db: Session, uid: str, connection_id: int | None = None
) -> AwsConnection | None:
    query = db.query(AwsConnection).filter(
        AwsConnection.user_id == uid,
        AwsConnection.role_arn.isnot(None),
        AwsConnection.role_arn != "",
    )
    if connection_id is not None:
        return query.filter(AwsConnection.id == connection_id).first()
    return (
        query.filter(AwsConnection.is_default == True)  # noqa: E712
        .order_by(AwsConnection.updated_at.desc())
        .first()
    )


def _dispatch_user_digest(db: Session, uid: str, expected_scan_id: str) -> dict:
    from app import _dispatch_digest

    return _dispatch_digest(db, uid, expected_scan_id=expected_scan_id)


def run_scheduled_scan(
    db: Session,
    uid: str,
    send_digest: bool = False,
    *,
    connection_id: int | None = None,
    region: str | None = None,
    use_ai: bool = False,
) -> str:
    """Run a single workspace scan via ``scan_runner`` without invoking FastAPI routes."""
    bind_rls_user(db, uid)
    subscription = db.query(UserSubscription).filter_by(user_id=uid).first()
    effective = normalize_tier(subscription.effective_tier if subscription else "free")
    if effective not in _PAID_SCHEDULE_TIERS:
        raise ValueError("Scheduled scans require an active paid plan.")

    connection = _active_connection(db, uid, connection_id=connection_id)
    if not connection:
        raise ValueError("A saved default AWS role is required.")

    target_region = region or connection.region or "us-east-1"
    # Detach connection and end the read-only transaction before external I/O so no
    # DB session remains idle in transaction during AWS or LLM calls.
    try:
        db.expunge(connection)
    except Exception:
        pass
    _end_read_transaction(db)

    result = execute_scan(
        db,
        uid,
        connection,
        target_region,
        use_ai=use_ai,
    )
    scan_id = result["scan_id"]
    if send_digest:
        _end_read_transaction(db)
        bind_rls_user(db, uid)
        digest_result = _dispatch_user_digest(db, uid, expected_scan_id=scan_id)
        if digest_result.get("failed"):
            raise RuntimeError("One or more digest deliveries failed.")
    return scan_id


def _next_run_for_cadence(cadence: str, now) -> object:
    if (cadence or "").strip().lower() == "weekly":
        return now + timedelta(days=7)
    return now + timedelta(days=1)


def _claim_due_schedules(
    db: Session,
    *,
    now: datetime,
    lease_owner: str,
    lease_expires_at: datetime,
) -> list[dict]:
    """Atomically claim enabled due schedules with null or expired leases and commit."""
    due_conditions = (
        ScanSchedule.enabled == True,  # noqa: E712
        (ScanSchedule.next_run_at.is_(None)) | (ScanSchedule.next_run_at <= now),
        (ScanSchedule.lease_expires_at.is_(None))
        | (ScanSchedule.lease_expires_at <= now),
    )

    if _session_dialect_name(db) == "postgresql":
        rows = (
            db.query(ScanSchedule)
            .filter(*due_conditions)
            .order_by(ScanSchedule.next_run_at.asc())
            .with_for_update(skip_locked=True)
            .all()
        )
        for row in rows:
            row.lease_owner = lease_owner
            row.lease_expires_at = lease_expires_at
    else:
        update_result = db.execute(
            update(ScanSchedule)
            .where(*due_conditions)
            .values(
                lease_owner=lease_owner,
                lease_expires_at=lease_expires_at,
            )
        )
        if update_result.rowcount == 0:
            db.commit()
            return []
        rows = (
            db.query(ScanSchedule)
            .filter(ScanSchedule.lease_owner == lease_owner)
            .order_by(ScanSchedule.next_run_at.asc())
            .all()
        )

    claimed_items = [
        {
            "id": row.id,
            "user_id": row.user_id,
            "connection_id": row.connection_id,
            "cadence": row.cadence,
            "regions": list(row.regions or ["us-east-1"]),
            "use_ai": bool(row.use_ai),
            "send_digest": bool(row.send_digest),
        }
        for row in rows
    ]
    db.commit()
    return claimed_items


def _execute_claimed_schedule(
    factory,
    item: dict,
    *,
    send_digest_override: bool | None = None,
) -> tuple[str, dict]:
    """Execute one claimed schedule in an isolated tenant-bound session and release its lease."""
    sched_id = item["id"]
    uid = item["user_id"]
    deliver = (
        item["send_digest"] if send_digest_override is None else send_digest_override
    )
    regions = item["regions"]
    target_region = "all" if "all" in regions or len(regions) > 1 else regions[0]

    with factory() as user_db:
        bind_rls_user(user_db, uid)
        try:
            scan_id = run_scheduled_scan(
                user_db,
                uid,
                send_digest=deliver,
                connection_id=item["connection_id"],
                region=target_region,
                use_ai=item["use_ai"],
            )
            bind_rls_user(user_db, uid)
            schedule = user_db.get(ScanSchedule, sched_id)
            if schedule is not None:
                run_time = utcnow()
                schedule.last_run_at = run_time
                schedule.next_run_at = _next_run_for_cadence(item["cadence"], run_time)
                schedule.last_status = "completed"
                schedule.last_error = None
                schedule.lease_owner = None
                schedule.lease_expires_at = None
                user_db.commit()
            return "succeeded", {
                "schedule_id": sched_id,
                "user_id": uid,
                "status": "completed",
                "scan_id": scan_id,
            }
        except ValueError as exc:
            user_db.rollback()
            bind_rls_user(user_db, uid)
            schedule = user_db.get(ScanSchedule, sched_id)
            if schedule is not None:
                run_time = utcnow()
                schedule.last_run_at = run_time
                schedule.next_run_at = _next_run_for_cadence(item["cadence"], run_time)
                schedule.last_status = "skipped"
                schedule.last_error = redact_secrets_in_text(str(exc))[:500]
                schedule.lease_owner = None
                schedule.lease_expires_at = None
                user_db.commit()
            return "skipped", {
                "schedule_id": sched_id,
                "user_id": uid,
                "status": "skipped",
                "error": str(exc),
            }
        except Exception as exc:
            user_db.rollback()
            logger.warning(
                "Scheduled scan %s for user %s failed: %s",
                sched_id,
                uid,
                redact_secrets_in_text(str(exc)),
            )
            try:
                bind_rls_user(user_db, uid)
                schedule = user_db.get(ScanSchedule, sched_id)
                if schedule is not None:
                    run_time = utcnow()
                    schedule.last_run_at = run_time
                    schedule.next_run_at = _next_run_for_cadence(
                        item["cadence"], run_time
                    )
                    schedule.last_status = "failed"
                    schedule.last_error = redact_secrets_in_text(str(exc))[:500]
                    schedule.lease_owner = None
                    schedule.lease_expires_at = None
                    user_db.commit()
            except Exception:
                user_db.rollback()
            return "failed", {
                "schedule_id": sched_id,
                "user_id": uid,
                "status": "failed",
                "error": type(exc).__name__,
            }


def run_all_eligible_scans(
    *,
    session_factory=None,
    send_digest_override: bool | None = None,
    max_workers: int | None = None,
    lease_seconds: int | None = None,
) -> dict:
    """Claim due ``ScanSchedule`` rows with atomic leases and execute them in a bounded worker pool."""
    factory = session_factory or SessionLocal
    now = utcnow()
    lease_duration = _get_lease_seconds(lease_seconds)
    lease_owner = f"batch-{uuid.uuid4().hex}"
    lease_expires_at = now + timedelta(seconds=lease_duration)

    with factory() as claim_db:
        claimed_items = _claim_due_schedules(
            claim_db,
            now=now,
            lease_owner=lease_owner,
            lease_expires_at=lease_expires_at,
        )

    if not claimed_items:
        return {
            "status": "ok",
            "succeeded": 0,
            "failed": 0,
            "skipped": 0,
            "results": [],
        }

    worker_limit = _get_max_workers(max_workers)
    effective_workers = (
        1 if _uses_static_pool(factory) else min(worker_limit, len(claimed_items))
    )

    if effective_workers <= 1:
        outcomes = [
            _execute_claimed_schedule(
                factory, item, send_digest_override=send_digest_override
            )
            for item in claimed_items
        ]
    else:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=effective_workers,
            thread_name_prefix="tuff-sched-scan",
        ) as executor:
            futures = [
                executor.submit(
                    _execute_claimed_schedule,
                    factory,
                    item,
                    send_digest_override=send_digest_override,
                )
                for item in claimed_items
            ]
            outcomes = [future.result() for future in futures]

    succeeded = 0
    failed = 0
    skipped = 0
    results: list[dict] = []
    for bucket, payload in outcomes:
        if bucket == "succeeded":
            succeeded += 1
        elif bucket == "skipped":
            skipped += 1
        else:
            failed += 1
        results.append(payload)

    return {
        "status": "ok",
        "succeeded": succeeded,
        "failed": failed,
        "skipped": skipped,
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--user-id", help="Firebase UID of the workspace owner")
    group.add_argument(
        "--all-eligible", action="store_true", help="Run all enabled due schedules"
    )
    parser.add_argument(
        "--digest", action="store_true", help="Deliver the summary to enabled channels"
    )
    args = parser.parse_args()
    validate_startup_security()
    init_db()
    if args.all_eligible:
        print(
            run_all_eligible_scans(send_digest_override=True if args.digest else None)
        )
        return
    with SessionLocal() as db:
        print(run_scheduled_scan(db, args.user_id, args.digest))


if __name__ == "__main__":
    main()
