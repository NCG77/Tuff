"""Run read-only AWS scans and optional digests from a trusted scheduler or cron job."""

from __future__ import annotations

import argparse
import logging
from datetime import timedelta
from typing import Optional

from sqlalchemy import text
from sqlalchemy.orm import Session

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

# Fixed PostgreSQL advisory lock ID preventing overlapping batch runs across workers.
_ADVISORY_LOCK_KEY = 0x545546465343414E  # "TUFFSCAN"
_PAID_SCHEDULE_TIERS = {"indie", "startup", "agency"}


def _try_advisory_lock(db: Session) -> bool:
    try:
        bind = db.get_bind()
    except Exception:
        bind = getattr(db, "bind", None)
    if bind is None or bind.dialect.name != "postgresql":
        return True
    acquired = db.execute(
        text("SELECT pg_try_advisory_lock(:key)"), {"key": _ADVISORY_LOCK_KEY}
    ).scalar()
    return bool(acquired)


def _release_advisory_lock(db: Session) -> None:
    try:
        bind = db.get_bind()
    except Exception:
        bind = getattr(db, "bind", None)
    if bind is None or bind.dialect.name != "postgresql":
        return
    try:
        db.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": _ADVISORY_LOCK_KEY})
    except Exception:
        logger.warning("Failed to release scheduled-scan advisory lock")


def _active_connection(db: Session, uid: str, connection_id: Optional[int] = None) -> Optional[AwsConnection]:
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
    connection_id: Optional[int] = None,
    region: Optional[str] = None,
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
    result = execute_scan(
        db,
        uid,
        connection,
        target_region,
        use_ai=use_ai,
    )
    scan_id = result["scan_id"]
    if send_digest:
        bind_rls_user(db, uid)
        digest_result = _dispatch_user_digest(db, uid, expected_scan_id=scan_id)
        if digest_result.get("failed"):
            raise RuntimeError("One or more digest deliveries failed.")
    return scan_id


def _next_run_for_cadence(cadence: str, now) -> object:
    if (cadence or "").strip().lower() == "weekly":
        return now + timedelta(days=7)
    return now + timedelta(days=1)


def run_all_eligible_scans(
    *,
    session_factory=None,
    send_digest_override: Optional[bool] = None,
) -> dict:
    """Execute every enabled due ``ScanSchedule`` with Postgres advisory locking and error isolation."""
    factory = session_factory or SessionLocal
    now = utcnow()
    succeeded = 0
    failed = 0
    skipped = 0
    results: list[dict] = []

    with factory() as lock_db:
        if not _try_advisory_lock(lock_db):
            logger.info("Scheduled scan batch skipped: advisory lock already held.")
            return {
                "status": "skipped",
                "reason": "already_running",
                "succeeded": 0,
                "failed": 0,
                "skipped": 0,
                "results": [],
            }
        try:
            due_rows = (
                lock_db.query(ScanSchedule)
                .filter(
                    ScanSchedule.enabled == True,  # noqa: E712
                    (ScanSchedule.next_run_at.is_(None)) | (ScanSchedule.next_run_at <= now),
                )
                .order_by(ScanSchedule.next_run_at.asc())
                .all()
            )
            due_items = [
                {
                    "id": row.id,
                    "user_id": row.user_id,
                    "connection_id": row.connection_id,
                    "cadence": row.cadence,
                    "regions": list(row.regions or ["us-east-1"]),
                    "use_ai": bool(row.use_ai),
                    "send_digest": bool(row.send_digest),
                }
                for row in due_rows
            ]

            for item in due_items:
                sched_id = item["id"]
                uid = item["user_id"]
                deliver = item["send_digest"] if send_digest_override is None else send_digest_override
                regions = item["regions"]
                target_region = "all" if "all" in regions or len(regions) > 1 else regions[0]

                with factory() as user_db:
                    try:
                        scan_id = run_scheduled_scan(
                            user_db,
                            uid,
                            send_digest=deliver,
                            connection_id=item["connection_id"],
                            region=target_region,
                            use_ai=item["use_ai"],
                        )
                        schedule = user_db.get(ScanSchedule, sched_id)
                        if schedule is not None:
                            run_time = utcnow()
                            schedule.last_run_at = run_time
                            schedule.next_run_at = _next_run_for_cadence(item["cadence"], run_time)
                            schedule.last_status = "completed"
                            schedule.last_error = None
                            user_db.commit()
                        succeeded += 1
                        results.append({"schedule_id": sched_id, "user_id": uid, "status": "completed", "scan_id": scan_id})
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
                            user_db.commit()
                        skipped += 1
                        results.append({"schedule_id": sched_id, "user_id": uid, "status": "skipped", "error": str(exc)})
                    except Exception as exc:
                        user_db.rollback()
                        logger.warning(
                            "Scheduled scan %s for user %s failed: %s",
                            sched_id, uid, redact_secrets_in_text(str(exc)),
                        )
                        try:
                            bind_rls_user(user_db, uid)
                            schedule = user_db.get(ScanSchedule, sched_id)
                            if schedule is not None:
                                run_time = utcnow()
                                schedule.last_run_at = run_time
                                schedule.next_run_at = _next_run_for_cadence(item["cadence"], run_time)
                                schedule.last_status = "failed"
                                schedule.last_error = redact_secrets_in_text(str(exc))[:500]
                                user_db.commit()
                        except Exception:
                            user_db.rollback()
                        failed += 1
                        results.append({"schedule_id": sched_id, "user_id": uid, "status": "failed", "error": type(exc).__name__})

            return {
                "status": "ok",
                "succeeded": succeeded,
                "failed": failed,
                "skipped": skipped,
                "results": results,
            }
        finally:
            _release_advisory_lock(lock_db)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--user-id", help="Firebase UID of the workspace owner")
    group.add_argument("--all-eligible", action="store_true", help="Run all enabled due schedules")
    parser.add_argument("--digest", action="store_true", help="Deliver the summary to enabled channels")
    args = parser.parse_args()
    validate_startup_security()
    init_db()
    if args.all_eligible:
        print(run_all_eligible_scans(send_digest_override=True if args.digest else None))
        return
    with SessionLocal() as db:
        print(run_scheduled_scan(db, args.user_id, args.digest))


if __name__ == "__main__":
    main()
