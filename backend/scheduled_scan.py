"""Run a read-only scan for one paid workspace from a trusted cron job."""

import argparse
import asyncio
import json

from app import (
    ScanRequest,
    _active_connection,
    analyze_infrastructure,
    _dispatch_digest,
    validate_startup_security,
)
from db import SessionLocal, UserSubscription, init_db, set_rls_user_context


def run_scheduled_scan(db, uid: str, send_digest: bool = False) -> str:
    set_rls_user_context(db, uid)
    subscription = db.query(UserSubscription).filter_by(user_id=uid).first()
    if not subscription or subscription.effective_tier not in {"indie", "startup", "agency", "pro"}:
        raise ValueError("Scheduled scans require an active paid plan.")
    connection = _active_connection(db, uid)
    if not connection:
        raise ValueError("A saved default AWS role is required.")

    request = ScanRequest(role_arn=connection.role_arn, region=connection.region, use_ai=False)
    user = {"uid": uid}
    response = analyze_infrastructure(request, current_user=user, db=db)
    scan_id = json.loads(response.body)["scan_id"]
    if send_digest:
        set_rls_user_context(db, uid)
        result = asyncio.run(_dispatch_digest(db, uid, expected_scan_id=scan_id))
        if json.loads(result.body)["failed"]:
            raise RuntimeError("One or more digest deliveries failed.")
    return scan_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user-id", required=True, help="Firebase UID of the workspace owner")
    parser.add_argument("--digest", action="store_true", help="Deliver the summary to enabled channels")
    args = parser.parse_args()
    validate_startup_security()
    init_db()
    with SessionLocal() as db:
        print(run_scheduled_scan(db, args.user_id, args.digest))


if __name__ == "__main__":
    main()
