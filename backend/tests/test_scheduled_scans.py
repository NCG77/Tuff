"""Unit tests for backend/scheduled_scan.py and backend/scan_runner.py."""

from datetime import timedelta
import os
import sys
import uuid
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import scan_runner
import scheduled_scan
from db import (
    AwsConnection,
    Base,
    InfrastructureLog,
    ScanSchedule,
    UserSubscription,
    utcnow,
)


@pytest.fixture()
def db_factory():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionCls = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    try:
        yield SessionCls
    finally:
        engine.dispose()


def test_single_scheduled_scan_requires_paid_tier_and_default_role(db_factory):
    uid = f"user-{uuid.uuid4().hex[:8]}"
    with db_factory() as db:
        db.add(UserSubscription(user_id=uid, subscription_tier="free"))
        db.commit()
        with pytest.raises(ValueError, match="paid"):
            scheduled_scan.run_scheduled_scan(db, uid)

        sub = db.get(UserSubscription, uid)
        sub.subscription_tier = "indie"
        db.commit()
        with pytest.raises(ValueError, match="default AWS role"):
            scheduled_scan.run_scheduled_scan(db, uid)

        role = "arn:aws:iam::123456789012:role/ScheduledAudit"
        db.add(AwsConnection(user_id=uid, role_arn=role, external_id="ext-1", is_default=True))
        db.commit()

        mock_engine = MagicMock()
        mock_engine.execute_full_scan.return_value = [
            {
                "resource_id": "i-idle-1",
                "resource_type": "EC2",
                "issue": "Idle Instance",
                "severity": "medium",
                "region": "us-east-1",
                "estimated_monthly_cost": 30.0,
                "recommendation": "Stop instance.",
                "metrics": {"cpu_avg": 1.2, "instance_type": "t3.medium"},
            }
        ]
        mock_engine.scan_public_s3.return_value = []
        mock_engine.scan_s3_hardening.return_value = []

        with patch("scan_runner.AWSEngine", return_value=mock_engine):
            scan_id = scheduled_scan.run_scheduled_scan(db, uid, send_digest=False)

        log = db.query(InfrastructureLog).filter_by(scan_id=scan_id).one()
        assert log.role_arn == role
        assert log.findings_count == 1
        stored = log.findings[0]
        assert "explanation" in stored
        assert "business_impact" in stored
        assert "recommended_action" in stored
        assert "metrics" in stored
        assert stored["actionable"] is True
        assert not db.get(UserSubscription, uid).ai_used


def test_run_all_eligible_isolates_errors_and_advances_next_run_at(db_factory):
    now = utcnow()
    uid_ok = "user-ok"
    uid_fail = "user-fail"
    uid_free = "user-free"
    uid_future = "user-future"

    with db_factory() as db:
        db.add_all([
            UserSubscription(user_id=uid_ok, subscription_tier="indie"),
            UserSubscription(user_id=uid_fail, subscription_tier="startup"),
            UserSubscription(user_id=uid_free, subscription_tier="free"),
            UserSubscription(user_id=uid_future, subscription_tier="agency"),
        ])
        c_ok = AwsConnection(user_id=uid_ok, role_arn="arn:aws:iam::111111111111:role/Ok", external_id="e1", is_default=True)
        c_fail = AwsConnection(user_id=uid_fail, role_arn="arn:aws:iam::222222222222:role/Fail", external_id="e2", is_default=True)
        c_free = AwsConnection(user_id=uid_free, role_arn="arn:aws:iam::333333333333:role/Free", external_id="e3", is_default=True)
        c_future = AwsConnection(user_id=uid_future, role_arn="arn:aws:iam::444444444444:role/Fut", external_id="e4", is_default=True)
        db.add_all([c_ok, c_fail, c_free, c_future])
        db.flush()

        db.add_all([
            ScanSchedule(
                id="sched-ok", user_id=uid_ok, connection_id=c_ok.id,
                cadence="daily", regions=["us-east-1"], enabled=True,
                send_digest=False, next_run_at=now - timedelta(minutes=5),
            ),
            ScanSchedule(
                id="sched-fail", user_id=uid_fail, connection_id=c_fail.id,
                cadence="weekly", regions=["us-west-2"], enabled=True,
                send_digest=False, next_run_at=now - timedelta(minutes=10),
            ),
            ScanSchedule(
                id="sched-free", user_id=uid_free, connection_id=c_free.id,
                cadence="daily", regions=["us-east-1"], enabled=True,
                send_digest=False, next_run_at=now - timedelta(minutes=15),
            ),
            ScanSchedule(
                id="sched-future", user_id=uid_future, connection_id=c_future.id,
                cadence="daily", regions=["us-east-1"], enabled=True,
                send_digest=False, next_run_at=now + timedelta(days=1),
            ),
        ])
        db.commit()

    def fake_execute_scan(db, uid, connection, region, **kwargs):
        if uid == uid_fail:
            raise RuntimeError("Simulated AWS outage")
        log = InfrastructureLog(
            scan_id=f"scan-{uid}",
            user_id=uid,
            role_arn=connection.role_arn,
            region=region,
            findings=[],
            findings_count=0,
            status="completed",
        )
        db.add(log)
        db.commit()
        return {"scan_id": log.scan_id}

    with patch("scheduled_scan.execute_scan", side_effect=fake_execute_scan):
        summary = scheduled_scan.run_all_eligible_scans(session_factory=db_factory)

    assert summary["status"] == "ok"
    assert summary["succeeded"] == 1
    assert summary["failed"] == 1
    assert summary["skipped"] == 1

    with db_factory() as db:
        s_ok = db.get(ScanSchedule, "sched-ok")
        assert s_ok.last_status == "completed"
        assert s_ok.last_run_at is not None
        assert s_ok.next_run_at > now + timedelta(hours=23)

        s_fail = db.get(ScanSchedule, "sched-fail")
        assert s_fail.last_status == "failed"
        assert "Simulated AWS outage" in (s_fail.last_error or "")
        assert s_fail.next_run_at > now + timedelta(days=6)

        s_free = db.get(ScanSchedule, "sched-free")
        assert s_free.last_status == "skipped"

        s_future = db.get(ScanSchedule, "sched-future")
        assert s_future.last_run_at is None


def test_run_all_eligible_skips_when_advisory_lock_held(db_factory):
    with patch("scheduled_scan._try_advisory_lock", return_value=False):
        summary = scheduled_scan.run_all_eligible_scans(session_factory=db_factory)
    assert summary["status"] == "skipped"
    assert summary["reason"] == "already_running"


def test_scan_runner_non_ec2_cpu_is_none_and_quota_refund(db_factory):
    uid = "user-quota"
    with db_factory() as db:
        db.add(UserSubscription(user_id=uid, subscription_tier="free", ai_used=14, ai_month=utcnow().strftime("%Y-%m")))
        conn = AwsConnection(user_id=uid, role_arn="arn:aws:iam::123456789012:role/Q", external_id="eq", is_default=True)
        db.add(conn)
        db.commit()

        ebs_finding = {
            "resource_id": "vol-1",
            "resource_type": "EBS_Volume",
            "issue": "Unattached Volume",
            "severity": "high",
            "region": "us-east-1",
            "estimated_monthly_cost": 16.0,
            "recommendation": "Delete volume.",
            "metrics": {"size_gb": 200},
        }
        res = scan_runner.execute_scan(
            db,
            uid,
            conn,
            "us-east-1",
            use_ai=True,
            region_scanner=lambda c, r: [ebs_finding],
            global_scanner=lambda c: [],
            ai_is_configured=lambda: True,
            ai_explainer=lambda f: (_ for _ in ()).throw(RuntimeError("transient error")),
        )
        assert res["data"][0]["cpu"] is None
        assert res["degraded_count"] == 1
        # Failed AI explanation refunded the reserved unit!
        assert db.get(UserSubscription, uid).ai_used == 14
