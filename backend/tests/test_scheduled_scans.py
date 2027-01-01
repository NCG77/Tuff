"""Unit tests for backend/scheduled_scan.py and backend/scan_runner.py."""

from datetime import timedelta
import os
import sys
import threading
import time
import uuid
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.dialects import postgresql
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
        assert s_ok.lease_owner is None
        assert s_ok.lease_expires_at is None

        s_fail = db.get(ScanSchedule, "sched-fail")
        assert s_fail.last_status == "failed"
        assert "Simulated AWS outage" in (s_fail.last_error or "")
        assert s_fail.next_run_at > now + timedelta(days=6)
        assert s_fail.lease_owner is None
        assert s_fail.lease_expires_at is None

        s_free = db.get(ScanSchedule, "sched-free")
        assert s_free.last_status == "skipped"
        assert s_free.lease_owner is None
        assert s_free.lease_expires_at is None

        s_future = db.get(ScanSchedule, "sched-future")
        assert s_future.last_run_at is None


def _make_file_db_factory(tmp_path, name: str = "schedules.db"):
    db_path = tmp_path / name
    engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    Base.metadata.create_all(bind=engine)
    SessionCls = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, SessionCls


def _seed_paid_schedule(
    db,
    *,
    sched_id: str,
    uid: str,
    next_run_at,
    send_digest: bool = False,
    lease_owner=None,
    lease_expires_at=None,
):
    db.add(UserSubscription(user_id=uid, subscription_tier="indie"))
    conn = AwsConnection(
        user_id=uid,
        role_arn=f"arn:aws:iam::123456789012:role/{uid}",
        external_id=f"ext-{uid}-{sched_id}",
        is_default=True,
    )
    db.add(conn)
    db.flush()
    db.add(
        ScanSchedule(
            id=sched_id,
            user_id=uid,
            connection_id=conn.id,
            cadence="daily",
            regions=["us-east-1"],
            enabled=True,
            send_digest=send_digest,
            next_run_at=next_run_at,
            lease_owner=lease_owner,
            lease_expires_at=lease_expires_at,
        )
    )


def test_run_all_eligible_skips_active_lease_and_blocks_overlapping_trigger(tmp_path):
    engine, factory = _make_file_db_factory(tmp_path, "lease_contention.db")
    try:
        now = utcnow()
        with factory() as db:
            _seed_paid_schedule(
                db,
                sched_id="sched-held",
                uid="user-held",
                next_run_at=now - timedelta(minutes=10),
                lease_owner="other-worker",
                lease_expires_at=now + timedelta(minutes=10),
            )
            _seed_paid_schedule(
                db,
                sched_id="sched-due",
                uid="user-due",
                next_run_at=now - timedelta(minutes=5),
            )
            db.commit()

        started = threading.Event()
        release = threading.Event()
        executed: list[str] = []
        exec_lock = threading.Lock()

        def fake_execute_scan(db, uid, connection, region, **kwargs):
            with exec_lock:
                executed.append(uid)
            if uid == "user-due":
                started.set()
                assert release.wait(timeout=5)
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

        first_summary: dict = {}

        def run_first():
            first_summary.update(scheduled_scan.run_all_eligible_scans(session_factory=factory))

        with patch("scheduled_scan.execute_scan", side_effect=fake_execute_scan):
            t1 = threading.Thread(target=run_first)
            t1.start()
            assert started.wait(timeout=5)

            # While batch 1 is actively executing user-due (holding a future lease),
            # a second overlapping trigger must skip both sched-held and sched-due.
            second_summary = scheduled_scan.run_all_eligible_scans(session_factory=factory)
            release.set()
            t1.join(timeout=5)

        assert second_summary["status"] == "ok"
        assert second_summary["succeeded"] == 0
        assert second_summary["results"] == []

        assert first_summary["status"] == "ok"
        assert first_summary["succeeded"] == 1
        assert executed == ["user-due"]

        with factory() as db:
            held = db.get(ScanSchedule, "sched-held")
            assert held.lease_owner == "other-worker"
            assert held.last_run_at is None

            due = db.get(ScanSchedule, "sched-due")
            assert due.last_status == "completed"
            assert due.lease_owner is None
            assert due.lease_expires_at is None
    finally:
        engine.dispose()


def test_run_all_eligible_reclaims_expired_lease(db_factory):
    now = utcnow()
    with db_factory() as db:
        _seed_paid_schedule(
            db,
            sched_id="sched-expired",
            uid="user-expired",
            next_run_at=now - timedelta(minutes=20),
            lease_owner="crashed-worker",
            lease_expires_at=now - timedelta(minutes=1),
        )
        db.commit()

    def fake_execute_scan(db, uid, connection, region, **kwargs):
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
    assert summary["results"][0]["schedule_id"] == "sched-expired"

    with db_factory() as db:
        sched = db.get(ScanSchedule, "sched-expired")
        assert sched.last_status == "completed"
        assert sched.last_run_at is not None
        assert sched.lease_owner is None
        assert sched.lease_expires_at is None


def test_no_open_transaction_during_execute_scan_or_digest_dispatch(tmp_path):
    engine, raw_factory = _make_file_db_factory(tmp_path, "tx_lifecycle.db")
    tracked_sessions = []
    track_lock = threading.Lock()

    class TrackingFactory:
        kw = raw_factory.kw

        def __call__(self):
            sess = raw_factory()
            with track_lock:
                tracked_sessions.append(sess)
            return sess

    tracking_factory = TrackingFactory()

    try:
        now = utcnow()
        with raw_factory() as db:
            _seed_paid_schedule(
                db,
                sched_id="sched-tx",
                uid="user-tx",
                next_run_at=now - timedelta(minutes=5),
                send_digest=True,
            )
            db.commit()

        observed = {"scan_tx": None, "digest_tx": None}

        def fake_execute_scan(db, uid, connection, region, **kwargs):
            with track_lock:
                observed["scan_tx"] = [s.in_transaction() for s in tracked_sessions]
            log = InfrastructureLog(
                scan_id="scan-tx-1",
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

        def fake_dispatch_digest(db, uid, expected_scan_id):
            with track_lock:
                observed["digest_tx"] = [s.in_transaction() for s in tracked_sessions]
            return {"status": "success", "sent": 1, "failed": 0, "scan_id": expected_scan_id}

        with (
            patch("scheduled_scan.execute_scan", side_effect=fake_execute_scan),
            patch("scheduled_scan._dispatch_user_digest", side_effect=fake_dispatch_digest),
        ):
            summary = scheduled_scan.run_all_eligible_scans(session_factory=tracking_factory)

        assert summary["succeeded"] == 1
        assert observed["scan_tx"] is not None
        assert not any(observed["scan_tx"]), f"Open transaction during execute_scan: {observed['scan_tx']}"
        assert observed["digest_tx"] is not None
        assert not any(observed["digest_tx"]), f"Open transaction during _dispatch_user_digest: {observed['digest_tx']}"
    finally:
        engine.dispose()


def test_concurrent_worker_pool_bounded_and_binds_rls_per_worker(tmp_path, monkeypatch):
    engine, factory = _make_file_db_factory(tmp_path, "concurrent_pool.db")
    monkeypatch.setenv("SCHEDULED_SCAN_MAX_WORKERS", "3")
    try:
        now = utcnow()
        tenant_ids = [f"tenant-{i}" for i in range(6)]
        with factory() as db:
            for idx, uid in enumerate(tenant_ids):
                _seed_paid_schedule(
                    db,
                    sched_id=f"sched-{idx}",
                    uid=uid,
                    next_run_at=now - timedelta(minutes=10 - idx),
                )
            db.commit()

        state_lock = threading.Lock()
        active = {"current": 0, "peak": 0}
        rls_calls: list[tuple[int, str]] = []
        original_bind_rls = scheduled_scan.bind_rls_user

        def spy_bind_rls(db, uid):
            with state_lock:
                rls_calls.append((id(db), uid))
            return original_bind_rls(db, uid)

        def fake_execute_scan(db, uid, connection, region, **kwargs):
            with state_lock:
                active["current"] += 1
                active["peak"] = max(active["peak"], active["current"])
            try:
                time.sleep(0.06)
            finally:
                with state_lock:
                    active["current"] -= 1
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

        with (
            patch("scheduled_scan.bind_rls_user", side_effect=spy_bind_rls),
            patch("scheduled_scan.execute_scan", side_effect=fake_execute_scan),
        ):
            summary = scheduled_scan.run_all_eligible_scans(session_factory=factory)

        assert summary["status"] == "ok"
        assert summary["succeeded"] == 6
        assert summary["failed"] == 0
        assert summary["skipped"] == 0
        assert 2 <= active["peak"] <= 3

        bound_uids = {uid for _, uid in rls_calls}
        assert bound_uids == set(tenant_ids)

        with factory() as db:
            for idx in range(6):
                sched = db.get(ScanSchedule, f"sched-{idx}")
                assert sched.last_status == "completed"
                assert sched.lease_owner is None
                assert sched.lease_expires_at is None
    finally:
        engine.dispose()


def test_postgres_claim_query_uses_for_update_skip_locked():
    mock_row = MagicMock(
        id="sched-pg-1",
        user_id="user-pg-1",
        connection_id=7,
        cadence="daily",
        regions=["us-east-1"],
        use_ai=False,
        send_digest=True,
    )
    mock_query = MagicMock()
    mock_query.filter.return_value = mock_query
    mock_query.order_by.return_value = mock_query
    mock_query.with_for_update.return_value = mock_query
    mock_query.all.return_value = [mock_row]

    mock_db = MagicMock()
    mock_db.get_bind.return_value = MagicMock(dialect=postgresql.dialect())
    mock_db.query.return_value = mock_query

    now = utcnow()
    expires = now + timedelta(minutes=15)
    claimed = scheduled_scan._claim_due_schedules(
        mock_db,
        now=now,
        lease_owner="batch-pg-test",
        lease_expires_at=expires,
    )

    mock_query.with_for_update.assert_called_once_with(skip_locked=True)
    assert mock_row.lease_owner == "batch-pg-test"
    assert mock_row.lease_expires_at == expires
    mock_db.commit.assert_called_once()
    assert claimed == [
        {
            "id": "sched-pg-1",
            "user_id": "user-pg-1",
            "connection_id": 7,
            "cadence": "daily",
            "regions": ["us-east-1"],
            "use_ai": False,
            "send_digest": True,
        }
    ]


def test_benchmark_sequential_vs_bounded_concurrent_scans(tmp_path):
    """Benchmark sequential (1 worker) vs bounded concurrent (4 workers) without open transactions."""
    tenant_count = 8
    simulated_io_seconds = 0.05

    def _run_batch(db_name: str, workers: int) -> tuple[float, bool]:
        engine, raw_factory = _make_file_db_factory(tmp_path, db_name)
        tracked = []
        lock = threading.Lock()
        any_open_tx = {"found": False}

        class TrackingFactory:
            kw = raw_factory.kw

            def __call__(self):
                sess = raw_factory()
                with lock:
                    tracked.append(sess)
                return sess

        try:
            now = utcnow()
            with raw_factory() as db:
                for i in range(tenant_count):
                    _seed_paid_schedule(
                        db,
                        sched_id=f"bench-{i}",
                        uid=f"bench-user-{i}",
                        next_run_at=now - timedelta(minutes=5),
                    )
                db.commit()

            def fake_execute_scan(db, uid, connection, region, **kwargs):
                with lock:
                    claim_sess = tracked[0]
                    if claim_sess.in_transaction() or db.in_transaction():
                        any_open_tx["found"] = True
                time.sleep(simulated_io_seconds)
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

            start = time.perf_counter()
            with patch("scheduled_scan.execute_scan", side_effect=fake_execute_scan):
                summary = scheduled_scan.run_all_eligible_scans(
                    session_factory=TrackingFactory(),
                    max_workers=workers,
                )
            elapsed = time.perf_counter() - start
            assert summary["succeeded"] == tenant_count
            return elapsed, any_open_tx["found"]
        finally:
            engine.dispose()

    seq_elapsed, seq_open_tx = _run_batch("bench_seq.db", workers=1)
    conc_elapsed, conc_open_tx = _run_batch("bench_conc.db", workers=4)

    assert not seq_open_tx
    assert not conc_open_tx
    assert conc_elapsed < seq_elapsed * 0.6, (
        f"Expected bounded concurrent batch ({conc_elapsed:.3f}s) to be significantly "
        f"faster than sequential ({seq_elapsed:.3f}s)"
    )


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


@pytest.fixture()
def schedule_api():
    from fastapi.testclient import TestClient

    from app import app
    from db import get_db
    from security import get_current_user

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionCls = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    active_user = {"uid": f"sched-user-{uuid.uuid4().hex[:8]}"}

    def _override_get_db():
        db = SessionCls()
        try:
            yield db
        finally:
            db.close()

    def _override_current_user():
        return {"uid": active_user["uid"], "email": f"{active_user['uid']}@example.com"}

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_user] = _override_current_user

    try:
        yield {
            "client": TestClient(app),
            "active_user": active_user,
            "session_cls": SessionCls,
        }
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_create_schedule_explicit_connection_id_and_default_fallback(schedule_api):
    client = schedule_api["client"]
    uid = schedule_api["active_user"]["uid"]
    SessionCls = schedule_api["session_cls"]

    with SessionCls() as db:
        db.add(UserSubscription(user_id=uid, subscription_tier="indie"))
        default_conn = AwsConnection(
            user_id=uid,
            role_arn="arn:aws:iam::111111111111:role/DefaultAudit",
            external_id=f"ext-default-{uid}",
            account_alias="Production",
            is_default=True,
        )
        secondary_conn = AwsConnection(
            user_id=uid,
            role_arn="arn:aws:iam::222222222222:role/StagingAudit",
            external_id=f"ext-secondary-{uid}",
            account_alias="Staging",
            is_default=False,
        )
        db.add_all([default_conn, secondary_conn])
        db.commit()
        default_id = default_conn.id
        secondary_id = secondary_conn.id

    # Explicit connection_id targets the chosen account
    res_explicit = client.post(
        "/api/schedules",
        json={
            "connection_id": secondary_id,
            "cadence": "weekly",
            "regions": ["us-west-2"],
            "use_ai": False,
            "send_digest": True,
            "enabled": True,
        },
    )
    assert res_explicit.status_code == 200, res_explicit.text
    sched_explicit = res_explicit.json()["schedule"]
    assert sched_explicit["connection_id"] == secondary_id
    assert sched_explicit["cadence"] == "weekly"
    assert sched_explicit["enabled"] is True

    # Omitting connection_id falls back to the caller's default configured AwsConnection
    res_default = client.post(
        "/api/schedules",
        json={
            "cadence": "daily",
            "regions": ["us-east-1"],
            "use_ai": False,
            "send_digest": False,
            "enabled": True,
        },
    )
    assert res_default.status_code == 200, res_default.text
    sched_default = res_default.json()["schedule"]
    assert sched_default["connection_id"] == default_id
    assert sched_default["cadence"] == "daily"
    assert sched_default["enabled"] is True


def test_create_schedule_missing_default_returns_400_and_cross_tenant_connection_returns_404(schedule_api):
    client = schedule_api["client"]
    uid = schedule_api["active_user"]["uid"]
    other_uid = f"other-{uuid.uuid4().hex[:8]}"
    SessionCls = schedule_api["session_cls"]

    with SessionCls() as db:
        db.add_all([
            UserSubscription(user_id=uid, subscription_tier="indie"),
            UserSubscription(user_id=other_uid, subscription_tier="indie"),
        ])
        # Unconfigured placeholder for uid (no role_arn)
        db.add(
            AwsConnection(
                user_id=uid,
                role_arn=None,
                external_id=f"ext-placeholder-{uid}",
                is_default=True,
            )
        )
        other_conn = AwsConnection(
            user_id=other_uid,
            role_arn="arn:aws:iam::333333333333:role/OtherTenant",
            external_id=f"ext-other-{other_uid}",
            is_default=True,
        )
        db.add(other_conn)
        db.commit()
        other_conn_id = other_conn.id

    # Missing configured default connection -> HTTP 400
    res_missing = client.post(
        "/api/schedules",
        json={"cadence": "daily", "regions": ["us-east-1"]},
    )
    assert res_missing.status_code == 400

    # Explicit connection_id belonging to another tenant -> HTTP 404
    res_cross = client.post(
        "/api/schedules",
        json={"connection_id": other_conn_id, "cadence": "daily", "regions": ["us-east-1"]},
    )
    assert res_cross.status_code == 404


def test_patch_schedule_pause_resume_advances_past_next_run_and_enforces_tenant_isolation(schedule_api):
    client = schedule_api["client"]
    active_user = schedule_api["active_user"]
    owner_uid = active_user["uid"]
    other_uid = f"other-{uuid.uuid4().hex[:8]}"
    SessionCls = schedule_api["session_cls"]

    with SessionCls() as db:
        db.add_all([
            UserSubscription(user_id=owner_uid, subscription_tier="indie"),
            UserSubscription(user_id=other_uid, subscription_tier="indie"),
        ])
        conn = AwsConnection(
            user_id=owner_uid,
            role_arn="arn:aws:iam::444444444444:role/OwnerAudit",
            external_id=f"ext-owner-{owner_uid}",
            is_default=True,
        )
        db.add(conn)
        db.flush()
        past_run = utcnow() - timedelta(days=3)
        future_run = utcnow() + timedelta(days=2)
        sched_past = ScanSchedule(
            id="sched-patch-past",
            user_id=owner_uid,
            connection_id=conn.id,
            cadence="daily",
            regions=["us-east-1"],
            enabled=True,
            next_run_at=past_run,
        )
        sched_future = ScanSchedule(
            id="sched-patch-future",
            user_id=owner_uid,
            connection_id=conn.id,
            cadence="weekly",
            regions=["eu-west-1"],
            enabled=False,
            next_run_at=future_run,
        )
        db.add_all([sched_past, sched_future])
        db.commit()

    # Pause an active schedule
    res_pause = client.patch("/api/schedules/sched-patch-past", json={"enabled": False})
    assert res_pause.status_code == 200, res_pause.text
    assert res_pause.json()["schedule"]["enabled"] is False

    # Resume a paused schedule whose next_run_at is in the past -> advances next_run_at
    before_resume = utcnow()
    res_resume = client.patch("/api/schedules/sched-patch-past", json={"enabled": True})
    assert res_resume.status_code == 200, res_resume.text
    assert res_resume.json()["schedule"]["enabled"] is True

    with SessionCls() as db:
        refreshed_past = db.get(ScanSchedule, "sched-patch-past")
        assert refreshed_past.enabled is True
        assert refreshed_past.next_run_at > before_resume + timedelta(hours=23)

    # Resume a paused schedule whose next_run_at is still in the future -> preserves next_run_at
    res_resume_future = client.patch("/api/schedules/sched-patch-future", json={"enabled": True})
    assert res_resume_future.status_code == 200, res_resume_future.text
    with SessionCls() as db:
        refreshed_future = db.get(ScanSchedule, "sched-patch-future")
        assert refreshed_future.enabled is True
        assert abs((refreshed_future.next_run_at - future_run).total_seconds()) < 2

    # Cross-tenant PATCH must return 404 and leave owner's schedule untouched
    active_user["uid"] = other_uid
    res_cross = client.patch("/api/schedules/sched-patch-past", json={"enabled": False})
    assert res_cross.status_code == 404
    with SessionCls() as db:
        still_enabled = db.get(ScanSchedule, "sched-patch-past")
        assert still_enabled.enabled is True

