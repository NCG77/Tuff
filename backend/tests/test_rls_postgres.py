"""PostgreSQL Row-Level Security integration tests.

Runs against a real PostgreSQL instance when ``TEST_POSTGRES_URL`` is set
(for example in CI with ``services: postgres:16``). Skips cleanly otherwise.
"""

from __future__ import annotations

from datetime import timedelta
import os
import sys

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import apply_rls  # noqa: E402
import db as db_module  # noqa: E402

TEST_POSTGRES_URL = os.getenv("TEST_POSTGRES_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not TEST_POSTGRES_URL,
    reason="TEST_POSTGRES_URL is not set; skipping PostgreSQL RLS integration tests.",
)


@pytest.fixture(scope="module")
def pg_owner_engine():
    url = db_module.normalize_database_url(TEST_POSTGRES_URL)
    engine = create_engine(url, pool_pre_ping=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="module")
def pg_app_session_factory(pg_owner_engine):
    """Ensure schema + roles exist and yield sessions running under ``tuff_app``."""
    roles_sql_path = os.path.join(_BACKEND_DIR, "scripts", "provision_db_roles.sql")
    with open(roles_sql_path, "r", encoding="utf-8") as fh:
        roles_sql = fh.read()
    with pg_owner_engine.begin() as conn:
        conn.execute(text(roles_sql))

    app_url = os.getenv("TEST_POSTGRES_APP_URL", "").strip()
    if app_url:
        app_engine = create_engine(db_module.normalize_database_url(app_url), pool_pre_ping=True)
        factory = sessionmaker(autocommit=False, autoflush=False, bind=app_engine)
        try:
            yield factory, False
        finally:
            app_engine.dispose()
    else:
        factory = sessionmaker(autocommit=False, autoflush=False, bind=pg_owner_engine)
        yield factory, True


@pytest.fixture(scope="module")
def seeded_tenants(pg_owner_engine):
    """Seed rows for tenant-a and tenant-b using the owner role, then clean up."""
    now = db_module.utcnow()
    OwnerSession = sessionmaker(autocommit=False, autoflush=False, bind=pg_owner_engine)
    db = OwnerSession()
    try:
        db.add_all(
            [
                db_module.UserSubscription(
                    user_id="rls-tenant-a",
                    razorpay_subscription_id="sub_rls_a",
                    paypal_subscription_id="I-RLS-A",
                ),
                db_module.UserSubscription(
                    user_id="rls-tenant-b",
                    razorpay_subscription_id="sub_rls_b",
                    paypal_subscription_id="I-RLS-B",
                ),
                db_module.PaymentOrder(
                    order_id="order_rls_a",
                    user_id="rls-tenant-a",
                    plan="indie",
                    amount=99900,
                ),
                db_module.PaymentOrder(
                    order_id="order_rls_b",
                    user_id="rls-tenant-b",
                    plan="indie",
                    amount=99900,
                ),
                db_module.BillingProfile(
                    user_id="rls-tenant-a",
                    billing_name="Tenant A Corp",
                    tax_id="TAX-A-001",
                ),
                db_module.BillingProfile(
                    user_id="rls-tenant-b",
                    billing_name="Tenant B Corp",
                    tax_id="TAX-B-002",
                ),
                db_module.BillingInvoice(
                    id="inv-rls-a",
                    user_id="rls-tenant-a",
                    invoice_number="TUFF-RLS-A",
                    provider="paypal",
                    provider_payment_id="sale-rls-a",
                    tier="indie",
                    billing_cycle="monthly",
                    amount_minor=1900,
                    currency="USD",
                    status="paid",
                    issued_at=now,
                ),
                db_module.BillingInvoice(
                    id="inv-rls-b",
                    user_id="rls-tenant-b",
                    invoice_number="TUFF-RLS-B",
                    provider="razorpay",
                    provider_payment_id="pay-rls-b",
                    tier="startup",
                    billing_cycle="yearly",
                    amount_minor=2999900,
                    currency="INR",
                    status="paid",
                    issued_at=now,
                ),
                db_module.AwsConnection(
                    user_id="rls-tenant-a",
                    external_id="ext-rls-a",
                    webhook_token_hash="wh-hash-a",
                    webhook_topic_arn="arn:aws:sns:us-east-1:111111111111:tuff-a",
                ),
                db_module.AwsConnection(
                    user_id="rls-tenant-b",
                    external_id="ext-rls-b",
                    webhook_token_hash="wh-hash-b",
                    webhook_topic_arn="arn:aws:sns:us-east-1:222222222222:tuff-b",
                ),
                db_module.AwsWebhookEvent(
                    message_id="msg-rls-a", user_id="rls-tenant-a", processed_at=now
                ),
                db_module.AwsWebhookEvent(
                    message_id="msg-rls-b", user_id="rls-tenant-b", processed_at=now
                ),
                db_module.ActionConfirmation(
                    token_hash="conf-rls-a",
                    user_id="rls-tenant-a",
                    resource_id="i-aaa",
                    region="us-east-1",
                    action_type="stop_instance",
                    expires_at=now + timedelta(minutes=5),
                ),
                db_module.ActionConfirmation(
                    token_hash="conf-rls-b",
                    user_id="rls-tenant-b",
                    resource_id="i-bbb",
                    region="us-east-1",
                    action_type="stop_instance",
                    expires_at=now + timedelta(minutes=5),
                ),
                db_module.RemediationJob(
                    id="job-rls-a",
                    user_id="rls-tenant-a",
                    resource_id="i-aaa",
                    region="us-east-1",
                    action_type="stop_instance",
                    status="queued",
                ),
                db_module.RemediationJob(
                    id="job-rls-b",
                    user_id="rls-tenant-b",
                    resource_id="i-bbb",
                    region="us-east-1",
                    action_type="stop_instance",
                    status="queued",
                ),
                db_module.ScanSchedule(
                    id="sched-rls-a",
                    user_id="rls-tenant-a",
                    cadence="daily",
                    regions=["us-east-1"],
                ),
                db_module.ScanSchedule(
                    id="sched-rls-b",
                    user_id="rls-tenant-b",
                    cadence="daily",
                    regions=["us-west-2"],
                ),
                db_module.ActionLog(
                    id="act-rls-a",
                    user_id="rls-tenant-a",
                    resource_id="i-aaa",
                    action="dismiss",
                    resource_type="ec2",
                ),
                db_module.ActionLog(
                    id="act-rls-b",
                    user_id="rls-tenant-b",
                    resource_id="i-bbb",
                    action="dismiss",
                    resource_type="ec2",
                ),
                db_module.AwsPriceCache(
                    service="ec2",
                    region="us-east-1",
                    sku_key="t3.micro",
                    hourly_usd=0.0104,
                    monthly_usd=7.59,
                    fetched_at=now,
                ),
            ]
        )
        db.commit()
        yield
    finally:
        db.rollback()
        for model, filter_expr in (
            (db_module.ActionLog, db_module.ActionLog.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.ScanSchedule, db_module.ScanSchedule.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.RemediationJob, db_module.RemediationJob.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.ActionConfirmation, db_module.ActionConfirmation.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.AwsWebhookEvent, db_module.AwsWebhookEvent.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.AwsConnection, db_module.AwsConnection.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.BillingInvoice, db_module.BillingInvoice.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.BillingProfile, db_module.BillingProfile.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.PaymentOrder, db_module.PaymentOrder.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
            (db_module.UserSubscription, db_module.UserSubscription.user_id.in_(["rls-tenant-a", "rls-tenant-b"])),
        ):
            db.query(model).filter(filter_expr).delete(synchronize_session=False)
        db.query(db_module.AwsPriceCache).filter_by(
            service="ec2", region="us-east-1", sku_key="t3.micro"
        ).delete(synchronize_session=False)
        db.commit()
        db.close()


def _enter_app_role(db, use_set_role: bool) -> None:
    if use_set_role:
        db.execute(text("SET LOCAL ROLE tuff_app"))


def test_rls_enabled_on_all_tenant_tables_only(pg_owner_engine, seeded_tenants):
    with pg_owner_engine.connect() as conn:
        for table in apply_rls.TENANT_TABLES:
            enabled = conn.execute(
                text(
                    """
                    SELECT c.relrowsecurity
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relname = :tbl
                    """
                ),
                {"tbl": table},
            ).scalar_one()
            assert enabled is True, f"RLS should be enabled on {table}"

        cache_rls = conn.execute(
            text(
                """
                SELECT c.relrowsecurity
                FROM pg_class c
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relname = 'aws_price_cache'
                """
            )
        ).scalar_one()
        assert cache_rls is False


def test_unset_tenant_sees_no_rows_but_reads_global_price_cache(
    pg_app_session_factory, seeded_tenants
):
    SessionCls, use_set_role = pg_app_session_factory
    db = SessionCls()
    try:
        _enter_app_role(db, use_set_role)
        assert db.query(db_module.ActionLog).all() == []
        assert db.query(db_module.ActionConfirmation).all() == []
        assert db.query(db_module.RemediationJob).all() == []
        assert db.query(db_module.ScanSchedule).all() == []
        assert db.query(db_module.AwsWebhookEvent).all() == []
        assert db.query(db_module.BillingProfile).all() == []
        assert db.query(db_module.BillingInvoice).all() == []
        assert (
            db.query(db_module.AwsPriceCache)
            .filter_by(service="ec2", region="us-east-1", sku_key="t3.micro")
            .first()
            is not None
        )
    finally:
        db.close()


def test_rls_isolates_tenants_across_commit_and_rollback(pg_app_session_factory, seeded_tenants):
    SessionCls, use_set_role = pg_app_session_factory
    db = SessionCls()
    try:
        db_module.bind_rls_user(db, "rls-tenant-a")
        _enter_app_role(db, use_set_role)

        assert [r.id for r in db.query(db_module.ActionLog).all()] == ["act-rls-a"]
        assert [r.token_hash for r in db.query(db_module.ActionConfirmation).all()] == ["conf-rls-a"]
        assert [r.id for r in db.query(db_module.RemediationJob).all()] == ["job-rls-a"]
        assert [r.id for r in db.query(db_module.ScanSchedule).all()] == ["sched-rls-a"]
        assert [r.message_id for r in db.query(db_module.AwsWebhookEvent).all()] == ["msg-rls-a"]
        assert [r.user_id for r in db.query(db_module.BillingProfile).all()] == ["rls-tenant-a"]
        assert [r.id for r in db.query(db_module.BillingInvoice).all()] == ["inv-rls-a"]

        # Persist across commit()
        db.commit()
        _enter_app_role(db, use_set_role)
        assert [r.id for r in db.query(db_module.ActionLog).all()] == ["act-rls-a"]
        assert [r.id for r in db.query(db_module.ScanSchedule).all()] == ["sched-rls-a"]

        # Persist across rollback()
        db.rollback()
        _enter_app_role(db, use_set_role)
        assert [r.id for r in db.query(db_module.ActionLog).all()] == ["act-rls-a"]
        assert [r.message_id for r in db.query(db_module.AwsWebhookEvent).all()] == ["msg-rls-a"]

        # Clearing context revokes visibility again
        db_module.clear_rls_user_context(db)
        assert db.query(db_module.ActionLog).all() == []
    finally:
        db.close()


def test_rls_blocks_cross_tenant_insert(pg_app_session_factory, seeded_tenants):
    SessionCls, use_set_role = pg_app_session_factory
    db = SessionCls()
    try:
        db_module.bind_rls_user(db, "rls-tenant-a")
        _enter_app_role(db, use_set_role)
        db.add(
            db_module.ActionLog(
                id="act-rls-spoof",
                user_id="rls-tenant-b",
                resource_id="i-spoof",
                action="dismiss",
                resource_type="ec2",
            )
        )
        with pytest.raises(ProgrammingError):
            db.flush()
    finally:
        db.rollback()
        db.close()


def test_security_definer_lookup_functions(pg_app_session_factory, seeded_tenants):
    SessionCls, use_set_role = pg_app_session_factory
    db = SessionCls()
    try:
        _enter_app_role(db, use_set_role)
        webhook_row = (
            db.execute(
                text("SELECT user_id, connection_id, topic_arn FROM public.lookup_webhook_token(:h)"),
                {"h": "wh-hash-b"},
            )
            .mappings()
            .one()
        )
        assert webhook_row["user_id"] == "rls-tenant-b"
        assert webhook_row["topic_arn"] == "arn:aws:sns:us-east-1:222222222222:tuff-b"

        assert (
            db.execute(
                text("SELECT public.lookup_subscription_owner(:sid)"), {"sid": "sub_rls_a"}
            ).scalar_one()
            == "rls-tenant-a"
        )
        assert (
            db.execute(
                text("SELECT public.lookup_paypal_subscription_owner(:sid)"), {"sid": "I-RLS-B"}
            ).scalar_one()
            == "rls-tenant-b"
        )
        assert (
            db.execute(
                text("SELECT public.lookup_order_owner(:oid)"), {"oid": "order_rls_a"}
            ).scalar_one()
            == "rls-tenant-a"
        )
    finally:
        db.close()


def test_tuff_app_cannot_run_ddl(pg_app_session_factory, seeded_tenants):
    SessionCls, use_set_role = pg_app_session_factory
    db = SessionCls()
    try:
        _enter_app_role(db, use_set_role)
        with pytest.raises(ProgrammingError):
            db.execute(text("CREATE TABLE public._should_fail_ddl (id integer)"))
    finally:
        db.rollback()
        db.close()
