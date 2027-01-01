"""Tests for the in-app billing portal, invoices, PDF receipts, cycle switching, and downgrades."""

from __future__ import annotations

from datetime import timedelta
import os
import sys
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import app as app_module  # noqa: E402
from db import (  # noqa: E402
    Base,
    BillingInvoice,
    PaymentOrder,
    PayPalSale,
    UserSubscription,
    utcnow,
)


@pytest.fixture()
def billing_env(monkeypatch):
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionCls = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    active_user = {"uid": "tenant-alpha", "email": "alpha@example.com"}

    def override_db():
        db = SessionCls()
        try:
            yield db
        finally:
            db.close()

    def override_user():
        return dict(active_user)

    app_module.app.dependency_overrides[app_module.get_db] = override_db
    app_module.app.dependency_overrides[app_module.get_tenant_db] = override_db
    app_module.app.dependency_overrides[app_module.get_current_user] = override_user
    monkeypatch.setattr(app_module, "check_rate_limit", lambda *a, **kw: None)

    client = TestClient(app_module.app)
    try:
        yield {
            "client": client,
            "session_cls": SessionCls,
            "set_user": lambda uid, email=None: active_user.update(
                {"uid": uid, "email": email or f"{uid}@example.com"}
            ),
        }
    finally:
        app_module.app.dependency_overrides.clear()
        engine.dispose()


def test_billing_profile_crud_and_tenant_isolation(billing_env):
    tc = billing_env["client"]
    set_user = billing_env["set_user"]

    # Initially empty defaults
    empty = tc.get("/api/billing/profile")
    assert empty.status_code == 200
    assert empty.json()["tax_id"] == ""

    # Save tenant-alpha profile with VAT/GST tax ID
    saved = tc.put(
        "/api/billing/profile",
        json={
            "billing_name": "Alpha Cloud Inc.",
            "billing_email": "billing@alpha.example.com",
            "address_line1": "500 Howard St",
            "city": "San Francisco",
            "state": "CA",
            "postal_code": "94105",
            "country": "US",
            "tax_id": "US-99-1234567",
        },
    )
    assert saved.status_code == 200
    body = saved.json()
    assert body["billing_name"] == "Alpha Cloud Inc."
    assert body["tax_id"] == "US-99-1234567"

    # Switch to tenant-beta and confirm strict isolation
    set_user("tenant-beta")
    beta = tc.get("/api/billing/profile")
    assert beta.status_code == 200
    assert beta.json()["billing_name"] == ""
    assert beta.json()["tax_id"] == ""


def test_invoices_backfill_pdf_download_and_tenant_isolation(billing_env):
    tc = billing_env["client"]
    SessionCls = billing_env["session_cls"]
    set_user = billing_env["set_user"]

    now = utcnow()
    with SessionCls() as db:
        db.add(
            UserSubscription(
                user_id="tenant-alpha",
                subscription_tier="indie",
                billing_tier="indie",
                billing_cycle="monthly",
                billing_currency="USD",
                billing_status="active",
                billing_plan_id="P-INDIE-MO",
                paypal_subscription_id="I-ALPHA123",
                paid_cycles=1,
                paid_until=now + timedelta(days=25),
            )
        )
        db.add(
            PayPalSale(
                sale_id="SALE-ALPHA-001",
                subscription_id="I-ALPHA123",
                paid_until=now + timedelta(days=25),
            )
        )
        db.add(
            PaymentOrder(
                order_id="order_alpha_1",
                user_id="tenant-alpha",
                plan="indie_monthly",
                amount=99900,
                currency="INR",
                status="paid",
                payment_id="pay_alpha_1",
            )
        )
        db.commit()

    # Save tax ID so PDF includes it
    tc.put(
        "/api/billing/profile",
        json={
            "billing_name": "Alpha FinOps LLC",
            "address_line1": "100 Main St",
            "tax_id": "EU987654321",
        },
    )

    inv_res = tc.get("/api/billing/invoices")
    assert inv_res.status_code == 200
    invoices = inv_res.json()["invoices"]
    assert len(invoices) == 2
    providers = {inv["provider"] for inv in invoices}
    assert providers == {"paypal", "razorpay"}

    paypal_inv = next(inv for inv in invoices if inv["provider"] == "paypal")
    pdf_res = tc.get(f"/api/billing/invoices/{paypal_inv['id']}/pdf")
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert "attachment" in pdf_res.headers["content-disposition"]
    assert pdf_res.content.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_res.content
    assert b"EU987654321" in pdf_res.content
    assert b"Alpha FinOps LLC" in pdf_res.content
    assert paypal_inv["invoice_number"].encode("ascii") in pdf_res.content

    # Cross-tenant PDF access must return 404
    set_user("tenant-beta")
    other_pdf = tc.get(f"/api/billing/invoices/{paypal_inv['id']}/pdf")
    assert other_pdf.status_code == 404
    other_list = tc.get("/api/billing/invoices")
    assert other_list.status_code == 200
    assert other_list.json()["invoices"] == []


def test_same_tier_cycle_switch_and_scheduled_downgrade(billing_env, monkeypatch):
    tc = billing_env["client"]
    SessionCls = billing_env["session_cls"]

    paid_until = utcnow() + timedelta(days=20)
    with SessionCls() as db:
        db.add(
            UserSubscription(
                user_id="tenant-alpha",
                subscription_tier="startup",
                billing_tier="startup",
                billing_cycle="monthly",
                billing_currency="INR",
                billing_status="active",
                billing_plan_id="plan_startup_mo",
                razorpay_subscription_id="sub_startup_1",
                paid_cycles=1,
                paid_until=paid_until,
            )
        )
        db.commit()

    fake_rzp = MagicMock()
    fake_rzp.plan.create.return_value = {"id": "plan_startup_yr"}
    fake_rzp.subscription.create.return_value = {"id": "sub_startup_yr_1"}
    fake_rzp.subscription.fetch.return_value = {
        "id": "sub_startup_1",
        "plan_id": "plan_startup_mo",
        "status": "active",
        "quantity": 1,
        "paid_count": 1,
        "short_url": "https://rzp.io/i/manage123",
    }
    monkeypatch.setattr(app_module, "razorpay_client", fake_rzp)
    monkeypatch.setattr(app_module, "RAZORPAY_KEY_ID", "rzp_test_123456")

    # 1. Same tier + same cycle is rejected with HTTP 400
    noop = tc.post(
        "/api/subscriptions/upgrade",
        json={"tier": "startup", "plan": "monthly", "currency": "INR"},
    )
    assert noop.status_code == 400

    # 2. Lower tier schedules an end-of-cycle downgrade without revoking active access
    down = tc.post(
        "/api/subscriptions/upgrade",
        json={"tier": "indie", "plan": "monthly", "currency": "INR"},
    )
    assert down.status_code == 200
    down_body = down.json()
    assert down_body["status"] == "scheduled"
    assert down_body["change_type"] == "downgrade"
    assert down_body["target_tier"] == "indie"
    assert down_body["billing"]["scheduled_tier"] == "indie"
    assert down_body["billing"]["effective_tier"] == "startup"

    with SessionCls() as db:
        sub = db.get(UserSubscription, "tenant-alpha")
        assert sub.effective_tier == "startup"
        assert sub.scheduled_tier == "indie"
        assert sub.paid_until is not None

    # 3. Cancel scheduled downgrade
    cleared = tc.delete("/api/subscriptions/scheduled-change")
    assert cleared.status_code == 200
    assert cleared.json()["scheduled_tier"] is None

    # 4. Payment method management returns validated Razorpay short_url
    pm = tc.post("/api/billing/payment-method")
    assert pm.status_code == 200
    assert pm.json()["mode"] == "hosted_portal"
    assert pm.json()["manage_url"] == "https://rzp.io/i/manage123"

    # 5. Same tier + different cycle (monthly -> yearly) succeeds without HTTP 400
    switch = tc.post(
        "/api/subscriptions/upgrade",
        json={"tier": "startup", "plan": "yearly", "currency": "INR"},
    )
    assert switch.status_code == 200
    switch_body = switch.json()
    assert switch_body["change_type"] == "cycle_switch"
    assert switch_body["plan"] == "yearly"
    assert switch_body["subscription_id"] == "sub_startup_yr_1"

    with SessionCls() as db:
        sub = db.get(UserSubscription, "tenant-alpha")
        assert sub.effective_tier == "startup"  # Preserved until paid!


def test_paypal_payment_method_management(billing_env, monkeypatch):
    tc = billing_env["client"]
    SessionCls = billing_env["session_cls"]
    monkeypatch.setenv("PAYPAL_MODE", "sandbox")

    with SessionCls() as db:
        db.add(
            UserSubscription(
                user_id="tenant-alpha",
                subscription_tier="indie",
                billing_tier="indie",
                billing_cycle="monthly",
                billing_currency="USD",
                billing_status="active",
                billing_plan_id="P-INDIE-MO",
                paypal_subscription_id="I-PAYPAL99",
                paid_cycles=1,
                paid_until=utcnow() + timedelta(days=20),
            )
        )
        db.commit()

    res = tc.post("/api/billing/payment-method")
    assert res.status_code == 200
    body = res.json()
    assert body["provider"] == "paypal"
    assert body["mode"] == "hosted_portal"
    assert body["manage_url"] == "https://www.sandbox.paypal.com/myaccount/autopay/"
