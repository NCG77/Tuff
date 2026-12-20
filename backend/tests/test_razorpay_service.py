"""Comprehensive unit tests for Razorpay gateway, catalog sync, readiness, and CLI."""

from __future__ import annotations

import json
import logging
import os
import sys
from unittest.mock import patch

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from db import Base, BillingPlan, utcnow  # noqa: E402
from razorpay_service import (  # noqa: E402
    RazorpayGateway,
    RazorpayGatewayError,
    build_catalog_key,
    check_billing_readiness,
    detect_razorpay_mode,
    iter_expected_catalog,
    list_all_plans,
    match_remote_plan,
    redact_razorpay_text,
    resolve_plan_mapping,
    sync_razorpay_plans,
)
from scripts import sync_razorpay_plans as cli_module  # noqa: E402


FAKE_TEST_KEY = "rzp_test_dummyKey00001"
FAKE_TEST_KEY_ROTATED = "rzp_test_dummyKey00002"
FAKE_LIVE_KEY = "rzp_live_dummyKey00001"
FAKE_SECRET = "dummy_secret_value_not_real_12345"
FAKE_WEBHOOK_SECRET = "whsec_dummy_not_real_98765"

SAMPLE_CATALOG = {
    "pro": {
        "monthly": {"inr_paise": 99900, "usd_cents": 1200},
        "yearly": {"inr_paise": 999000, "usd_cents": 12000},
    },
    "team": {
        "monthly": {"inr_paise": 299900, "usd_cents": 3600},
    },
}
SAMPLE_TIERS = ("pro", "team")


def _make_memory_db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine, Session


def _remote_plan(
    plan_id: str,
    *,
    period: str,
    amount: int,
    currency: str,
    interval: int = 1,
    notes: dict | None = None,
) -> dict:
    return {
        "id": plan_id,
        "entity": "plan",
        "interval": interval,
        "period": period,
        "item": {
            "id": f"item_{plan_id}",
            "amount": amount,
            "currency": currency,
            "name": f"Plan {plan_id}",
        },
        "notes": notes or {},
    }


def _make_in_memory_razorpay_handler(
    initial_plans: list[dict] | None = None,
    *,
    unsupported_currencies: set[str] | None = None,
    fail_subscriptions: tuple[int, dict] | None = None,
    fail_list_plans: tuple[int, dict] | None = None,
):
    plans = [dict(p) for p in (initial_plans or [])]
    created_payloads: list[dict] = []
    requests: list[httpx.Request] = []
    counter = {"n": 0}
    unsupported = {c.upper() for c in (unsupported_currencies or set())}

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        path = request.url.path

        if request.method == "GET" and path.endswith("/plans"):
            if fail_list_plans is not None:
                status, body = fail_list_plans
                return httpx.Response(status, json=body)
            count = int(request.url.params.get("count", 100))
            skip = int(request.url.params.get("skip", 0))
            page = plans[skip : skip + count]
            return httpx.Response(200, json={"entity": "collection", "count": len(page), "items": page})

        if request.method == "POST" and path.endswith("/plans"):
            payload = json.loads(request.content.decode("utf-8"))
            created_payloads.append(payload)
            currency = str(payload["item"]["currency"]).upper()
            if currency in unsupported:
                return httpx.Response(
                    400,
                    json={
                        "error": {
                            "code": "BAD_REQUEST_ERROR",
                            "description": f"International currency {currency} is not enabled for this account.",
                        }
                    },
                )
            counter["n"] += 1
            new_id = f"plan_created_{counter['n']:04d}"
            created = _remote_plan(
                new_id,
                period=payload["period"],
                interval=payload["interval"],
                amount=payload["item"]["amount"],
                currency=currency,
                notes=payload.get("notes", {}),
            )
            plans.append(created)
            return httpx.Response(200, json=created)

        if request.method == "GET" and path.endswith("/subscriptions"):
            if fail_subscriptions is not None:
                status, body = fail_subscriptions
                return httpx.Response(status, json=body)
            return httpx.Response(200, json={"entity": "collection", "count": 0, "items": []})

        return httpx.Response(404, json={"error": {"description": "not found"}})

    return handler, plans, created_payloads, requests


class TestRedactionAndGatewayErrors:
    def test_redact_razorpay_text_masks_sensitive_tokens(self):
        raw = (
            f"key={FAKE_TEST_KEY} live={FAKE_LIVE_KEY} "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig "
            "Authorization: Basic cnpwX3Rlc3Q6c2VjcmV0 "
            "aws=AKIAIOSFODNN7EXAMPLE "
            "db=postgresql://admin:supersecret@db.example.com:5432/tuff"
        )
        redacted = redact_razorpay_text(raw)
        assert FAKE_TEST_KEY not in redacted
        assert FAKE_LIVE_KEY not in redacted
        assert "eyJhbGciOiJIUzI1NiJ9.secret.sig" not in redacted
        assert "cnpwX3Rlc3Q6c2VjcmV0" not in redacted
        assert "AKIAIOSFODNN7EXAMPLE" not in redacted
        assert "supersecret" not in redacted
        assert "postgresql://***:***@db.example.com:5432/tuff" in redacted
        assert "Bearer [REDACTED]" in redacted
        assert "Basic [REDACTED]" in redacted

    def test_http_401_string_error(self):
        transport = httpx.MockTransport(
            lambda req: httpx.Response(401, json={"error": "Unauthorized"})
        )
        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=transport) as gw:
            with pytest.raises(RazorpayGatewayError) as exc_info:
                gw.list_plans()

        err = exc_info.value
        assert err.category == "auth_failed"
        assert err.upstream_status == 401
        assert err.http_status == 503
        assert err.retryable is False
        assert err.operation == "list_plans"
        assert FAKE_TEST_KEY not in str(err)
        assert FAKE_SECRET not in str(err)

    def test_http_403_dict_error(self):
        transport = httpx.MockTransport(
            lambda req: httpx.Response(
                403,
                json={"error": {"code": "BAD_REQUEST_ERROR", "description": "Forbidden"}},
            )
        )
        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=transport) as gw:
            with pytest.raises(RazorpayGatewayError) as exc_info:
                gw.list_subscriptions()

        err = exc_info.value
        assert err.category == "auth_failed"
        assert err.upstream_status == 403
        assert err.http_status == 503
        assert err.retryable is False

    @pytest.mark.parametrize(
        "status,description",
        [
            (400, "Currency USD is not supported for this account"),
            (400, "International payments are not enabled"),
            (422, "Subscriptions feature not enabled on account"),
        ],
    )
    def test_http_400_422_unsupported_plan(self, status, description):
        transport = httpx.MockTransport(
            lambda req: httpx.Response(
                status,
                json={"error": {"code": "BAD_REQUEST_ERROR", "description": description}},
            )
        )
        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=transport) as gw:
            with pytest.raises(RazorpayGatewayError) as exc_info:
                gw.create_plan({"period": "monthly", "interval": 1, "item": {"amount": 1200, "currency": "USD"}})

        err = exc_info.value
        assert err.category == "unsupported_plan"
        assert err.upstream_status == status
        assert err.http_status == 502
        assert err.retryable is False

    def test_http_400_generic_invalid_request(self):
        transport = httpx.MockTransport(
            lambda req: httpx.Response(
                400,
                json={"error": {"code": "BAD_REQUEST_ERROR", "description": "The amount field is required."}},
            )
        )
        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=transport) as gw:
            with pytest.raises(RazorpayGatewayError) as exc_info:
                gw.create_plan({"period": "monthly", "interval": 1})

        err = exc_info.value
        assert err.category == "invalid_request"
        assert err.upstream_status == 400
        # Matches razorpay_service.py which maps 400/422 invalid_request to HTTP 502.
        assert err.http_status == 502
        assert err.retryable is False

    def test_http_429_rate_limited(self):
        transport = httpx.MockTransport(
            lambda req: httpx.Response(
                429,
                json={"error": {"code": "RATE_LIMIT_EXCEEDED", "description": "Too many requests"}},
            )
        )
        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=transport) as gw:
            with pytest.raises(RazorpayGatewayError) as exc_info:
                gw.list_plans()

        err = exc_info.value
        assert err.category == "rate_limited"
        assert err.upstream_status == 429
        # Matches razorpay_service.py which maps upstream 429 to HTTP 503.
        assert err.http_status == 503
        assert err.retryable is True

    def test_http_500_json_and_502_html_provider_error(self):
        responses = [
            httpx.Response(500, json={"error": {"code": "SERVER_ERROR", "description": "boom"}}),
            httpx.Response(502, text="<html><body>Bad Gateway</body></html>", headers={"content-type": "text/html"}),
        ]
        idx = {"i": 0}

        def handler(req: httpx.Request) -> httpx.Response:
            resp = responses[idx["i"]]
            idx["i"] += 1
            return resp

        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            with pytest.raises(RazorpayGatewayError) as err500:
                gw.list_plans()
            with pytest.raises(RazorpayGatewayError) as err502:
                gw.list_plans()

        assert err500.value.category == "provider_error"
        assert err500.value.upstream_status == 500
        assert err500.value.http_status == 502
        assert err500.value.retryable is True

        assert err502.value.category == "provider_error"
        assert err502.value.upstream_status == 502
        assert err502.value.http_status == 502
        assert err502.value.retryable is True

    def test_non_json_and_non_dict_2xx_response(self):
        responses = [
            httpx.Response(200, text="not json"),
            httpx.Response(200, json=["unexpected", "list"]),
        ]
        idx = {"i": 0}

        def handler(req: httpx.Request) -> httpx.Response:
            resp = responses[idx["i"]]
            idx["i"] += 1
            return resp

        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            with pytest.raises(RazorpayGatewayError) as exc1:
                gw.list_plans()
            with pytest.raises(RazorpayGatewayError) as exc2:
                gw.list_plans()

        assert exc1.value.category == "provider_error"
        assert exc1.value.http_status == 502
        assert exc2.value.category == "provider_error"
        assert exc2.value.http_status == 502

    def test_read_timeout_and_connect_error(self):
        def timeout_handler(req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out", request=req)

        def connect_handler(req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=req)

        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(timeout_handler)) as gw:
            with pytest.raises(RazorpayGatewayError) as timeout_exc:
                gw.list_plans()
        assert timeout_exc.value.category == "timeout"
        assert timeout_exc.value.upstream_status is None
        assert timeout_exc.value.http_status == 504
        assert timeout_exc.value.retryable is True

        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(connect_handler)) as gw:
            with pytest.raises(RazorpayGatewayError) as conn_exc:
                gw.list_plans()
        assert conn_exc.value.category == "connection_error"
        assert conn_exc.value.upstream_status is None
        assert conn_exc.value.http_status == 502
        assert conn_exc.value.retryable is True

    @pytest.mark.parametrize("failure_kind", ["timeout", "http_500"])
    def test_create_plan_and_create_subscription_are_not_retried(self, failure_kind):
        calls = {"create_plan": 0, "create_subscription": 0}

        def handler(req: httpx.Request) -> httpx.Response:
            if req.url.path.endswith("/plans"):
                calls["create_plan"] += 1
            elif req.url.path.endswith("/subscriptions"):
                calls["create_subscription"] += 1
            if failure_kind == "timeout":
                raise httpx.ReadTimeout("timed out", request=req)
            return httpx.Response(500, json={"error": {"description": "internal error"}})

        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            with pytest.raises(RazorpayGatewayError):
                gw.create_plan({"period": "monthly", "interval": 1, "item": {"amount": 99900, "currency": "INR"}})
            with pytest.raises(RazorpayGatewayError):
                gw.create_subscription({"plan_id": "plan_123", "total_count": 12})

        assert calls["create_plan"] == 1
        assert calls["create_subscription"] == 1

    def test_unconfigured_gateway_fails_closed_without_http_call(self):
        called = {"count": 0}

        def handler(req: httpx.Request) -> httpx.Response:
            called["count"] += 1
            return httpx.Response(200, json={})

        with RazorpayGateway("", "", transport=httpx.MockTransport(handler)) as gw:
            assert gw.configured is False
            with pytest.raises(RazorpayGatewayError) as exc_info:
                gw.list_plans()

        assert called["count"] == 0
        assert exc_info.value.category == "config_missing"
        assert exc_info.value.http_status == 503
        assert exc_info.value.retryable is False

    def test_safe_dict_and_logs_never_leak_secrets(self, caplog):
        def handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                401,
                json={
                    "error": {
                        "code": "AUTH_ERROR",
                        "description": (
                            f"Rejected key {FAKE_TEST_KEY} with header Basic c2VjcmV0 "
                            f"and Bearer tok_abc123"
                        ),
                    }
                },
            )

        with caplog.at_level(logging.WARNING, logger="razorpay_service"):
            with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
                with pytest.raises(RazorpayGatewayError) as exc_info:
                    gw.list_plans()

        safe_json = json.dumps(exc_info.value.to_safe_dict())
        log_text = caplog.text
        for haystack in (safe_json, log_text):
            assert FAKE_TEST_KEY not in haystack
            assert FAKE_SECRET not in haystack
            assert "c2VjcmV0" not in haystack
            assert "tok_abc123" not in haystack

    def test_gateway_sends_basic_auth_and_expected_endpoints(self):
        seen: list[tuple[str, str, str | None]] = []

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append((req.method, req.url.path, req.headers.get("authorization")))
            return httpx.Response(200, json={"id": "ok"})

        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            gw.fetch_plan("plan_abc")
            gw.fetch_subscription("sub_abc")
            gw.cancel_subscription("sub_abc", cancel_at_cycle_end=True)
            gw.fetch_payment("pay_abc")

        assert [(m, p) for m, p, _ in seen] == [
            ("GET", "/v1/plans/plan_abc"),
            ("GET", "/v1/subscriptions/sub_abc"),
            ("POST", "/v1/subscriptions/sub_abc/cancel"),
            ("GET", "/v1/payments/pay_abc"),
        ]
        assert all(auth and auth.startswith("Basic ") for _, _, auth in seen)


class TestModeAndCatalogKey:
    @pytest.mark.parametrize(
        "key_id,expected",
        [
            (FAKE_TEST_KEY, "test"),
            (FAKE_LIVE_KEY, "live"),
            ("  rzp_test_xyz  ", "test"),
            ("rzp_test_", "invalid"),
            ("rzp_live_", "invalid"),
            ("sk_test_123", "invalid"),
            ("", "unconfigured"),
            ("   ", "unconfigured"),
            (None, "unconfigured"),
        ],
    )
    def test_detect_razorpay_mode(self, key_id, expected):
        assert detect_razorpay_mode(key_id) == expected

    def test_catalog_key_separates_test_and_live(self):
        test_key = build_catalog_key("test", "acct_main", "v1", "pro", "monthly", "INR", 99900)
        live_key = build_catalog_key("live", "acct_main", "v1", "pro", "monthly", "INR", 99900)
        assert test_key != live_key
        assert test_key.startswith("test:")
        assert live_key.startswith("live:")

    def test_catalog_key_stable_across_api_key_rotation(self):
        mode1 = detect_razorpay_mode(FAKE_TEST_KEY)
        mode2 = detect_razorpay_mode(FAKE_TEST_KEY_ROTATED)
        assert mode1 == mode2 == "test"

        key1 = build_catalog_key(mode1, "default", "v1", "pro", "monthly", "inr", 99900)
        key2 = build_catalog_key(mode2, " DEFAULT ", "V1", " PRO ", "Monthly", "INR", 99900)
        assert key1 == key2 == "test:default:v1:pro:monthly:INR:99900"
        assert FAKE_TEST_KEY not in key1
        assert FAKE_TEST_KEY_ROTATED not in key2

    def test_iter_expected_catalog_yields_all_combos_and_validates(self):
        specs = list(iter_expected_catalog(SAMPLE_CATALOG, SAMPLE_TIERS, ("INR", "USD")))
        # pro has monthly+yearly (4 combos), team has monthly only (2 combos) = 6
        assert len(specs) == 6
        with pytest.raises(ValueError, match="Unsupported currency"):
            list(iter_expected_catalog(SAMPLE_CATALOG, SAMPLE_TIERS, ("EUR",)))


class TestSyncRazorpayPlans:
    def test_dry_run_creates_zero_plans_and_reports_missing(self):
        _, Session = _make_memory_db()
        handler, _, created_payloads, _ = _make_in_memory_razorpay_handler()

        with Session() as db, RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            report = sync_razorpay_plans(
                db,
                gw,
                SAMPLE_CATALOG,
                SAMPLE_TIERS,
                mode="test",
                merchant_account="default",
                pricing_version="v1",
                apply=False,
            )
            assert db.query(BillingPlan).count() == 0

        assert created_payloads == []
        assert report["summary"]["expected"] == 6
        assert report["summary"]["missing"] == 6
        assert report["summary"]["created"] == 0
        assert report["summary"]["ok"] is False

    def test_apply_creates_all_and_repeat_sync_is_idempotent(self):
        _, Session = _make_memory_db()
        handler, remote_plans, created_payloads, _ = _make_in_memory_razorpay_handler()

        with Session() as db, RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            first = sync_razorpay_plans(
                db,
                gw,
                SAMPLE_CATALOG,
                SAMPLE_TIERS,
                mode="test",
                merchant_account="default",
                pricing_version="v1",
                apply=True,
            )
            assert first["summary"]["ok"] is True
            assert first["summary"]["created"] == 6
            assert first["summary"]["valid"] == 0
            assert len(created_payloads) == 6
            assert db.query(BillingPlan).count() == 6

            # Verify notes.tuff_catalog_key was set on every created plan.
            for payload in created_payloads:
                assert payload["notes"]["tuff_catalog_key"].startswith("test:default:v1:")

            second = sync_razorpay_plans(
                db,
                gw,
                SAMPLE_CATALOG,
                SAMPLE_TIERS,
                mode="test",
                merchant_account="default",
                pricing_version="v1",
                apply=True,
            )
            assert second["summary"]["ok"] is True
            assert second["summary"]["created"] == 0
            assert second["summary"]["valid"] == 6
            assert len(created_payloads) == 6
            assert len(remote_plans) == 6

    def test_pagination_discovers_existing_plan_on_page_2(self):
        target_catalog_key = build_catalog_key("test", "default", "v1", "pro", "monthly", "INR", 99900)
        page1 = [
            _remote_plan(f"plan_filler_{i}", period="monthly", amount=100 + i, currency="INR")
            for i in range(100)
        ]
        # Include a duplicate on page 2 alongside the real target plan.
        page2 = [
            page1[0],
            _remote_plan(
                "plan_page2_target",
                period="monthly",
                amount=99900,
                currency="INR",
                notes={"tuff_catalog_key": target_catalog_key},
            ),
        ]
        seen_skips: list[int] = []

        def handler(req: httpx.Request) -> httpx.Response:
            count = int(req.url.params.get("count", 100))
            skip = int(req.url.params.get("skip", 0))
            seen_skips.append(skip)
            assert count == 100
            items = (page1 + page2)[skip : skip + count]
            return httpx.Response(200, json={"entity": "collection", "count": len(items), "items": items})

        with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            all_plans = list_all_plans(gw, page_size=100)

        assert seen_skips == [0, 100]
        assert len(all_plans) == 101
        assert any(p["id"] == "plan_page2_target" for p in all_plans)

        matched = match_remote_plan(
            all_plans,
            {"period": "monthly", "interval": 1, "currency": "INR", "amount": 99900},
            target_catalog_key,
        )
        assert matched is not None
        assert matched["id"] == "plan_page2_target"

    def test_interrupted_provisioning_reuses_remote_by_notes_or_exact_spec(self):
        _, Session = _make_memory_db()
        pro_monthly_inr_key = build_catalog_key("test", "default", "v1", "pro", "monthly", "INR", 99900)
        existing_remote = [
            # Matched via notes.tuff_catalog_key
            _remote_plan(
                "plan_existing_notes",
                period="monthly",
                amount=99900,
                currency="INR",
                notes={"tuff_catalog_key": pro_monthly_inr_key},
            ),
            # Matched via exact spec (no notes)
            _remote_plan(
                "plan_existing_spec",
                period="monthly",
                amount=1200,
                currency="USD",
                notes={},
            ),
        ]
        handler, _, created_payloads, _ = _make_in_memory_razorpay_handler(existing_remote)

        small_catalog = {"pro": {"monthly": {"inr_paise": 99900, "usd_cents": 1200}}}
        with Session() as db, RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            report = sync_razorpay_plans(
                db,
                gw,
                small_catalog,
                ("pro",),
                mode="test",
                merchant_account="default",
                pricing_version="v1",
                apply=True,
            )
            reused_ids = {item["plan_id"] for item in report["reused"]}
            assert reused_ids == {"plan_existing_notes", "plan_existing_spec"}
            assert report["summary"]["created"] == 0
            assert report["summary"]["reused"] == 2
            assert report["summary"]["ok"] is True
            assert created_payloads == []
            assert db.get(BillingPlan, pro_monthly_inr_key).plan_id == "plan_existing_notes"

    def test_stale_and_mismatched_db_mappings_detected(self):
        _, Session = _make_memory_db()
        k_deleted = build_catalog_key("test", "default", "v1", "pro", "monthly", "INR", 99900)
        k_wrong_amt = build_catalog_key("test", "default", "v1", "pro", "monthly", "USD", 1200)
        k_wrong_cur = build_catalog_key("test", "default", "v1", "pro", "yearly", "INR", 999000)

        remote_plans = [
            _remote_plan("plan_wrong_amt", period="monthly", amount=1500, currency="USD"),
            _remote_plan("plan_wrong_cur", period="yearly", amount=999000, currency="USD"),
        ]
        handler, _, created_payloads, _ = _make_in_memory_razorpay_handler(remote_plans)

        catalog = {
            "pro": {
                "monthly": {"inr_paise": 99900, "usd_cents": 1200},
                "yearly": {"inr_paise": 999000, "usd_cents": 12000},
            }
        }
        with Session() as db:
            now = utcnow()
            db.add_all(
                [
                    BillingPlan(
                        catalog_key=k_deleted,
                        plan_id="plan_deleted_remote",
                        mode="test",
                        merchant_account="default",
                        pricing_version="v1",
                        tier="pro",
                        billing_cycle="monthly",
                        currency="INR",
                        amount=99900,
                        status="active",
                        last_verified_at=now,
                    ),
                    BillingPlan(
                        catalog_key=k_wrong_amt,
                        plan_id="plan_wrong_amt",
                        mode="test",
                        merchant_account="default",
                        pricing_version="v1",
                        tier="pro",
                        billing_cycle="monthly",
                        currency="USD",
                        amount=1200,
                        status="active",
                        last_verified_at=now,
                    ),
                    BillingPlan(
                        catalog_key=k_wrong_cur,
                        plan_id="plan_wrong_cur",
                        mode="test",
                        merchant_account="default",
                        pricing_version="v1",
                        tier="pro",
                        billing_cycle="yearly",
                        currency="INR",
                        amount=999000,
                        status="active",
                        last_verified_at=now,
                    ),
                ]
            )
            db.commit()

            with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
                report = sync_razorpay_plans(
                    db,
                    gw,
                    catalog,
                    ("pro",),
                    mode="test",
                    merchant_account="default",
                    pricing_version="v1",
                    apply=False,
                )

        reasons = {item["catalog_key"]: item["reason"] for item in report["mismatched"]}
        assert reasons == {
            k_deleted: "remote_plan_not_found",
            k_wrong_amt: "remote_plan_spec_mismatch",
            k_wrong_cur: "remote_plan_spec_mismatch",
        }
        assert report["summary"]["ok"] is False
        assert created_payloads == []

    def test_concurrent_integrity_error_reuses_winner_mapping(self):
        _, Session = _make_memory_db()
        catalog = {"pro": {"monthly": {"inr_paise": 99900, "usd_cents": 1200}}}
        ckey = build_catalog_key("test", "default", "v1", "pro", "monthly", "INR", 99900)
        handler, _, _, _ = _make_in_memory_razorpay_handler()

        with Session() as db:
            original_commit = db.commit
            race_triggered = {"done": False}

            def racing_commit():
                if not race_triggered["done"]:
                    race_triggered["done"] = True
                    # Simulate a concurrent worker committing the winning row first.
                    with Session() as other_db:
                        other_db.add(
                            BillingPlan(
                                catalog_key=ckey,
                                plan_id="plan_winner_999",
                                mode="test",
                                merchant_account="default",
                                pricing_version="v1",
                                tier="pro",
                                billing_cycle="monthly",
                                currency="INR",
                                amount=99900,
                                status="active",
                                last_verified_at=utcnow(),
                            )
                        )
                        other_db.commit()
                    raise IntegrityError("INSERT", {}, Exception("UNIQUE constraint failed"))
                return original_commit()

            with patch.object(db, "commit", side_effect=racing_commit):
                with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
                    report = sync_razorpay_plans(
                        db,
                        gw,
                        catalog,
                        ("pro",),
                        mode="test",
                        merchant_account="default",
                        pricing_version="v1",
                        currencies=("INR",),
                        apply=True,
                    )

            assert race_triggered["done"] is True
            assert report["summary"]["created"] == 1
            assert report["created"][0]["plan_id"] == "plan_winner_999"
            assert db.get(BillingPlan, ckey).plan_id == "plan_winner_999"

    def test_unsupported_currency_does_not_abort_inr_plans(self):
        _, Session = _make_memory_db()
        handler, _, _, _ = _make_in_memory_razorpay_handler(unsupported_currencies={"USD"})

        with Session() as db, RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            report = sync_razorpay_plans(
                db,
                gw,
                SAMPLE_CATALOG,
                SAMPLE_TIERS,
                mode="test",
                merchant_account="default",
                pricing_version="v1",
                currencies=("INR", "USD"),
                apply=True,
            )
            assert report["summary"]["created"] == 3  # All 3 INR combos succeeded
            assert report["summary"]["unsupported"] == 3  # All 3 USD combos marked unsupported
            assert report["summary"]["errors"] == 0
            assert report["summary"]["ok"] is False  # apply=True with unsupported reports non-ok
            saved_currencies = {row.currency for row in db.query(BillingPlan).all()}
            assert saved_currencies == {"INR"}

    def test_list_plans_failure_returns_error_without_creating_plans(self):
        _, Session = _make_memory_db()
        handler, _, created_payloads, _ = _make_in_memory_razorpay_handler(
            fail_list_plans=(401, {"error": "Unauthorized"})
        )

        with Session() as db, RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
            report = sync_razorpay_plans(
                db,
                gw,
                SAMPLE_CATALOG,
                SAMPLE_TIERS,
                mode="test",
                apply=True,
            )

        assert created_payloads == []
        assert report["summary"]["ok"] is False
        assert report["summary"]["errors"] == 1
        assert report["errors"][0]["category"] == "auth_failed"


class TestResolvePlanMapping:
    def test_returns_plan_id_only_for_exact_active_match(self):
        _, Session = _make_memory_db()
        ckey_active = build_catalog_key("test", "default", "v1", "pro", "monthly", "INR", 99900)
        ckey_inactive = build_catalog_key("test", "default", "v1", "pro", "yearly", "INR", 999000)

        with Session() as db:
            db.add_all(
                [
                    BillingPlan(
                        catalog_key=ckey_active,
                        plan_id="plan_active_inr",
                        mode="test",
                        merchant_account="default",
                        pricing_version="v1",
                        tier="pro",
                        billing_cycle="monthly",
                        currency="INR",
                        amount=99900,
                        status="active",
                    ),
                    BillingPlan(
                        catalog_key=ckey_inactive,
                        plan_id="plan_stale_inr",
                        mode="test",
                        merchant_account="default",
                        pricing_version="v1",
                        tier="pro",
                        billing_cycle="yearly",
                        currency="INR",
                        amount=999000,
                        status="inactive",
                    ),
                ]
            )
            db.commit()

            # Exact active match (with mixed case normalization)
            assert (
                resolve_plan_mapping(
                    db,
                    mode="TEST",
                    merchant_account="default",
                    pricing_version="V1",
                    tier="PRO",
                    cycle="monthly",
                    currency="inr",
                    amount=99900,
                )
                == "plan_active_inr"
            )
            # Missing combo
            assert (
                resolve_plan_mapping(
                    db,
                    mode="test",
                    merchant_account="default",
                    pricing_version="v1",
                    tier="team",
                    cycle="monthly",
                    currency="INR",
                    amount=299900,
                )
                is None
            )
            # Inactive / stale status
            assert (
                resolve_plan_mapping(
                    db,
                    mode="test",
                    merchant_account="default",
                    pricing_version="v1",
                    tier="pro",
                    cycle="yearly",
                    currency="INR",
                    amount=999000,
                )
                is None
            )
            # Wrong mode
            assert (
                resolve_plan_mapping(
                    db,
                    mode="live",
                    merchant_account="default",
                    pricing_version="v1",
                    tier="pro",
                    cycle="monthly",
                    currency="INR",
                    amount=99900,
                )
                is None
            )
            # Wrong pricing version
            assert (
                resolve_plan_mapping(
                    db,
                    mode="test",
                    merchant_account="default",
                    pricing_version="v2",
                    tier="pro",
                    cycle="monthly",
                    currency="INR",
                    amount=99900,
                )
                is None
            )
            # Wrong amount
            assert (
                resolve_plan_mapping(
                    db,
                    mode="test",
                    merchant_account="default",
                    pricing_version="v1",
                    tier="pro",
                    cycle="monthly",
                    currency="INR",
                    amount=88800,
                )
                is None
            )
            # Invalid mode
            assert (
                resolve_plan_mapping(
                    db,
                    mode="invalid",
                    merchant_account="default",
                    pricing_version="v1",
                    tier="pro",
                    cycle="monthly",
                    currency="INR",
                    amount=99900,
                )
                is None
            )


class TestCheckBillingReadiness:
    def _seed_currency(self, db, mode: str, currency: str, *, status: str = "active"):
        for spec in iter_expected_catalog(SAMPLE_CATALOG, SAMPLE_TIERS, (currency,)):
            ckey = build_catalog_key(
                mode, "default", "v1", spec["tier"], spec["cycle"], spec["currency"], spec["amount"]
            )
            db.add(
                BillingPlan(
                    catalog_key=ckey,
                    plan_id=f"plan_{spec['tier']}_{spec['cycle']}_{currency}",
                    mode=mode,
                    merchant_account="default",
                    pricing_version="v1",
                    tier=spec["tier"],
                    billing_cycle=spec["cycle"],
                    currency=currency,
                    amount=spec["amount"],
                    status=status,
                )
            )
        db.commit()

    def test_ready_when_both_apis_and_all_mappings_ok_without_leaking_secrets(self):
        _, Session = _make_memory_db()
        handler, _, _, _ = _make_in_memory_razorpay_handler()

        with Session() as db:
            self._seed_currency(db, "test", "INR")
            self._seed_currency(db, "test", "USD")
            with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
                status = check_billing_readiness(
                    db,
                    gw,
                    SAMPLE_CATALOG,
                    SAMPLE_TIERS,
                    key_id=FAKE_TEST_KEY,
                    key_secret=FAKE_SECRET,
                    webhook_secret=FAKE_WEBHOOK_SECRET,
                )

        assert status["configured"] is True
        assert status["mode"] == "test"
        assert status["plans_api_ok"] is True
        assert status["subscriptions_api_ok"] is True
        assert status["expected_combinations"] == 6
        assert status["valid_mappings"] == 6
        assert status["missing_mappings"] == []
        assert status["stale_mappings"] == []
        assert status["currencies_ready"] == {"INR": True, "USD": True}
        assert status["unsupported_currencies"] == []
        assert status["ready"] is True

        serialized = json.dumps(status)
        assert FAKE_TEST_KEY not in serialized
        assert FAKE_SECRET not in serialized
        assert FAKE_WEBHOOK_SECRET not in serialized

    def test_partial_currency_ready_and_stale_counts(self):
        _, Session = _make_memory_db()
        handler, _, _, _ = _make_in_memory_razorpay_handler()

        with Session() as db:
            self._seed_currency(db, "test", "INR", status="active")
            # Leave USD missing except one stale row
            usd_key = build_catalog_key("test", "default", "v1", "pro", "monthly", "USD", 1200)
            db.add(
                BillingPlan(
                    catalog_key=usd_key,
                    plan_id="plan_stale_usd",
                    mode="test",
                    merchant_account="default",
                    pricing_version="v1",
                    tier="pro",
                    billing_cycle="monthly",
                    currency="USD",
                    amount=1200,
                    status="inactive",
                )
            )
            db.commit()
            with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
                status = check_billing_readiness(
                    db,
                    gw,
                    SAMPLE_CATALOG,
                    SAMPLE_TIERS,
                    key_id=FAKE_TEST_KEY,
                    key_secret=FAKE_SECRET,
                    webhook_secret=FAKE_WEBHOOK_SECRET,
                )

        assert status["ready"] is True
        assert status["currencies_ready"] == {"INR": True, "USD": False}
        assert status["unsupported_currencies"] == ["USD"]
        assert status["valid_mappings"] == 3
        assert len(status["stale_mappings"]) == 1
        assert len(status["missing_mappings"]) == 2

    def test_not_ready_when_subscriptions_api_fails_and_no_secrets_leaked(self):
        _, Session = _make_memory_db()
        handler, _, _, _ = _make_in_memory_razorpay_handler(
            fail_subscriptions=(
                401,
                {
                    "error": {
                        "code": "AUTH_ERROR",
                        "description": f"Denied for {FAKE_TEST_KEY} secret {FAKE_SECRET} wh {FAKE_WEBHOOK_SECRET}",
                    }
                },
            )
        )

        with Session() as db:
            self._seed_currency(db, "test", "INR")
            with RazorpayGateway(FAKE_TEST_KEY, FAKE_SECRET, transport=httpx.MockTransport(handler)) as gw:
                status = check_billing_readiness(
                    db,
                    gw,
                    SAMPLE_CATALOG,
                    SAMPLE_TIERS,
                    key_id=FAKE_TEST_KEY,
                    key_secret=FAKE_SECRET,
                    webhook_secret=FAKE_WEBHOOK_SECRET,
                )

        assert status["plans_api_ok"] is True
        assert status["subscriptions_api_ok"] is False
        assert status["subscriptions_api_error"]["category"] == "auth_failed"
        assert status["currencies_ready"] == {"INR": False, "USD": False}
        assert status["ready"] is False

        serialized = json.dumps(status)
        assert FAKE_TEST_KEY not in serialized
        assert FAKE_SECRET not in serialized
        assert FAKE_WEBHOOK_SECRET not in serialized

    def test_unconfigured_readiness_skips_api_calls(self):
        _, Session = _make_memory_db()
        handler, _, _, requests = _make_in_memory_razorpay_handler()

        with Session() as db, RazorpayGateway("", "", transport=httpx.MockTransport(handler)) as gw:
            status = check_billing_readiness(
                db,
                gw,
                SAMPLE_CATALOG,
                SAMPLE_TIERS,
                key_id="your_key_here",
                key_secret="placeholder",
                webhook_secret="",
            )

        assert requests == []
        assert status["configured"] is False
        assert status["ready"] is False
        assert len(status["missing_mappings"]) == 6


class TestSyncCli:
    def test_apply_live_without_confirm_live_exits_nonzero_without_creating(
        self, monkeypatch, capsys
    ):
        monkeypatch.setenv("RAZORPAY_KEY_ID", FAKE_LIVE_KEY)
        monkeypatch.setenv("RAZORPAY_KEY_SECRET", FAKE_SECRET)

        with patch.object(cli_module, "init_db") as mock_init_db, patch.object(
            cli_module, "sync_razorpay_plans"
        ) as mock_sync:
            code = cli_module.main(["--apply", "--mode", "live"])

        assert code != 0
        mock_init_db.assert_not_called()
        mock_sync.assert_not_called()
        assert "confirm-live" in capsys.readouterr().err

    def test_mode_key_prefix_mismatch_exits_nonzero(self, monkeypatch, capsys):
        monkeypatch.setenv("RAZORPAY_KEY_ID", FAKE_TEST_KEY)
        monkeypatch.setenv("RAZORPAY_KEY_SECRET", FAKE_SECRET)

        with patch.object(cli_module, "init_db") as mock_init_db, patch.object(
            cli_module, "sync_razorpay_plans"
        ) as mock_sync:
            code = cli_module.main(["--dry-run", "--mode", "live"])

        assert code != 0
        mock_init_db.assert_not_called()
        mock_sync.assert_not_called()
        err_out = capsys.readouterr().err
        assert "Mode mismatch" in err_out
        assert FAKE_TEST_KEY not in err_out

    def test_dry_run_with_mocked_gateway_exits_0_and_prints_summary(
        self, monkeypatch, capsys
    ):
        _, Session = _make_memory_db()
        small_catalog = {"pro": {"monthly": {"inr_paise": 99900, "usd_cents": 1200}}}
        small_tiers = ("pro",)
        ckey = build_catalog_key("test", "default", "v1", "pro", "monthly", "INR", 99900)
        remote_plans = [
            _remote_plan(
                "plan_existing_cli",
                period="monthly",
                amount=99900,
                currency="INR",
                notes={"tuff_catalog_key": ckey},
            )
        ]
        handler, _, created_payloads, _ = _make_in_memory_razorpay_handler(remote_plans)

        with Session() as seed_db:
            seed_db.add(
                BillingPlan(
                    catalog_key=ckey,
                    plan_id="plan_existing_cli",
                    mode="test",
                    merchant_account="default",
                    pricing_version="v1",
                    tier="pro",
                    billing_cycle="monthly",
                    currency="INR",
                    amount=99900,
                    status="active",
                )
            )
            seed_db.commit()

        monkeypatch.setenv("RAZORPAY_KEY_ID", FAKE_TEST_KEY)
        monkeypatch.setenv("RAZORPAY_KEY_SECRET", FAKE_SECRET)

        def fake_gateway(key_id: str, key_secret: str) -> RazorpayGateway:
            return RazorpayGateway(key_id, key_secret, transport=httpx.MockTransport(handler))

        with patch.object(cli_module, "_load_catalog_constants", return_value=(small_catalog, small_tiers)), patch.object(
            cli_module, "init_db"
        ), patch.object(cli_module, "SessionLocal", Session), patch.object(
            cli_module, "RazorpayGateway", side_effect=fake_gateway
        ):
            code = cli_module.main(["--dry-run", "--mode", "test", "--currencies", "INR"])

        out = capsys.readouterr().out
        assert code == 0
        assert created_payloads == []
        assert "DRY-RUN" in out
        assert "expected=1 valid=1" in out
        assert FAKE_TEST_KEY not in out
        assert FAKE_SECRET not in out

    def test_dry_run_json_reports_missing_and_exits_1(self, monkeypatch, capsys):
        _, Session = _make_memory_db()
        small_catalog = {"pro": {"monthly": {"inr_paise": 99900, "usd_cents": 1200}}}
        handler, _, _, _ = _make_in_memory_razorpay_handler()

        monkeypatch.setenv("RAZORPAY_KEY_ID", FAKE_TEST_KEY)
        monkeypatch.setenv("RAZORPAY_KEY_SECRET", FAKE_SECRET)

        def fake_gateway(key_id: str, key_secret: str) -> RazorpayGateway:
            return RazorpayGateway(key_id, key_secret, transport=httpx.MockTransport(handler))

        with patch.object(cli_module, "_load_catalog_constants", return_value=(small_catalog, ("pro",))), patch.object(
            cli_module, "init_db"
        ), patch.object(cli_module, "SessionLocal", Session), patch.object(
            cli_module, "RazorpayGateway", side_effect=fake_gateway
        ):
            code = cli_module.main(["--dry-run", "--currencies", "INR", "--json"])

        assert code == 1
        parsed = json.loads(capsys.readouterr().out)
        assert parsed["summary"]["missing"] == 1
        assert parsed["summary"]["ok"] is False
