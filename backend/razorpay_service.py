"""Production Razorpay HTTP gateway, plan catalog sync, and readiness checks."""

from __future__ import annotations

import logging
import re
import uuid
from typing import Any, Iterator, Mapping, Optional, Sequence

import httpx
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from db import BillingPlan, utcnow

logger = logging.getLogger(__name__)

RAZORPAY_API_BASE_URL = "https://api.razorpay.com/v1"
DEFAULT_TIMEOUT = httpx.Timeout(10.0, connect=5.0)
SUPPORTED_CURRENCIES = ("INR", "USD")
_CURRENCY_AMOUNT_KEY = {
    "INR": "inr_paise",
    "USD": "usd_cents",
}
_PURCHASABLE_CYCLES = ("monthly", "yearly")
_UNSUPPORTED_PLAN_TERMS = (
    "currency",
    "international",
    "not enabled",
    "not supported",
    "feature",
)

_RZP_KEY_RE = re.compile(r"\brzp_(?:live|test)_[A-Za-z0-9]+\b|\brzp_[A-Za-z0-9_]{8,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*")
_BASIC_RE = re.compile(r"(?i)\b(Basic)\s+[A-Za-z0-9+/]+=*")
_DB_URI_RE = re.compile(r"(://)[^:@/\s]+:[^@/\s]+(@)")


def _is_placeholder(value: str | None) -> bool:
    lowered = (value or "").strip().lower()
    return (
        not lowered
        or "your_" in lowered
        or "your-" in lowered
        or lowered.endswith("_here")
        or lowered in {"placeholder", "changeme", "example", "none", "null"}
    )


def redact_razorpay_text(text: str) -> str:
    """Mask API keys, AWS keys, auth headers, and database credentials in text."""
    cleaned = str(text or "")
    cleaned = _DB_URI_RE.sub(r"\1***:***\2", cleaned)
    cleaned = _BEARER_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _BASIC_RE.sub(r"\1 [REDACTED]", cleaned)
    cleaned = _RZP_KEY_RE.sub("[REDACTED]", cleaned)
    cleaned = _AWS_KEY_RE.sub("[REDACTED]", cleaned)
    return cleaned


def detect_razorpay_mode(key_id: str | None) -> str:
    """Classify a Razorpay key ID as live, test, invalid, or unconfigured."""
    cleaned = (key_id or "").strip()
    if not cleaned:
        return "unconfigured"
    if cleaned.startswith("rzp_live_") and len(cleaned) > len("rzp_live_"):
        return "live"
    if cleaned.startswith("rzp_test_") and len(cleaned) > len("rzp_test_"):
        return "test"
    return "invalid"


def build_catalog_key(
    mode: str,
    merchant_account: str,
    pricing_version: str,
    tier: str,
    cycle: str,
    currency: str,
    amount: int,
) -> str:
    """Build a key-rotation-safe catalog identifier for a Razorpay plan."""
    norm_mode = str(mode or "").strip().lower()
    norm_merchant = str(merchant_account or "default").strip().lower()
    norm_version = str(pricing_version or "v1").strip().lower()
    norm_tier = str(tier or "").strip().lower()
    norm_cycle = str(cycle or "").strip().lower()
    norm_currency = str(currency or "").strip().upper()
    norm_amount = int(amount)
    return (
        f"{norm_mode}:{norm_merchant}:{norm_version}:"
        f"{norm_tier}:{norm_cycle}:{norm_currency}:{norm_amount}"
    )


class RazorpayGatewayError(Exception):
    """Structured, redacted error raised by RazorpayGateway operations."""

    def __init__(
        self,
        *,
        operation: str,
        category: str,
        upstream_status: Optional[int],
        http_status: int,
        safe_message: str,
        correlation_id: str,
        retryable: bool,
    ) -> None:
        self.operation = operation
        self.category = category
        self.upstream_status = upstream_status
        self.http_status = http_status
        self.safe_message = safe_message
        self.correlation_id = correlation_id
        self.retryable = retryable
        super().__init__(
            f"[{correlation_id}] {operation} failed ({category}, "
            f"upstream_status={upstream_status}): {safe_message}"
        )

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "category": self.category,
            "upstream_status": self.upstream_status,
            "http_status": self.http_status,
            "safe_message": self.safe_message,
            "correlation_id": self.correlation_id,
            "retryable": self.retryable,
        }


def _extract_error_details(response: httpx.Response) -> tuple[str, str]:
    """Safely extract (code, description) from JSON, string-error, or text responses."""
    try:
        payload = response.json()
    except ValueError:
        snippet = (response.text or "").strip()[:300]
        return "", redact_razorpay_text(snippet)

    if isinstance(payload, dict):
        err = payload.get("error")
        if isinstance(err, str):
            return "", redact_razorpay_text(err[:300])
        if isinstance(err, dict):
            code = str(err.get("code") or "").strip()[:100]
            desc = str(err.get("description") or err.get("reason") or err.get("field") or "").strip()[:300]
            return redact_razorpay_text(code), redact_razorpay_text(desc)
        msg = payload.get("message") or payload.get("description")
        if isinstance(msg, str):
            return "", redact_razorpay_text(msg[:300])

    snippet = (response.text or "").strip()[:300]
    return "", redact_razorpay_text(snippet)


class RazorpayGateway:
    """Direct httpx client for Razorpay REST v1 API with strict error classification."""

    def __init__(
        self,
        key_id: str,
        key_secret: str,
        *,
        base_url: str = RAZORPAY_API_BASE_URL,
        timeout: httpx.Timeout = DEFAULT_TIMEOUT,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self._key_id = (key_id or "").strip()
        self._key_secret = (key_secret or "").strip()
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._client = httpx.Client(
            base_url=self._base_url,
            timeout=self._timeout,
            transport=transport,
            headers={"Accept": "application/json"},
        )

    @property
    def mode(self) -> str:
        return detect_razorpay_mode(self._key_id)

    @property
    def configured(self) -> bool:
        return (
            self.mode in ("live", "test")
            and not _is_placeholder(self._key_id)
            and not _is_placeholder(self._key_secret)
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "RazorpayGateway":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _log_failure(
        self,
        *,
        operation: str,
        category: str,
        upstream_status: Optional[int],
        correlation_id: str,
        detail: str,
    ) -> None:
        safe_detail = redact_razorpay_text(detail)[:300]
        logger.warning(
            "Razorpay request failed operation=%s category=%s upstream_status=%s correlation_id=%s detail=%s",
            operation,
            category,
            upstream_status,
            correlation_id,
            safe_detail,
        )

    def _raise_error(
        self,
        *,
        operation: str,
        category: str,
        upstream_status: Optional[int],
        http_status: int,
        safe_message: str,
        correlation_id: str,
        retryable: bool,
        detail: str = "",
        cause: Optional[BaseException] = None,
    ) -> None:
        self._log_failure(
            operation=operation,
            category=category,
            upstream_status=upstream_status,
            correlation_id=correlation_id,
            detail=detail or safe_message,
        )
        err = RazorpayGatewayError(
            operation=operation,
            category=category,
            upstream_status=upstream_status,
            http_status=http_status,
            safe_message=safe_message,
            correlation_id=correlation_id,
            retryable=retryable,
        )
        if cause is not None:
            raise err from cause
        raise err

    def _request(
        self,
        operation: str,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        correlation_id = uuid.uuid4().hex[:12]

        if not self.configured:
            self._raise_error(
                operation=operation,
                category="config_missing",
                upstream_status=None,
                http_status=503,
                safe_message="Razorpay subscriptions are not configured.",
                correlation_id=correlation_id,
                retryable=False,
                detail="missing or invalid Razorpay credentials",
            )

        try:
            response = self._client.request(
                method,
                path,
                params=params,
                json=json_body,
                auth=(self._key_id, self._key_secret),
            )
        except httpx.TimeoutException as exc:
            self._raise_error(
                operation=operation,
                category="timeout",
                upstream_status=None,
                http_status=504,
                safe_message="Razorpay timed out while handling the request. Please retry.",
                correlation_id=correlation_id,
                retryable=True,
                detail=f"{type(exc).__name__}: {exc}",
                cause=exc,
            )
        except httpx.TransportError as exc:
            self._raise_error(
                operation=operation,
                category="connection_error",
                upstream_status=None,
                http_status=502,
                safe_message="Could not reach Razorpay. Please retry.",
                correlation_id=correlation_id,
                retryable=True,
                detail=f"{type(exc).__name__}: {exc}",
                cause=exc,
            )
        except Exception as exc:
            self._raise_error(
                operation=operation,
                category="unexpected",
                upstream_status=None,
                http_status=502,
                safe_message="Razorpay could not complete the request. Please retry.",
                correlation_id=correlation_id,
                retryable=False,
                detail=f"{type(exc).__name__}: {exc}",
                cause=exc,
            )

        if 200 <= response.status_code < 300:
            try:
                data = response.json()
            except ValueError as exc:
                self._raise_error(
                    operation=operation,
                    category="provider_error",
                    upstream_status=response.status_code,
                    http_status=502,
                    safe_message="Razorpay returned an unreadable response. Please retry.",
                    correlation_id=correlation_id,
                    retryable=True,
                    detail="non-JSON 2xx response",
                    cause=exc,
                )
            if not isinstance(data, dict):
                self._raise_error(
                    operation=operation,
                    category="provider_error",
                    upstream_status=response.status_code,
                    http_status=502,
                    safe_message="Razorpay returned an unexpected response. Please retry.",
                    correlation_id=correlation_id,
                    retryable=True,
                    detail=f"expected JSON object, got {type(data).__name__}",
                )
            return data

        status = response.status_code
        error_code, error_description = _extract_error_details(response)
        detail = f"code={error_code or 'none'} desc={error_description or 'empty'}"

        if status in (401, 403):
            self._raise_error(
                operation=operation,
                category="auth_failed",
                upstream_status=status,
                http_status=503,
                safe_message=(
                    "Subscription billing isn't enabled on our payment account yet. "
                    "Please try again later or contact support."
                ),
                correlation_id=correlation_id,
                retryable=False,
                detail=detail,
            )
        if status in (400, 422):
            combined = f"{error_code} {error_description}".lower()
            if any(term in combined for term in _UNSUPPORTED_PLAN_TERMS):
                self._raise_error(
                    operation=operation,
                    category="unsupported_plan",
                    upstream_status=status,
                    http_status=502,
                    safe_message=(
                        "This payment currency or plan isn't available right now. "
                        "Try switching between INR and USD or contact support."
                    ),
                    correlation_id=correlation_id,
                    retryable=False,
                    detail=detail,
                )
            self._raise_error(
                operation=operation,
                category="invalid_request",
                upstream_status=status,
                http_status=502,
                safe_message="Razorpay rejected the billing request. Please retry or contact support.",
                correlation_id=correlation_id,
                retryable=False,
                detail=detail,
            )
        if status == 429:
            self._raise_error(
                operation=operation,
                category="rate_limited",
                upstream_status=status,
                http_status=503,
                safe_message="Payment provider is temporarily busy. Please retry shortly.",
                correlation_id=correlation_id,
                retryable=True,
                detail=detail,
            )
        if status >= 500:
            self._raise_error(
                operation=operation,
                category="provider_error",
                upstream_status=status,
                http_status=502,
                safe_message="Razorpay could not complete the request. Please retry.",
                correlation_id=correlation_id,
                retryable=True,
                detail=detail,
            )

        self._raise_error(
            operation=operation,
            category="invalid_request",
            upstream_status=status,
            http_status=502,
            safe_message="Razorpay could not complete the request. Please retry.",
            correlation_id=correlation_id,
            retryable=False,
            detail=detail,
        )

    def list_plans(self, count: int = 100, skip: int = 0) -> dict[str, Any]:
        return self._request(
            "list_plans",
            "GET",
            "/plans",
            params={"count": int(count), "skip": int(skip)},
        )

    def fetch_plan(self, plan_id: str) -> dict[str, Any]:
        return self._request("fetch_plan", "GET", f"/plans/{plan_id}")

    def create_plan(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("create_plan", "POST", "/plans", json_body=payload)

    def list_subscriptions(self, count: int = 100, skip: int = 0) -> dict[str, Any]:
        return self._request(
            "list_subscriptions",
            "GET",
            "/subscriptions",
            params={"count": int(count), "skip": int(skip)},
        )

    def fetch_subscription(self, subscription_id: str) -> dict[str, Any]:
        return self._request(
            "fetch_subscription",
            "GET",
            f"/subscriptions/{subscription_id}",
        )

    def create_subscription(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "create_subscription",
            "POST",
            "/subscriptions",
            json_body=payload,
        )

    def cancel_subscription(
        self,
        subscription_id: str,
        cancel_at_cycle_end: bool = True,
    ) -> dict[str, Any]:
        return self._request(
            "cancel_subscription",
            "POST",
            f"/subscriptions/{subscription_id}/cancel",
            json_body={"cancel_at_cycle_end": bool(cancel_at_cycle_end)},
        )

    def fetch_payment(self, payment_id: str) -> dict[str, Any]:
        return self._request("fetch_payment", "GET", f"/payments/{payment_id}")


def iter_expected_catalog(
    plan_catalog: Mapping[str, Mapping[str, Mapping[str, Any]]],
    purchasable_tiers: Sequence[str],
    currencies: Sequence[str] = SUPPORTED_CURRENCIES,
) -> Iterator[dict[str, Any]]:
    """Yield validated plan specifications for all purchasable tier/cycle/currency combos."""
    normalized_currencies = tuple(str(c or "").strip().upper() for c in currencies)
    for currency in normalized_currencies:
        if currency not in _CURRENCY_AMOUNT_KEY:
            raise ValueError(f"Unsupported currency: {currency!r}")

    for raw_tier in purchasable_tiers:
        tier = str(raw_tier).strip().lower()
        tier_cfg = plan_catalog.get(tier)
        if not isinstance(tier_cfg, Mapping):
            raise ValueError(f"Tier {tier!r} is missing from plan catalog")
        for cycle in _PURCHASABLE_CYCLES:
            cycle_cfg = tier_cfg.get(cycle)
            if not isinstance(cycle_cfg, Mapping):
                continue
            for currency in normalized_currencies:
                amount_key = _CURRENCY_AMOUNT_KEY[currency]
                amount = cycle_cfg.get(amount_key)
                if isinstance(amount, bool) or not isinstance(amount, int) or amount < 100:
                    raise ValueError(
                        f"Invalid amount for {tier}/{cycle}/{currency}: {amount!r} (must be int >= 100)"
                    )
                yield {
                    "tier": tier,
                    "cycle": cycle,
                    "currency": currency,
                    "amount": amount,
                    "period": cycle,
                    "interval": 1,
                }


def list_all_plans(
    gateway: RazorpayGateway,
    *,
    page_size: int = 100,
    max_pages: int = 50,
) -> list[dict[str, Any]]:
    """Paginate through all Razorpay plans with deduplication and a page safety cap."""
    count = max(1, min(int(page_size), 100))
    skip = 0
    seen_ids: set[str] = set()
    plans: list[dict[str, Any]] = []

    for _ in range(max_pages):
        page = gateway.list_plans(count=count, skip=skip)
        items = page.get("items") if isinstance(page, dict) else None
        if not isinstance(items, list) or not items:
            break
        for item in items:
            if not isinstance(item, dict):
                continue
            pid = item.get("id")
            if isinstance(pid, str) and pid:
                if pid in seen_ids:
                    continue
                seen_ids.add(pid)
            plans.append(item)
        if len(items) < count:
            break
        skip += len(items)

    return plans


def _plan_matches_spec(remote_plan: Mapping[str, Any], spec: Mapping[str, Any]) -> bool:
    if str(remote_plan.get("period") or "").strip().lower() != str(spec["period"]).strip().lower():
        return False
    try:
        remote_interval = int(remote_plan.get("interval", 0))
    except (TypeError, ValueError):
        return False
    if remote_interval != int(spec.get("interval", 1)):
        return False
    item = remote_plan.get("item")
    if not isinstance(item, Mapping):
        return False
    remote_currency = str(item.get("currency") or "").strip().upper()
    if remote_currency != str(spec["currency"]).strip().upper():
        return False
    try:
        remote_amount = int(item.get("amount"))
    except (TypeError, ValueError):
        return False
    return remote_amount == int(spec["amount"])


def match_remote_plan(
    remote_plans: Sequence[Mapping[str, Any]],
    spec: Mapping[str, Any],
    catalog_key: str,
) -> Optional[dict[str, Any]]:
    """Match a remote Razorpay plan by notes.tuff_catalog_key first, then exact spec."""
    for plan in remote_plans:
        if not isinstance(plan, Mapping):
            continue
        notes = plan.get("notes")
        if isinstance(notes, Mapping) and notes.get("tuff_catalog_key") == catalog_key:
            return dict(plan)

    for plan in remote_plans:
        if not isinstance(plan, Mapping):
            continue
        if _plan_matches_spec(plan, spec):
            return dict(plan)

    return None


def _upsert_billing_plan(
    db: Session,
    *,
    catalog_key: str,
    plan_id: str,
    mode: str,
    merchant_account: str,
    pricing_version: str,
    spec: Mapping[str, Any],
) -> BillingPlan:
    now = utcnow()
    existing = db.get(BillingPlan, catalog_key)
    if existing is None:
        row = BillingPlan(
            catalog_key=catalog_key,
            plan_id=plan_id,
            mode=mode,
            merchant_account=merchant_account,
            pricing_version=pricing_version,
            tier=spec["tier"],
            billing_cycle=spec["cycle"],
            currency=spec["currency"],
            amount=int(spec["amount"]),
            status="active",
            last_verified_at=now,
            created_at=now,
            updated_at=now,
        )
        db.add(row)
    else:
        existing.mode = mode
        existing.merchant_account = merchant_account
        existing.pricing_version = pricing_version
        existing.tier = spec["tier"]
        existing.billing_cycle = spec["cycle"]
        existing.currency = spec["currency"]
        existing.amount = int(spec["amount"])
        existing.status = "active"
        existing.last_verified_at = now
        existing.updated_at = now
        row = existing

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        refetched = db.get(BillingPlan, catalog_key)
        if refetched is None:
            raise
        return refetched
    return row


def sync_razorpay_plans(
    db: Session,
    gateway: RazorpayGateway,
    plan_catalog: Mapping[str, Mapping[str, Mapping[str, Any]]],
    purchasable_tiers: Sequence[str],
    *,
    mode: str,
    merchant_account: str = "default",
    pricing_version: str = "v1",
    currencies: Sequence[str] = SUPPORTED_CURRENCIES,
    apply: bool = False,
) -> dict[str, Any]:
    """Reconcile expected catalog plans against Razorpay and persist verified mappings."""
    norm_mode = str(mode or "").strip().lower()
    if norm_mode not in ("test", "live"):
        raise ValueError(f"mode must be 'test' or 'live', got {mode!r}")

    norm_merchant = str(merchant_account or "default").strip().lower()
    norm_version = str(pricing_version or "v1").strip().lower()
    norm_currencies = tuple(str(c or "").strip().upper() for c in currencies)

    report: dict[str, Any] = {
        "valid": [],
        "created": [],
        "reused": [],
        "missing": [],
        "mismatched": [],
        "unsupported": [],
        "errors": [],
        "summary": {},
    }

    expected_specs = list(iter_expected_catalog(plan_catalog, purchasable_tiers, norm_currencies))

    try:
        remote_plans = list_all_plans(gateway)
    except RazorpayGatewayError as exc:
        report["errors"].append(exc.to_safe_dict())
        report["summary"] = {
            "mode": norm_mode,
            "merchant_account": norm_merchant,
            "pricing_version": norm_version,
            "currencies": list(norm_currencies),
            "apply": bool(apply),
            "expected": len(expected_specs),
            "valid": 0,
            "created": 0,
            "reused": 0,
            "missing": 0,
            "mismatched": 0,
            "unsupported": 0,
            "errors": 1,
            "ok": False,
        }
        return report

    remote_by_id: dict[str, dict[str, Any]] = {
        p["id"]: p for p in remote_plans if isinstance(p, dict) and isinstance(p.get("id"), str)
    }

    for spec in expected_specs:
        catalog_key = build_catalog_key(
            norm_mode,
            norm_merchant,
            norm_version,
            spec["tier"],
            spec["cycle"],
            spec["currency"],
            spec["amount"],
        )
        entry_base = {
            "catalog_key": catalog_key,
            "tier": spec["tier"],
            "cycle": spec["cycle"],
            "currency": spec["currency"],
            "amount": spec["amount"],
        }

        existing_row = db.get(BillingPlan, catalog_key)
        if existing_row is not None:
            remote_for_row = remote_by_id.get(existing_row.plan_id)
            if remote_for_row is None:
                report["mismatched"].append(
                    {
                        **entry_base,
                        "plan_id": existing_row.plan_id,
                        "reason": "remote_plan_not_found",
                    }
                )
                continue
            if not _plan_matches_spec(remote_for_row, spec):
                report["mismatched"].append(
                    {
                        **entry_base,
                        "plan_id": existing_row.plan_id,
                        "reason": "remote_plan_spec_mismatch",
                    }
                )
                continue
            if apply:
                _upsert_billing_plan(
                    db,
                    catalog_key=catalog_key,
                    plan_id=existing_row.plan_id,
                    mode=norm_mode,
                    merchant_account=norm_merchant,
                    pricing_version=norm_version,
                    spec=spec,
                )
            report["valid"].append({**entry_base, "plan_id": existing_row.plan_id})
            continue

        matched_remote = match_remote_plan(remote_plans, spec, catalog_key)
        if matched_remote is not None and isinstance(matched_remote.get("id"), str):
            matched_id = matched_remote["id"]
            if apply:
                row = _upsert_billing_plan(
                    db,
                    catalog_key=catalog_key,
                    plan_id=matched_id,
                    mode=norm_mode,
                    merchant_account=norm_merchant,
                    pricing_version=norm_version,
                    spec=spec,
                )
                matched_id = row.plan_id
            report["reused"].append({**entry_base, "plan_id": matched_id})
            continue

        if not apply:
            report["missing"].append(entry_base)
            continue

        payload = {
            "period": spec["period"],
            "interval": spec["interval"],
            "item": {
                "name": f"Tuff {spec['tier'].title()} {spec['cycle']}",
                "amount": spec["amount"],
                "currency": spec["currency"],
                "description": f"Tuff {spec['tier'].title()} ({spec['cycle']}) subscription",
            },
            "notes": {
                "tuff_catalog_key": catalog_key,
                "tuff_mode": norm_mode,
                "tuff_merchant_account": norm_merchant,
                "tuff_pricing_version": norm_version,
                "tuff_tier": spec["tier"],
                "tuff_cycle": spec["cycle"],
                "tuff_currency": spec["currency"],
                "tuff_amount": str(spec["amount"]),
            },
        }
        try:
            created = gateway.create_plan(payload)
        except RazorpayGatewayError as exc:
            err_entry = {**entry_base, **exc.to_safe_dict()}
            if exc.category == "unsupported_plan":
                report["unsupported"].append(err_entry)
            else:
                report["errors"].append(err_entry)
            continue

        created_id = created.get("id") if isinstance(created, dict) else None
        if not isinstance(created_id, str) or not created_id:
            report["errors"].append(
                {
                    **entry_base,
                    "category": "provider_error",
                    "safe_message": "Razorpay did not return a plan ID.",
                }
            )
            continue

        row = _upsert_billing_plan(
            db,
            catalog_key=catalog_key,
            plan_id=created_id,
            mode=norm_mode,
            merchant_account=norm_merchant,
            pricing_version=norm_version,
            spec=spec,
        )
        remote_plans.append(created)
        remote_by_id[created_id] = created
        report["created"].append({**entry_base, "plan_id": row.plan_id})

    has_blocking_issues = bool(
        report["errors"]
        or report["mismatched"]
        or (not apply and report["missing"])
        or (apply and report["unsupported"])
    )
    report["summary"] = {
        "mode": norm_mode,
        "merchant_account": norm_merchant,
        "pricing_version": norm_version,
        "currencies": list(norm_currencies),
        "apply": bool(apply),
        "expected": len(expected_specs),
        "valid": len(report["valid"]),
        "created": len(report["created"]),
        "reused": len(report["reused"]),
        "missing": len(report["missing"]),
        "mismatched": len(report["mismatched"]),
        "unsupported": len(report["unsupported"]),
        "errors": len(report["errors"]),
        "ok": not has_blocking_issues,
    }
    return report


def _row_matches_mapping(
    row: BillingPlan,
    *,
    mode: str,
    merchant_account: str,
    pricing_version: str,
    tier: str,
    cycle: str,
    currency: str,
    amount: int,
) -> tuple[bool, Optional[str]]:
    if not row.plan_id or not str(row.plan_id).strip():
        return False, "missing_plan_id"
    if row.status is not None and str(row.status).strip().lower() != "active":
        return False, "inactive_status"
    checks = (
        ("mode", row.mode, mode),
        ("merchant_account", row.merchant_account, merchant_account),
        ("pricing_version", row.pricing_version, pricing_version),
        ("tier", row.tier, tier),
        ("billing_cycle", row.billing_cycle, cycle),
        ("currency", row.currency, currency),
    )
    for field, actual, expected in checks:
        if actual is not None:
            norm_actual = str(actual).strip().upper() if field == "currency" else str(actual).strip().lower()
            norm_expected = str(expected).strip().upper() if field == "currency" else str(expected).strip().lower()
            if norm_actual != norm_expected:
                return False, f"{field}_mismatch"
    if row.amount is not None and int(row.amount) != int(amount):
        return False, "amount_mismatch"
    return True, None


def resolve_plan_mapping(
    db: Session,
    *,
    mode: str,
    merchant_account: str,
    pricing_version: str,
    tier: str,
    cycle: str,
    currency: str,
    amount: int,
) -> Optional[str]:
    """Strictly read-only lookup returning a verified active plan_id or None."""
    norm_mode = str(mode or "").strip().lower()
    if norm_mode not in ("test", "live"):
        return None
    norm_merchant = str(merchant_account or "default").strip().lower()
    norm_version = str(pricing_version or "v1").strip().lower()
    norm_tier = str(tier or "").strip().lower()
    norm_cycle = str(cycle or "").strip().lower()
    norm_currency = str(currency or "").strip().upper()
    norm_amount = int(amount)

    catalog_key = build_catalog_key(
        norm_mode,
        norm_merchant,
        norm_version,
        norm_tier,
        norm_cycle,
        norm_currency,
        norm_amount,
    )
    row = db.get(BillingPlan, catalog_key)
    if row is None:
        return None
    ok, _ = _row_matches_mapping(
        row,
        mode=norm_mode,
        merchant_account=norm_merchant,
        pricing_version=norm_version,
        tier=norm_tier,
        cycle=norm_cycle,
        currency=norm_currency,
        amount=norm_amount,
    )
    return row.plan_id if ok else None


def check_billing_readiness(
    db: Session,
    gateway: Optional[RazorpayGateway],
    plan_catalog: Mapping[str, Mapping[str, Mapping[str, Any]]],
    purchasable_tiers: Sequence[str],
    *,
    key_id: str,
    key_secret: str,
    webhook_secret: str,
    merchant_account: str = "default",
    pricing_version: str = "v1",
) -> dict[str, Any]:
    """Probe Razorpay API access and DB plan mappings without exposing secrets."""
    mode = detect_razorpay_mode(key_id)
    configured = (
        mode in ("live", "test")
        and not _is_placeholder(key_id)
        and not _is_placeholder(key_secret)
        and not _is_placeholder(webhook_secret)
    )
    norm_merchant = str(merchant_account or "default").strip().lower()
    norm_version = str(pricing_version or "v1").strip().lower()

    plans_api_ok = False
    subscriptions_api_ok = False
    plans_api_error: Optional[dict[str, Any]] = None
    subscriptions_api_error: Optional[dict[str, Any]] = None

    if configured and gateway is not None:
        try:
            gateway.list_plans(count=1)
            plans_api_ok = True
        except RazorpayGatewayError as exc:
            plans_api_error = exc.to_safe_dict()

        try:
            gateway.list_subscriptions(count=1)
            subscriptions_api_ok = True
        except RazorpayGatewayError as exc:
            subscriptions_api_error = exc.to_safe_dict()

    expected_specs = list(
        iter_expected_catalog(plan_catalog, purchasable_tiers, SUPPORTED_CURRENCIES)
    )
    missing_mappings: list[dict[str, Any]] = []
    stale_mappings: list[dict[str, Any]] = []
    valid_by_currency: dict[str, int] = {c: 0 for c in SUPPORTED_CURRENCIES}
    expected_by_currency: dict[str, int] = {c: 0 for c in SUPPORTED_CURRENCIES}

    for spec in expected_specs:
        currency = spec["currency"]
        expected_by_currency[currency] = expected_by_currency.get(currency, 0) + 1
        descriptor = {
            "tier": spec["tier"],
            "cycle": spec["cycle"],
            "currency": currency,
            "amount": spec["amount"],
        }
        if mode not in ("live", "test"):
            missing_mappings.append(descriptor)
            continue

        catalog_key = build_catalog_key(
            mode,
            norm_merchant,
            norm_version,
            spec["tier"],
            spec["cycle"],
            currency,
            spec["amount"],
        )
        row = db.get(BillingPlan, catalog_key)
        if row is None:
            missing_mappings.append(descriptor)
            continue
        ok, reason = _row_matches_mapping(
            row,
            mode=mode,
            merchant_account=norm_merchant,
            pricing_version=norm_version,
            tier=spec["tier"],
            cycle=spec["cycle"],
            currency=currency,
            amount=spec["amount"],
        )
        if ok:
            valid_by_currency[currency] = valid_by_currency.get(currency, 0) + 1
        else:
            stale_mappings.append({**descriptor, "reason": reason})

    valid_mappings = sum(valid_by_currency.values())
    currencies_ready = {
        currency: bool(
            configured
            and plans_api_ok
            and subscriptions_api_ok
            and expected_by_currency.get(currency, 0) > 0
            and valid_by_currency.get(currency, 0) == expected_by_currency.get(currency, 0)
        )
        for currency in SUPPORTED_CURRENCIES
    }
    unsupported_currencies = [
        currency
        for currency in SUPPORTED_CURRENCIES
        if plans_api_ok and not currencies_ready[currency]
    ]
    ready = bool(
        configured
        and plans_api_ok
        and subscriptions_api_ok
        and any(currencies_ready.values())
    )

    return {
        "configured": configured,
        "mode": mode,
        "pricing_version": norm_version,
        "plans_api_ok": plans_api_ok,
        "subscriptions_api_ok": subscriptions_api_ok,
        "plans_api_error": plans_api_error,
        "subscriptions_api_error": subscriptions_api_error,
        "expected_combinations": len(expected_specs),
        "valid_mappings": valid_mappings,
        "missing_mappings": missing_mappings,
        "stale_mappings": stale_mappings,
        "unsupported_currencies": unsupported_currencies,
        "currencies_ready": currencies_ready,
        "ready": ready,
    }
