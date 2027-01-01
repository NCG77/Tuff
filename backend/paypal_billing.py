"""Server-side PayPal Subscriptions and webhook verification."""

import hashlib
import os
import re
import threading
import time
from decimal import Decimal, InvalidOperation
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

from db import BillingPlan


class PayPalBilling:
    def __init__(self):
        self.mode = os.getenv("PAYPAL_MODE", "sandbox").strip().lower()
        self.client_id = os.getenv("PAYPAL_CLIENT_ID", "").strip()
        self.secret = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
        self.webhook_id = os.getenv("PAYPAL_WEBHOOK_ID", "").strip()
        self.base_url = {
            "sandbox": "https://api-m.sandbox.paypal.com",
            "live": "https://api-m.paypal.com",
        }.get(self.mode)
        self._token = None
        self._token_expires_at = 0.0
        self._token_lock = threading.Lock()

    def _fetch_token(self, client: httpx.Client, *, force_refresh: bool = False) -> str:
        with self._token_lock:
            now = time.monotonic()
            if not force_refresh and self._token and now < self._token_expires_at:
                return self._token
            token_resp = client.post(
                "/v1/oauth2/token",
                data={"grant_type": "client_credentials"},
                auth=(self.client_id, self.secret),
            )
            token_resp.raise_for_status()
            token_data = token_resp.json()
            access_token = token_data["access_token"]
            expires_in = token_data.get("expires_in", 300)
            try:
                ttl = max(0, int(expires_in) - 60)
            except (TypeError, ValueError):
                ttl = 240
            self._token = access_token
            self._token_expires_at = time.monotonic() + ttl
            return access_token

    @staticmethod
    def _validate_id(value: str, pattern: str, label: str) -> str:
        cleaned = (value or "").strip()
        if not re.fullmatch(pattern, cleaned):
            raise HTTPException(503, f"Invalid PayPal {label}.")
        return cleaned

    def request(self, method, path, *, body=None, request_id=None):
        if not self.base_url or not all((self.client_id, self.secret, self.webhook_id)):
            raise HTTPException(
                503, "PayPal subscriptions are temporarily unavailable."
            )
        try:
            with httpx.Client(
                base_url=self.base_url,
                timeout=10,
                follow_redirects=False,
            ) as client:
                token = self._fetch_token(client)
                headers = {"Authorization": f"Bearer {token}"}
                if request_id:
                    headers["PayPal-Request-Id"] = request_id
                response = client.request(method, path, json=body, headers=headers)
                if response.status_code == 401:
                    token = self._fetch_token(client, force_refresh=True)
                    headers["Authorization"] = f"Bearer {token}"
                    response = client.request(method, path, json=body, headers=headers)
                response.raise_for_status()
                return response.json() if response.content else {}
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise HTTPException(
                502, "PayPal could not complete the billing request. Please retry."
            ) from exc

    def verify_event(self, headers, event):
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,64}", self.webhook_id):
            return False
        fields = (
            "auth_algo",
            "cert_url",
            "transmission_id",
            "transmission_sig",
            "transmission_time",
        )
        proof = {
            field: headers.get("paypal-" + field.replace("_", "-")) for field in fields
        }
        if not all(proof.values()):
            return False
        result = self.request(
            "POST",
            "/v1/notifications/verify-webhook-signature",
            body={
                **proof,
                "webhook_id": self.webhook_id,
                "webhook_event": event,
            },
        )
        return result.get("verification_status") == "SUCCESS"

    def _subscription_details(self, subscription_id: str):
        valid_id = self._validate_id(
            subscription_id, r"I-[A-Za-z0-9]+", "subscription ID"
        )
        return self.request("GET", f"/v1/billing/subscriptions/{valid_id}")

    def _plan_details(self, plan_id, *, missing_ok=False):
        if not re.fullmatch(r"P-[A-Za-z0-9]+", plan_id):
            raise HTTPException(503, "This PayPal plan is temporarily unavailable.")
        try:
            return self.request("GET", f"/v1/billing/plans/{plan_id}")
        except HTTPException as exc:
            error = exc.__cause__
            if (
                missing_ok
                and isinstance(error, httpx.HTTPStatusError)
                and error.response.status_code == 404
            ):
                return {}
            raise

    @staticmethod
    def _matches_plan(plan, plan_id, cycle, cents):
        cycles = plan.get("billing_cycles", [])
        preferences = plan.get("payment_preferences", {})
        fee = preferences.get("setup_fee") or {"value": "0"}
        tax = plan.get("taxes") or {"percentage": "0"}
        if (
            plan.get("id") == plan_id
            and plan.get("status") == "ACTIVE"
            and len(cycles) == 1
        ):
            regular = cycles[0]
            frequency = regular.get("frequency", {})
            price = regular.get("pricing_scheme", {}).get("fixed_price", {})
            return (
                regular.get("tenure_type") == "REGULAR"
                and regular.get("total_cycles") == 0
                and frequency.get("interval_unit")
                == ("MONTH" if cycle == "monthly" else "YEAR")
                and frequency.get("interval_count") == 1
                and price.get("currency_code") == "USD"
                and decimal_amount(price.get("value")) == Decimal(cents) / 100
                and decimal_amount(fee.get("value")) == 0
                and decimal_amount(tax.get("percentage")) == 0
            )
        return False

    def plan(self, db, tier, cycle, cents):
        product_id = os.getenv("PAYPAL_PRODUCT_ID", "").strip()
        if not product_id:
            plan_id = os.getenv(
                f"PAYPAL_PLAN_{tier.upper()}_{cycle.upper()}", ""
            ).strip()
            if self._matches_plan(self._plan_details(plan_id), plan_id, cycle, cents):
                return plan_id
            raise HTTPException(
                503, "This PayPal plan does not match Tuff's published pricing."
            )
        if not re.fullmatch(r"[A-Za-z0-9_-]{6,50}", product_id):
            raise HTTPException(503, "The PayPal product ID is invalid.")

        account_key = hashlib.sha256(self.client_id.encode()).hexdigest()
        key = (
            f"paypal:{self.mode}:{account_key}:{product_id}:{tier}:{cycle}:USD:{cents}"
        )
        cached = db.get(BillingPlan, key)
        previous_id = cached.plan_id if cached else ""
        if cached:
            plan = self._plan_details(previous_id, missing_ok=True)
            if plan.get("product_id") == product_id and self._matches_plan(
                plan, previous_id, cycle, cents
            ):
                return previous_id

        name = f"Tuff {tier.title()} {cycle.title()}"
        plan_id = self._find_or_create_plan(
            product_id, name, cycle, cents, key, previous_id
        )
        if cached:
            cached.plan_id = plan_id
        else:
            try:
                with db.begin_nested():
                    db.add(BillingPlan(catalog_key=key, plan_id=plan_id))
            except IntegrityError:
                return db.get(BillingPlan, key).plan_id
        return plan_id

    def _find_or_create_plan(self, product_id, name, cycle, cents, key, previous_id):
        # PayPal's list response is a summary. Check the full terms before reuse.
        page = 1
        while True:
            query = urlencode(
                {
                    "product_id": product_id,
                    "page_size": 20,
                    "page": page,
                    "total_required": "true",
                }
            )
            result = self.request("GET", f"/v1/billing/plans?{query}")
            for candidate in result.get("plans", []):
                if (
                    candidate.get("name", "").casefold() != name.casefold()
                    or candidate.get("status") != "ACTIVE"
                ):
                    continue
                plan_id = candidate["id"]
                plan = self._plan_details(plan_id, missing_ok=True)
                if plan.get("product_id") == product_id and self._matches_plan(
                    plan, plan_id, cycle, cents
                ):
                    return plan_id
            if page >= result.get("total_pages", 1):
                break
            page += 1

        request_id = hashlib.sha256(
            f"create-plan:{key}:{previous_id}".encode()
        ).hexdigest()[:36]
        created = self.request(
            "POST",
            "/v1/billing/plans",
            request_id=request_id,
            body={
                "product_id": product_id,
                "name": name,
                "status": "ACTIVE",
                "billing_cycles": [
                    {
                        "frequency": {
                            "interval_unit": "MONTH" if cycle == "monthly" else "YEAR",
                            "interval_count": 1,
                        },
                        "tenure_type": "REGULAR",
                        "sequence": 1,
                        "total_cycles": 0,
                        "pricing_scheme": {
                            "fixed_price": {
                                "currency_code": "USD",
                                "value": f"{Decimal(cents) / 100:.2f}",
                            }
                        },
                    }
                ],
                "payment_preferences": {
                    "auto_bill_outstanding": False,
                    "payment_failure_threshold": 2,
                },
            },
        )
        plan_id = created.get("id", "")
        plan = self._plan_details(plan_id)
        if plan.get("product_id") == product_id and self._matches_plan(
            plan, plan_id, cycle, cents
        ):
            return plan_id
        raise HTTPException(502, "PayPal did not return a matching active plan.")

    def approval_url(self, subscription):
        host = "www.paypal.com" if self.mode == "live" else "www.sandbox.paypal.com"
        for link in subscription.get("links", []):
            if link.get("rel") != "approve":
                continue
            url = link.get("href", "")
            parsed = urlsplit(url)
            if parsed.scheme == "https" and parsed.netloc == host:
                return url
        raise HTTPException(502, "PayPal did not return a checkout link.")


def decimal_amount(value):
    try:
        amount = Decimal(str(value))
        return amount if amount.is_finite() else None
    except InvalidOperation:
        return None
