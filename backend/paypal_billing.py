"""Server-side PayPal Subscriptions and webhook verification."""

import os
import re
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException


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

    def request(self, method, path, *, body=None, request_id=None):
        if not self.base_url or not all((self.client_id, self.secret, self.webhook_id)):
            raise HTTPException(503, "PayPal subscriptions are temporarily unavailable.")
        try:
            with httpx.Client(base_url=self.base_url, timeout=10) as client:
                if self._token is None:
                    token = client.post("/v1/oauth2/token", data={"grant_type": "client_credentials"},
                                        auth=(self.client_id, self.secret))
                    token.raise_for_status()
                    self._token = token.json()["access_token"]
                headers = {"Authorization": f"Bearer {self._token}"}
                if request_id:
                    headers["PayPal-Request-Id"] = request_id
                response = client.request(method, path, json=body, headers=headers)
                response.raise_for_status()
                return response.json() if response.content else {}
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise HTTPException(502, "PayPal could not complete the billing request. Please retry.") from exc

    def verify_event(self, headers, event):
        fields = ("auth_algo", "cert_url", "transmission_id", "transmission_sig", "transmission_time")
        proof = {field: headers.get("paypal-" + field.replace("_", "-")) for field in fields}
        if not all(proof.values()):
            return False
        result = self.request("POST", "/v1/notifications/verify-webhook-signature", body={
            **proof, "webhook_id": self.webhook_id, "webhook_event": event,
        })
        return result.get("verification_status") == "SUCCESS"

    def plan(self, tier, cycle, cents):
        plan_id = os.getenv(f"PAYPAL_PLAN_{tier.upper()}_{cycle.upper()}", "").strip()
        if not re.fullmatch(r"P-[A-Za-z0-9]+", plan_id):
            raise HTTPException(503, "This PayPal plan is temporarily unavailable.")
        plan = self.request("GET", f"/v1/billing/plans/{plan_id}")
        cycles = plan.get("billing_cycles", [])
        preferences = plan.get("payment_preferences", {})
        fee = preferences.get("setup_fee") or {"value": "0"}
        tax = plan.get("taxes") or {"percentage": "0"}
        if plan.get("id") == plan_id and plan.get("status") == "ACTIVE" and len(cycles) == 1:
            regular = cycles[0]
            frequency = regular.get("frequency", {})
            price = regular.get("pricing_scheme", {}).get("fixed_price", {})
            if (
                regular.get("tenure_type") == "REGULAR"
                and regular.get("total_cycles") == 0
                and frequency.get("interval_unit") == ("MONTH" if cycle == "monthly" else "YEAR")
                and frequency.get("interval_count") == 1
                and price.get("currency_code") == "USD"
                and decimal_amount(price.get("value")) == Decimal(cents) / 100
                and decimal_amount(fee.get("value")) == 0
                and decimal_amount(tax.get("percentage")) == 0
            ):
                return plan_id
        raise HTTPException(503, "This PayPal plan does not match Tuff's published pricing.")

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
