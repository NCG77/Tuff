"""Unit tests for SNS signature verification, SSRF-safe egress, Resend email, and PayPal hardening."""

from __future__ import annotations

import base64
import datetime as dt
import os
import socket
import sys
from unittest.mock import MagicMock, patch

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import egress
import email_service
import paypal_billing
import sns_verify


def _generate_signing_identity():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "sns.us-east-1.amazonaws.com")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _sign_sns_payload(key, payload: dict, version: str = "2") -> dict:
    signed = dict(payload)
    signed["SignatureVersion"] = version
    canonical = sns_verify._build_canonical_string(signed)
    assert canonical is not None
    algo = hashes.SHA1() if version == "1" else hashes.SHA256()
    sig = key.sign(canonical.encode("utf-8"), padding.PKCS1v15(), algo)
    signed["Signature"] = base64.b64encode(sig).decode("ascii")
    return signed


class TestSNSVerify:
    def test_is_strict_sns_url(self):
        assert (
            sns_verify.is_strict_sns_url(
                "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-abc.pem"
            )
            is True
        )
        assert (
            sns_verify.is_strict_sns_url(
                "https://sns.cn-north-1.amazonaws.com.cn:443/cert.pem"
            )
            is True
        )
        # Rejections
        assert (
            sns_verify.is_strict_sns_url("http://sns.us-east-1.amazonaws.com/cert.pem")
            is False
        )
        assert (
            sns_verify.is_strict_sns_url(
                "https://sns.us-east-1.amazonaws.com/not-a-pem"
            )
            is False
        )
        assert (
            sns_verify.is_strict_sns_url(
                "https://user:pass@sns.us-east-1.amazonaws.com/c.pem"
            )
            is False
        )
        assert (
            sns_verify.is_strict_sns_url(
                "https://sns.us-east-1.amazonaws.com:8443/c.pem"
            )
            is False
        )
        assert (
            sns_verify.is_strict_sns_url(
                "https://sns.us-east-1.amazonaws.com.evil.com/c.pem"
            )
            is False
        )
        assert (
            sns_verify.is_strict_sns_url(
                "https://sns.us-east-1.amazonaws.com/c.pem?x=1"
            )
            is False
        )
        assert (
            sns_verify.is_strict_sns_url("https://sns.us-east-1.amazonaws.com/../c.pem")
            is False
        )

    @pytest.mark.parametrize("version", ["1", "2"])
    def test_verify_notification_and_confirmation(self, version):
        key, cert = _generate_signing_identity()
        cert_url = (
            "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-123.pem"
        )

        notif = _sign_sns_payload(
            key,
            {
                "Type": "Notification",
                "MessageId": "msg-1",
                "TopicArn": "arn:aws:sns:us-east-1:123456789012:alerts",
                "Subject": "Alarm",
                "Message": '{"AlarmName":"HighCPU"}',
                "Timestamp": "2026-01-01T00:00:00.000Z",
                "SigningCertURL": cert_url,
            },
            version=version,
        )
        assert (
            sns_verify.verify_sns_message(notif, cert_fetcher=lambda _u: cert) is True
        )

        tampered = dict(notif, Message='{"AlarmName":"Spoofed"}')
        assert (
            sns_verify.verify_sns_message(tampered, cert_fetcher=lambda _u: cert)
            is False
        )

        sub = _sign_sns_payload(
            key,
            {
                "Type": "SubscriptionConfirmation",
                "MessageId": "sub-1",
                "Token": "tok-abc",
                "TopicArn": "arn:aws:sns:us-east-1:123456789012:alerts",
                "Message": "Confirm subscription",
                "SubscribeURL": "https://sns.us-east-1.amazonaws.com/?Action=ConfirmSubscription",
                "Timestamp": "2026-01-01T00:00:00.000Z",
                "SigningCertURL": cert_url,
            },
            version=version,
        )
        assert sns_verify.verify_sns_message(sub, cert_fetcher=lambda _u: cert) is True

    def test_rejects_bad_version_and_untrusted_cert_url(self):
        key, cert = _generate_signing_identity()
        payload = _sign_sns_payload(
            key,
            {
                "Type": "Notification",
                "MessageId": "m",
                "TopicArn": "arn:aws:sns:us-east-1:123456789012:t",
                "Message": "hi",
                "Timestamp": "2026-01-01T00:00:00.000Z",
                "SigningCertURL": "https://evil.example/cert.pem",
            },
        )
        assert (
            sns_verify.verify_sns_message(payload, cert_fetcher=lambda _u: cert)
            is False
        )
        payload["SigningCertURL"] = "https://sns.us-east-1.amazonaws.com/c.pem"
        payload["SignatureVersion"] = "99"
        assert (
            sns_verify.verify_sns_message(payload, cert_fetcher=lambda _u: cert)
            is False
        )


class TestEgressSSRF:
    def _mock_dns(self, ip: str):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]

    def test_validates_slack_and_discord_allowlists(self):
        slack_url = "https://hooks.slack.com/services/T123/B456/secretToken99"
        discord_url = "https://discord.com/api/webhooks/123456/secretToken99"
        discord_old = "https://discordapp.com/api/webhooks/123456/secretToken99"

        with patch.object(
            egress.socket, "getaddrinfo", return_value=self._mock_dns("54.192.1.10")
        ):
            assert egress.validate_notification_url("slack", slack_url) == slack_url
            assert (
                egress.validate_notification_url("discord", discord_url) == discord_url
            )
            assert (
                egress.validate_notification_url("discord", discord_old) == discord_old
            )

        for bad_type, bad_url in [
            ("slack", "http://hooks.slack.com/services/T1/B2/C3"),
            ("slack", "https://hooks.slack.com:8443/services/T1/B2/C3"),
            ("slack", "https://user@hooks.slack.com/services/T1/B2/C3"),
            ("slack", "https://hooks.slack.com/api/other"),
            ("slack", "https://evil.com/services/T1/B2/C3"),
            ("discord", "https://evil.com/api/webhooks/123/abc"),
            ("discord", "https://discord.com/api/webhooks/123/abc?wait=true"),
            ("teams", "https://example.com/hook"),
        ]:
            with pytest.raises(egress.EgressValidationError):
                egress.validate_notification_url(bad_type, bad_url)

    @pytest.mark.parametrize(
        "blocked_ip",
        [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "::1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.5",
        ],
    )
    def test_blocks_non_global_and_rfc6598_ips(self, blocked_ip):
        with patch.object(
            egress.socket, "getaddrinfo", return_value=self._mock_dns(blocked_ip)
        ):
            with pytest.raises(egress.EgressValidationError):
                egress.validate_notification_url(
                    "slack", "https://hooks.slack.com/services/T1/B2/C3"
                )

    def test_fails_closed_on_gaierror(self):
        with patch.object(
            egress.socket, "getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")
        ):
            with pytest.raises(egress.EgressValidationError):
                egress.validate_notification_url(
                    "slack", "https://hooks.slack.com/services/T1/B2/C3"
                )

    def test_mask_helpers(self):
        masked_slack = egress.mask_webhook_url(
            "https://hooks.slack.com/services/T111/B222/secret9876"
        )
        assert "secret9876" not in masked_slack
        assert masked_slack == "https://hooks.slack.com/services/...9876"
        assert egress.mask_email("alice@example.com") == "al***@example.com"
        assert egress.mask_email("a@example.com") == "a***@example.com"

    def test_safe_post_json_pins_ip_with_host_and_sni(self):
        captured = {}

        def fake_send(self_client, request):
            captured["url"] = str(request.url)
            captured["host"] = request.headers.get("Host")
            captured["sni"] = request.extensions.get("sni_hostname")
            captured["follow_redirects"] = self_client.follow_redirects
            return httpx.Response(200, json={"ok": True})

        with (
            patch.object(
                egress.socket, "getaddrinfo", return_value=self._mock_dns("54.192.1.10")
            ),
            patch.object(httpx.Client, "send", fake_send),
        ):
            resp = egress.safe_post_json(
                "https://hooks.slack.com/services/T111/B222/secretToken99",
                {"text": "hello"},
            )

        assert resp.status_code == 200
        assert captured["url"] == "https://54.192.1.10/services/T111/B222/secretToken99"
        assert captured["host"] == "hooks.slack.com"
        assert captured["sni"] == "hooks.slack.com"
        assert captured["follow_redirects"] is False


class TestEmailService:
    def test_skips_when_unconfigured(self, monkeypatch):
        monkeypatch.delenv("RESEND_API_KEY", raising=False)
        monkeypatch.delenv("RESEND_FROM_EMAIL", raising=False)
        assert email_service.email_configured() is False
        res = email_service.send_email("user@example.com", "Hi", "<p>Hi</p>")
        assert res["sent"] is False
        assert res["skipped"] is True

    def test_handles_429_and_success(self, monkeypatch):
        monkeypatch.setenv("RESEND_API_KEY", "re_live_1234567890abcdef")
        monkeypatch.setenv("RESEND_FROM_EMAIL", "alerts@tuff.app")
        assert email_service.email_configured() is True

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = httpx.Response(429, text="rate limited")
        with patch.object(
            email_service.httpx, "Client", return_value=mock_client
        ) as cls_mock:
            res = email_service.send_email("user@example.com", "Digest", "<p>hi</p>")
        assert res["sent"] is False
        assert res["skipped"] is True
        assert res["reason"] == "rate_limited"
        assert cls_mock.call_args.kwargs["follow_redirects"] is False

        mock_client.post.return_value = httpx.Response(200, json={"id": "email_123"})
        with patch.object(email_service.httpx, "Client", return_value=mock_client):
            res2 = email_service.send_email(
                "user@example.com", "Digest", "<p>hi</p>", "hi"
            )
        assert res2 == {"sent": True, "id": "email_123", "status_code": 200}


class TestPayPalBillingHardening:
    def test_follow_redirects_false_and_401_token_refresh(self, monkeypatch):
        monkeypatch.setenv("PAYPAL_MODE", "sandbox")
        monkeypatch.setenv("PAYPAL_CLIENT_ID", "pp_client_id")
        monkeypatch.setenv("PAYPAL_CLIENT_SECRET", "pp_client_secret")
        monkeypatch.setenv("PAYPAL_WEBHOOK_ID", "WH-12345678")

        pp = paypal_billing.PayPalBilling()
        client_kwargs = []
        calls = {"token": 0, "req": 0}

        class FakeClient:
            def __init__(self, **kwargs):
                client_kwargs.append(kwargs)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def post(self, path, data=None, auth=None):
                calls["token"] += 1
                req = httpx.Request("POST", f"https://api-m.sandbox.paypal.com{path}")
                return httpx.Response(
                    200,
                    json={"access_token": f"tok-{calls['token']}", "expires_in": 3600},
                    request=req,
                )

            def request(self, method, path, json=None, headers=None):
                calls["req"] += 1
                req = httpx.Request(method, f"https://api-m.sandbox.paypal.com{path}")
                if calls["req"] == 1:
                    return httpx.Response(401, json={"error": "expired"}, request=req)
                return httpx.Response(200, json={"id": "P-123"}, request=req)

        with patch.object(paypal_billing.httpx, "Client", FakeClient):
            data = pp.request("GET", "/v1/billing/plans/P-123")

        assert data == {"id": "P-123"}
        assert client_kwargs[0]["follow_redirects"] is False
        assert calls["token"] == 2
        assert calls["req"] == 2

    def test_rejects_invalid_subscription_and_webhook_ids(self, monkeypatch):
        monkeypatch.setenv("PAYPAL_MODE", "sandbox")
        monkeypatch.setenv("PAYPAL_CLIENT_ID", "pp_client_id")
        monkeypatch.setenv("PAYPAL_CLIENT_SECRET", "pp_client_secret")
        monkeypatch.setenv("PAYPAL_WEBHOOK_ID", "../bad")

        pp = paypal_billing.PayPalBilling()
        assert pp.verify_event({}, {}) is False
        with pytest.raises(HTTPException) as exc:
            pp._subscription_details("I-123/../evil")
        assert exc.value.status_code == 503
