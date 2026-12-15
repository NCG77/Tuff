"""Unit tests for backend FastAPI application endpoints, models, and utility functions."""

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import socket
import sys
import time
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import app as app_module
from app import (
    ActionLogRequest,
    AlertConfigRequest,
    BuyCreditsRequest,
    ExecuteRequest,
    ScanRequest,
    _validate_region,
    app,
    finding_uid,
    format_datetime,
)
from db import (
    AwsConnection,
    Base,
    InfrastructureLog,
    NotificationChannel,
    PaymentOrder,
    PaymentWebhookEvent,
    UserSubscription,
    get_db,
)
from security import get_current_user

client = TestClient(app)


class TestAppHelpers:
    """Tests for standalone helper functions in app.py."""

    def test_format_datetime_none(self):
        assert format_datetime(None) is None

    def test_format_datetime_naive(self):
        dt = datetime(2026, 11, 12, 12, 0, 0)
        formatted = format_datetime(dt)
        assert formatted == "2026-11-12T12:00:00Z"

    def test_format_datetime_aware(self):
        dt = datetime(2026, 11, 12, 12, 0, 0, tzinfo=timezone.utc)
        formatted = format_datetime(dt)
        assert formatted == "2026-11-12T12:00:00Z"

    def test_format_datetime_non_datetime(self):
        assert format_datetime("2026-11-12") == "2026-11-12"

    def test_finding_uid(self):
        uid = finding_uid("vol-12345", "Zombie EBS Volume")
        assert uid == "vol-12345::Zombie EBS Volume"

    def test_validate_region_valid(self):
        assert _validate_region("us-east-1") == "us-east-1"
        assert _validate_region("EU-WEST-1 ") == "eu-west-1"
        assert _validate_region("ap-south-1") == "ap-south-1"

    def test_validate_region_allow_all(self):
        assert _validate_region("all", allow_all=True) == "all"
        assert _validate_region("ALL ", allow_all=True) == "all"
        with pytest.raises(ValueError, match="valid AWS region"):
            _validate_region("all", allow_all=False)

    def test_validate_region_invalid(self):
        with pytest.raises(ValueError, match="valid AWS region"):
            _validate_region("invalid-region")
        with pytest.raises(ValueError, match="valid AWS region"):
            _validate_region("us-east-")
        with pytest.raises(ValueError, match="valid AWS region"):
            _validate_region("")


class TestAppRequestModels:
    """Tests for Pydantic models validation in app.py."""

    def test_scan_request_valid(self):
        req = ScanRequest(
            aws_access_key="AKIA1234567890",
            aws_secret_key="secretkey123",
            region="us-west-2",
        )
        assert req.region == "us-west-2"

    def test_scan_request_allow_all_region(self):
        req = ScanRequest(
            aws_access_key="AKIA1234567890",
            aws_secret_key="secretkey123",
            region="all",
        )
        assert req.region == "all"

    def test_scan_request_invalid_region(self):
        with pytest.raises(ValidationError):
            ScanRequest(
                aws_access_key="AKIA123",
                aws_secret_key="secret",
                region="bad-region-name",
            )

    def test_execute_request_valid(self):
        req = ExecuteRequest(
            aws_access_key="AKIA123",
            aws_secret_key="secret",
            region="us-east-1",
            resource_id="i-0123456789abcdef0",
            action_type="stop_instance",
        )
        assert req.action_type == "stop_instance"
        assert req.resource_id == "i-0123456789abcdef0"

    def test_execute_request_unsupported_action(self):
        with pytest.raises(ValidationError, match="must be one of"):
            ExecuteRequest(
                aws_access_key="AKIA123",
                aws_secret_key="secret",
                region="us-east-1",
                resource_id="i-0123456789abcdef0",
                action_type="invalid_action",
            )

    def test_execute_request_target_type_validation(self):
        req = ExecuteRequest(
            aws_access_key="AKIA123",
            aws_secret_key="secret",
            region="us-east-1",
            resource_id="i-0123456789abcdef0",
            action_type="scale_instance",
            target_type="t3.micro",
        )
        assert req.target_type == "t3.micro"

        with pytest.raises(ValidationError, match="EC2 instance type"):
            ExecuteRequest(
                aws_access_key="AKIA123",
                aws_secret_key="secret",
                region="us-east-1",
                resource_id="i-0123456789abcdef0",
                action_type="scale_instance",
                target_type="not-an-instance-type",
            )

    def test_alert_config_request(self):
        req = AlertConfigRequest(
            resourceType="ec2",
            metric="cpu",
            threshold=80.0,
            thresholdType="above",
        )
        assert req.metric == "cpu"
        assert req.thresholdType == "above"

        with pytest.raises(ValidationError, match="cpu, save, cur"):
            AlertConfigRequest(
                resourceType="ec2",
                metric="invalid_metric",
                threshold=50.0,
                thresholdType="above",
            )

        with pytest.raises(ValidationError, match="'above' or 'below'"):
            AlertConfigRequest(
                resourceType="ec2",
                metric="cpu",
                threshold=50.0,
                thresholdType="higher",
            )

    def test_buy_credits_request(self):
        req = BuyCreditsRequest(plan="monthly")
        assert req.plan == "monthly"
        req_year = BuyCreditsRequest(plan="yearly")
        assert req_year.plan == "yearly"

        with pytest.raises(ValidationError, match="must be one of"):
            BuyCreditsRequest(plan="weekly")

    def test_action_log_request(self):
        req = ActionLogRequest(
            resource_id="vol-012345",
            action="Approved",
            resource_type="volume",
        )
        assert req.resource_id == "vol-012345"
        assert req.action == "Approved"

        with pytest.raises(ValidationError, match="'Approved' or 'Dismissed'"):
            ActionLogRequest(
                resource_id="vol-012345",
                action="invalid_action",
                resource_type="volume",
            )


class TestAppEndpoints:
    """Tests for public and unprotected HTTP endpoints."""

    def test_root_endpoint(self):
        response = client.get("/")
        assert response.status_code == 200
        payload = response.json()
        assert "message" in payload
        assert "health" in payload
        assert "main_endpoint" in payload

    def test_health_check_endpoint(self):
        response = client.get("/api/health")
        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "healthy"
        assert "service" in payload
        assert "version" in payload
        assert "ai_configured" in payload

    def test_protected_routes_require_auth(self):
        # Without authorization header, protected endpoints should return 401
        res = client.get("/api/me/bootstrap")
        assert res.status_code in {401, 403}

        res = client.get("/api/alerts/config")
        assert res.status_code in {401, 403}

        res = client.get("/api/logs/execution")
        assert res.status_code in {401, 403}

        res = client.post("/api/user/sync", json={})
        assert res.status_code in {401, 403}


@pytest.fixture()
def isolated_api(request):
    """Provide an isolated in-memory SQLite DB and authenticated user per test."""
    uid = f"user-{uuid.uuid4().hex[:12]}"
    eng = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    SessionCls = sessionmaker(autocommit=False, autoflush=False, bind=eng)

    def _override_get_db():
        db = SessionCls()
        try:
            yield db
        finally:
            db.close()

    def _override_current_user():
        return {"uid": uid, "email": f"{uid}@example.com"}

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_user] = _override_current_user

    try:
        yield {
            "client": TestClient(app),
            "uid": uid,
            "session_cls": SessionCls,
        }
    finally:
        app.dependency_overrides.clear()
        eng.dispose()


class TestAwsOnboardingAndConnections:
    """Test /api/aws/onboarding and /api/aws/connection endpoints."""

    def test_aws_onboarding_generates_and_reuses_external_id(self, isolated_api):
        tc = isolated_api["client"]

        res1 = tc.get("/api/aws/onboarding")
        assert res1.status_code == 200
        data1 = res1.json()
        assert data1["external_id"]
        assert "sts:ExternalId" in data1["cloudformation_template"]
        assert data1["external_id"] in data1["cloudformation_template"]
        assert "quick_create_url" in data1
        assert data1["connections"] == []

        # Second call reuses the placeholder external_id
        res2 = tc.get("/api/aws/onboarding")
        assert res2.status_code == 200
        assert res2.json()["external_id"] == data1["external_id"]

    def test_aws_connection_validation_and_persistence(self, isolated_api):
        tc = isolated_api["client"]

        # Invalid ARN rejected with 400
        bad_res = tc.post(
            "/api/aws/connection",
            json={"role_arn": "not-an-arn", "region": "us-east-1"},
        )
        assert bad_res.status_code == 400
        assert "Invalid IAM Role ARN" in bad_res.json()["detail"]

        # Prepare onboarding placeholder first so external_id is bound to it
        onboarding = tc.get("/api/aws/onboarding").json()
        expected_ext_id = onboarding["external_id"]

        role_arn = "arn:aws:iam::123456789012:role/TuffReadOnlyAuditRole"
        save_res = tc.post(
            "/api/aws/connection",
            json={
                "role_arn": role_arn,
                "region": "us-west-2",
                "account_alias": "prod-main",
                "verify": False,
            },
        )
        assert save_res.status_code == 200
        conn = save_res.json()["connection"]
        assert conn["role_arn"] == role_arn
        assert conn["external_id"] == expected_ext_id
        assert conn["region"] == "us-west-2"
        assert conn["account_alias"] == "prod-main"
        assert conn["is_default"] is True

    def test_aws_connection_verify_uses_sts_and_fails_on_error(self, isolated_api):
        tc = isolated_api["client"]
        role_arn = "arn:aws:iam::123456789012:role/VerifyRole"

        with patch("app.AWSEngine") as mock_engine_cls:
            mock_engine_cls.side_effect = RuntimeError("AccessDenied on AssumeRole")
            res = tc.post(
                "/api/aws/connection",
                json={"role_arn": role_arn, "region": "us-east-1", "verify": True},
            )
        assert res.status_code == 400
        assert "Failed to verify IAM role assumption" in res.json()["detail"]


class TestAnalyzeExecuteAndIamRoutes:
    """Test /api/analyze, /api/execute, and /api/iam/least-privilege."""

    def test_analyze_no_ai_mode_with_role_arn_and_server_external_id(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        role_arn = "arn:aws:iam::123456789012:role/TuffAuditRole"
        with SessionCls() as db:
            db.add(
                AwsConnection(
                    user_id=uid,
                    external_id="server-stored-ext-id-999",
                    role_arn=role_arn,
                    region="us-east-1",
                    is_default=True,
                )
            )
            db.commit()

        mock_engine = MagicMock()
        mock_engine.execute_full_scan.return_value = [
            {
                "resource_id": "vol-0deadbeef",
                "resource_type": "EBS_Volume",
                "issue": "Unattached Volume",
                "severity": "high",
                "region": "us-east-1",
                "estimated_monthly_cost": 16.0,
                "recommendation": "Delete unattached volume.",
                "metrics": {"size_gb": 200},
            }
        ]
        mock_engine.scan_public_s3.return_value = []

        # Works even when ai_configured() is False because use_ai=False
        with patch("app.ai_configured", return_value=False), \
             patch("app.AWSEngine", return_value=mock_engine) as mock_engine_cls:
            res = tc.post(
                "/api/analyze",
                json={
                    "region": "us-east-1",
                    "role_arn": role_arn,
                    "use_ai": False,
                },
            )

        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "success"
        assert body["use_ai"] is False
        assert body["credits_remaining"] == 1000  # 0 credits deducted
        assert body["findings_count"] == 1
        finding = body["data"][0]
        assert finding["id"] == "vol-0deadbeef"
        assert "delete-volume" in finding["cli_command"]
        assert "aws_ebs_volume" in finding["terraform_diff"]

        # Ensure AWSEngine received the server-stored external_id
        for call in mock_engine_cls.call_args_list:
            assert call.kwargs["role_arn"] == role_arn
            assert call.kwargs["external_id"] == "server-stored-ext-id-999"

    def test_execute_destructive_403_gate_and_dry_run(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        role_arn = "arn:aws:iam::123456789012:role/TuffRemediateRole"
        with SessionCls() as db:
            db.add(
                AwsConnection(
                    user_id=uid,
                    external_id="ext-exec-1",
                    role_arn=role_arn,
                    region="us-east-1",
                    is_default=True,
                )
            )
            db.commit()

        # Destructive action with dry_run=False and live destructive disabled -> 403 with artifacts
        with patch.object(app_module, "ALLOW_LIVE_DESTRUCTIVE", False), \
             patch.dict(os.environ, {"TUFF_ALLOW_LIVE_DESTRUCTIVE": "false"}, clear=False):
            blocked_res = tc.post(
                "/api/execute",
                json={
                    "role_arn": role_arn,
                    "region": "us-east-1",
                    "resource_id": "vol-123456",
                    "action_type": "delete_volume",
                    "dry_run": False,
                },
            )

        assert blocked_res.status_code == 403
        detail = blocked_res.json()["detail"]
        assert "Live destructive remediation is disabled" in detail["message"]
        assert "aws ec2 delete-volume --volume-id vol-123456" in detail["artifacts"]["cli_command"]

        # dry_run=True succeeds with preflight check and returns deterministic artifacts
        mock_engine = MagicMock(spec=app_module.AWSEngine)
        with patch.object(app_module, "ALLOW_LIVE_DESTRUCTIVE", False), \
             patch("app.AWSEngine", return_value=mock_engine):
            dry_res = tc.post(
                "/api/execute",
                json={
                    "role_arn": role_arn,
                    "region": "us-east-1",
                    "resource_id": "vol-123456",
                    "action_type": "delete_volume",
                    "dry_run": True,
                },
            )

        assert dry_res.status_code == 200
        dry_body = dry_res.json()
        assert dry_body["status"] == "dry_run"
        assert dry_body["dry_run"] is True
        mock_engine.assert_volume_deletable.assert_called_once_with("vol-123456")
        mock_engine.client.assert_not_called()

    def test_iam_least_privilege_endpoint(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        role_arn = "arn:aws:iam::123456789012:role/TuffIAMRole"
        with SessionCls() as db:
            db.add(
                AwsConnection(
                    user_id=uid,
                    external_id="ext-iam-1",
                    role_arn=role_arn,
                    region="us-east-1",
                    is_default=True,
                )
            )
            db.commit()

        mock_engine = MagicMock()
        mock_engine.generate_least_privilege_policy_from_cloudtrail.return_value = {
            "principal": "ci-deploy",
            "events_analyzed": 12,
            "actions_count": 2,
            "policy": {"Version": "2012-10-17", "Statement": []},
            "validation_status": "VALID",
            "validation_findings": [],
        }

        with patch("app.AWSEngine", return_value=mock_engine):
            res = tc.post(
                "/api/iam/least-privilege",
                json={
                    "principal_name": "ci-deploy",
                    "lookback_days": 14,
                    "region": "us-east-1",
                },
            )

        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "success"
        assert body["validation_status"] == "VALID"
        assert body["actions_count"] == 2
        mock_engine.generate_least_privilege_policy_from_cloudtrail.assert_called_once_with(
            principal_name="ci-deploy", lookback_days=14
        )


class TestPaymentWebhooksIdempotency:
    """Test /api/webhooks/dodo and /api/webhooks/razorpay verification and idempotency."""

    def test_dodo_webhook_processes_once_and_deduplicates_replay(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        raw_secret = b"dodo_test_signing_key_bytes_32"
        secret = "whsec_" + base64.b64encode(raw_secret).decode("ascii")
        webhook_id = "msg_dodo_evt_001"
        ts = str(int(time.time()))
        body_bytes = json.dumps({
            "id": webhook_id,
            "type": "payment.succeeded",
            "data": {
                "metadata": {
                    "user_id": uid,
                    "plan_tier": "startup",
                    "billing_cycle": "monthly",
                }
            },
        }).encode("utf-8")

        signed = f"{webhook_id}.{ts}.{body_bytes.decode('utf-8')}".encode("utf-8")
        sig = "v1," + base64.b64encode(
            hmac.new(raw_secret, signed, hashlib.sha256).digest()
        ).decode("ascii")

        headers = {
            "webhook-id": webhook_id,
            "webhook-timestamp": ts,
            "webhook-signature": sig,
            "Content-Type": "application/json",
        }

        with patch.dict(os.environ, {"DODO_PAYMENTS_WEBHOOK_SECRET": secret}, clear=False):
            # Bad signature -> 401
            bad_res = tc.post(
                "/api/webhooks/dodo",
                content=body_bytes,
                headers={**headers, "webhook-signature": "v1,bad=="},
            )
            assert bad_res.status_code == 401

            # First valid delivery -> processed
            res1 = tc.post("/api/webhooks/dodo", content=body_bytes, headers=headers)
            assert res1.status_code == 200
            assert res1.json()["status"] == "processed"

            # Replay delivery -> duplicate
            res2 = tc.post("/api/webhooks/dodo", content=body_bytes, headers=headers)
            assert res2.status_code == 200
            assert res2.json()["status"] == "duplicate"

        with SessionCls() as db:
            sub = db.query(UserSubscription).filter_by(user_id=uid).first()
            assert sub is not None
            assert sub.subscription_tier == "startup"
            # Granted exactly once: 1000 base + 100,000 startup monthly
            assert sub.credits == 101_000
            events = db.query(PaymentWebhookEvent).filter_by(provider_event_id=webhook_id).all()
            assert len(events) == 1

    def test_razorpay_webhook_processes_once_and_deduplicates_replay(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        with SessionCls() as db:
            db.add(UserSubscription(user_id=uid, subscription_tier="free", credits=1000))
            db.add(
                PaymentOrder(
                    order_id="order_rzp_123",
                    user_id=uid,
                    plan="indie:monthly",
                    amount=99900,
                    currency="INR",
                    status="created",
                )
            )
            db.commit()

        secret = "rzp_webhook_secret_test"
        event_id = "evt_rzp_unique_001"
        payload_bytes = json.dumps({
            "event": "payment.captured",
            "payload": {
                "payment": {
                    "entity": {
                        "id": "pay_rzp_999",
                        "order_id": "order_rzp_123",
                        "notes": {"user_id": uid, "tier": "indie"},
                    }
                }
            },
        }).encode("utf-8")

        sig = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
        headers = {
            "x-razorpay-signature": sig,
            "x-razorpay-event-id": event_id,
            "Content-Type": "application/json",
        }

        with patch.dict(os.environ, {"RAZORPAY_WEBHOOK_SECRET": secret}, clear=False):
            bad_res = tc.post(
                "/api/webhooks/razorpay",
                content=payload_bytes,
                headers={**headers, "x-razorpay-signature": "invalid"},
            )
            assert bad_res.status_code == 401

            res1 = tc.post("/api/webhooks/razorpay", content=payload_bytes, headers=headers)
            assert res1.status_code == 200
            assert res1.json()["status"] == "processed"

            res2 = tc.post("/api/webhooks/razorpay", content=payload_bytes, headers=headers)
            assert res2.status_code == 200
            assert res2.json()["status"] == "duplicate"

        with SessionCls() as db:
            sub = db.query(UserSubscription).filter_by(user_id=uid).first()
            order = db.query(PaymentOrder).filter_by(order_id="order_rzp_123").first()
            assert order.status == "paid"
            assert sub.subscription_tier == "indie"
            # Granted exactly once: 1000 + 25,000 indie monthly
            assert sub.credits == 26_000


class TestNotificationsGitHubAndAuditReports:
    """Test notification SSRF protection, digest delivery, GitHub PR validation, and HTML report escaping."""

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://hooks.slack.com/services/T/B/X",
            "https://localhost/webhook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.5/internal",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://user:pass@hooks.slack.com/services/T/B/X",
        ],
    )
    def test_notifications_ssrf_rejects_unsafe_urls(self, isolated_api, bad_url):
        tc = isolated_api["client"]
        res = tc.post(
            "/api/integrations/notifications",
            json={"channel_type": "slack", "webhook_url": bad_url},
        )
        assert res.status_code == 400

    def test_notifications_ssrf_rejects_private_dns_resolution(self, isolated_api):
        tc = isolated_api["client"]
        private_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 0))]
        with patch("app.socket.getaddrinfo", return_value=private_dns):
            res = tc.post(
                "/api/integrations/notifications",
                json={
                    "channel_type": "discord",
                    "webhook_url": "https://evil-rebind.example.com/webhook",
                },
            )
        assert res.status_code == 400
        assert "disallowed private or internal IP" in res.json()["detail"]

    def test_notifications_create_and_send_digest(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        with SessionCls() as db:
            db.add(
                InfrastructureLog(
                    scan_id="scan-digest-1",
                    user_id=uid,
                    region="us-east-1",
                    findings=[
                        {
                            "id": "nat-1",
                            "res_type": "nat_gateway",
                            "issue": "Idle NAT Gateway",
                            "severity": "high",
                            "save": 32.40,
                        }
                    ],
                    findings_count=1,
                    status="completed",
                )
            )
            db.commit()

        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        with patch("app.socket.getaddrinfo", return_value=public_dns):
            create_res = tc.post(
                "/api/integrations/notifications",
                json={
                    "channel_type": "slack",
                    "webhook_url": "https://hooks.slack.com/services/T00/B00/SECRET",
                    "enabled": True,
                },
            )
        assert create_res.status_code == 200
        assert create_res.json()["channel"]["channel_type"] == "slack"

        mock_http_client = MagicMock()
        mock_http_client.post = AsyncMock(return_value=MagicMock(status_code=200))
        mock_cm = MagicMock()
        mock_cm.__aenter__ = AsyncMock(return_value=mock_http_client)
        mock_cm.__aexit__ = AsyncMock(return_value=None)

        with patch("app.socket.getaddrinfo", return_value=public_dns), \
             patch("app.httpx.AsyncClient", return_value=mock_cm):
            digest_res = tc.post("/api/integrations/notifications/digest")

        assert digest_res.status_code == 200
        body = digest_res.json()
        assert body["sent"] == 1
        assert body["failed"] == 0
        assert body["scan_id"] == "scan-digest-1"
        posted_json = mock_http_client.post.call_args.kwargs["json"]
        assert "Tuff Drift Digest" in posted_json["text"]

    def test_github_pr_validation_and_success(self, isolated_api):
        tc = isolated_api["client"]

        # Invalid repo format
        r1 = tc.post(
            "/api/integrations/github/pr",
            json={
                "repo": "invalid-repo",
                "file_path": "infra/main.tf",
                "terraform_diff": "resource {}",
                "github_token": "ghp_test",
            },
        )
        assert r1.status_code == 400

        # Path traversal rejected
        r2 = tc.post(
            "/api/integrations/github/pr",
            json={
                "repo": "acme/infra",
                "file_path": "../../etc/passwd",
                "terraform_diff": "resource {}",
                "github_token": "ghp_test",
            },
        )
        assert r2.status_code == 400

        # Empty diff rejected
        r3 = tc.post(
            "/api/integrations/github/pr",
            json={
                "repo": "acme/infra",
                "file_path": "infra/main.tf",
                "terraform_diff": "   ",
                "github_token": "ghp_test",
            },
        )
        assert r3.status_code == 400

        # Missing github_token rejected
        r4 = tc.post(
            "/api/integrations/github/pr",
            json={
                "repo": "acme/infra",
                "file_path": "infra/main.tf",
                "terraform_diff": "- resource {}",
                "github_token": "",
            },
        )
        assert r4.status_code == 400

        # Happy path with mocked GitHub API
        mock_gh = MagicMock()
        mock_gh.get = AsyncMock(
            side_effect=[
                MagicMock(status_code=200, json=lambda: {"object": {"sha": "base_sha_123"}}),
                MagicMock(status_code=404),
            ]
        )
        mock_gh.post = AsyncMock(
            side_effect=[
                MagicMock(status_code=201),
                MagicMock(
                    status_code=201,
                    json=lambda: {
                        "html_url": "https://github.com/acme/infra/pull/42",
                        "number": 42,
                    },
                ),
            ]
        )
        mock_gh.put = AsyncMock(return_value=MagicMock(status_code=201))

        mock_cm = MagicMock()
        mock_cm.__aenter__ = AsyncMock(return_value=mock_gh)
        mock_cm.__aexit__ = AsyncMock(return_value=None)

        with patch("app.httpx.AsyncClient", return_value=mock_cm):
            ok_res = tc.post(
                "/api/integrations/github/pr",
                json={
                    "repo": "acme/infra",
                    "file_path": "terraform/cleanup.tf",
                    "base_branch": "main",
                    "branch_name": "tuff/fix-nat",
                    "terraform_diff": '- resource "aws_nat_gateway" "idle" {}',
                    "github_token": "ghp_valid_token",
                    "resource_id": "nat-123",
                },
            )

        assert ok_res.status_code == 200
        ok_body = ok_res.json()
        assert ok_body["status"] == "success"
        assert ok_body["pr_number"] == 42
        assert ok_body["pr_url"] == "https://github.com/acme/infra/pull/42"

    def test_audit_report_html_escapes_untrusted_fields(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        with SessionCls() as db:
            db.add(
                InfrastructureLog(
                    scan_id="scan-xss-1",
                    user_id=uid,
                    region="us-east-1",
                    findings=[
                        {
                            "id": '<script>alert("id")</script>',
                            "res_type": '<img src=x onerror=alert(1)>',
                            "issue": "Public <B>Bucket</b>",
                            "severity": "critical",
                            "cost": 0.0,
                            "save": 12.5,
                            "cli_command": "echo '<script>pwn()</script>'",
                        }
                    ],
                    findings_count=1,
                    status="completed",
                )
            )
            db.commit()

        res = tc.get(
            "/api/reports/audit",
            params={"format": "html", "brand_name": '<script>alert("brand")</script>'},
        )
        assert res.status_code == 200
        assert "text/html" in res.headers["content-type"]
        body = res.text

        # Raw script / img tags must be escaped
        assert "<script>" not in body
        assert "<img src=x" not in body
        assert "&lt;script&gt;alert(&quot;brand&quot;)&lt;/script&gt;" in body
        assert "&lt;script&gt;alert(&quot;id&quot;)&lt;/script&gt;" in body
        assert "&lt;img src=x onerror=alert(1)&gt;" in body

        # Invalid format rejected
        bad_fmt = tc.get("/api/reports/audit", params={"format": "xml"})
        assert bad_fmt.status_code == 400
