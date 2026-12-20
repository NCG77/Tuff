"""Unit tests for backend FastAPI application endpoints, models, and utility functions."""

from datetime import datetime, timedelta, timezone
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
    SubscriptionRequest,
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
    BillingPlan,
    InfrastructureLog,
    NotificationChannel,
    PaymentOrder,
    PaymentWebhookEvent,
    UserSubscription,
    get_db,
)
from razorpay_service import RazorpayGatewayError, build_catalog_key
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
        with pytest.raises(ValidationError):
            SubscriptionRequest(tier="pro")
        with pytest.raises(ValidationError):
            SubscriptionRequest(currency="EUR")
        req = SubscriptionRequest(plan="monthly")
        assert req.plan == "monthly"
        req_year = SubscriptionRequest(plan="yearly")
        assert req_year.plan == "yearly"

        with pytest.raises(ValidationError, match="must be one of"):
            SubscriptionRequest(plan="weekly")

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


@pytest.fixture
def startup_api(isolated_api):
    with isolated_api["session_cls"]() as db:
        db.add(UserSubscription(user_id=isolated_api["uid"], subscription_tier="startup"))
        db.commit()
    return isolated_api


@pytest.mark.parametrize("tier", ["free", "indie"])
def test_restricted_features_require_upgrade(isolated_api, tier):
    with isolated_api["session_cls"]() as db:
        db.add(UserSubscription(user_id=isolated_api["uid"], subscription_tier=tier))
        db.commit()
    client = isolated_api["client"]
    for response in (
        client.get("/api/reports/audit"),
        client.post("/api/iam/least-privilege", json={}),
        client.post("/api/integrations/github/pr", json={}),
    ):
        assert response.status_code == 402
        assert response.json()["detail"]["code"] == "TUFF_FEATURE_REQUIRES_UPGRADE"


def test_monthly_allowance_resets_and_includes_paid_plans():
    for tier, limit in (("free", 15), ("indie", 10000), ("pro", 50000), ("agency", 200000)):
        user = UserSubscription(subscription_tier=tier, ai_used=limit, ai_month="2026-12")
        assert app_module._monthly_remaining(user, "2026-12") == 0
        assert app_module._monthly_remaining(user, "2027-01") == limit


def test_scan_budget_counts_only_ai_and_preserves_deferred_findings(isolated_api):
    uid = isolated_api["uid"]
    client = isolated_api["client"]
    role = "arn:aws:iam::123456789012:role/Audit"
    with isolated_api["session_cls"]() as db:
        db.add(UserSubscription(user_id=uid, subscription_tier="free", credits=0,
                                ai_month=app_module.utcnow().strftime("%Y-%m"), ai_used=14))
        db.add(AwsConnection(user_id=uid, role_arn=role, external_id="test", is_default=True))
        db.commit()
    findings = [
        {"resource_id": name, "resource_type": "EBS_Volume", "issue": "Unattached Volume",
         "estimated_monthly_cost": 12, "region": "us-east-1", "metrics": {}}
        for name in ("vol-aaa", "vol-bbb")
    ]
    with (
        patch("app._scan_region", return_value=findings),
        patch("app._scan_global_resources", return_value=[]),
        patch("app.ai_configured", return_value=True),
        patch("app.explain_finding", return_value=({"priority": "high"}, 100)) as explain,
    ):
        request = {"role_arn": role, "region": "us-east-1"}
        result = client.post("/api/analyze", json=request)
        assert result.status_code == 200, result.text
        assert result.json()["deferred_count"] == 1
        assert client.post("/api/analyze", json=request).status_code == 402
        assert client.post("/api/analyze", json={**request, "use_ai": False}).status_code == 200
        explain.assert_called_once()
    with isolated_api["session_cls"]() as db:
        assert db.query(UserSubscription).one().ai_used == 15
        assert db.query(InfrastructureLog).filter_by(role_arn=role, findings_count=2).count() == 2


def test_production_rejects_browser_keys_and_unsaved_roles(isolated_api):
    client = isolated_api["client"]
    with patch("app.IS_PRODUCTION", True):
        response = client.post("/api/analyze", json={
            "aws_access_key": "example", "aws_secret_key": "example",
            "use_ai": False, "region": "us-east-1",
        })
        assert response.status_code == 400
        response = client.post("/api/analyze", json={
            "role_arn": "arn:aws:iam::123456789012:role/Unregistered",
            "use_ai": False, "region": "us-east-1",
        })
        assert response.status_code == 403


def test_workspace_reports_and_drift_ignore_other_roles_and_failed_scans(startup_api):
    uid = startup_api["uid"]
    role = "arn:aws:iam::123456789012:role/RoleA"
    with startup_api["session_cls"]() as db:
        db.add(AwsConnection(user_id=uid, role_arn=role, external_id="test", is_default=True))
        for scan_id, arn, status in (
            ("a", role, "completed"), ("b", role + "B", "completed"),
            ("unknown", None, "completed"), ("failed", role, "failed"),
        ):
            db.add(InfrastructureLog(user_id=uid, role_arn=arn, scan_id=scan_id,
                                     region="us-east-1", findings=[], status=status))
        db.commit()
    client = startup_api["client"]
    assert client.get("/api/reports/audit").json()["scan_id"] == "a"
    assert client.get("/api/scans/drift").json()["has_comparison"] is False
    assert client.post("/api/integrations/notifications/digest").json()["scan_id"] == "a"


class TestAwsOnboardingAndConnections:
    """Test /api/aws/onboarding and /api/aws/connection endpoints."""

    def test_unconfigured_onboarding_skips_invalid_stack(self, isolated_api, monkeypatch):
        monkeypatch.setenv("TUFF_AWS_ACCOUNT_ID", "000000000000")
        data = isolated_api["client"].get("/api/aws/onboarding").json()
        assert data["external_id"]
        assert not data["quick_create_url"] and not data["cloudformation_template"]
        assert not data["tuff_aws_account_id"]

    def test_missing_identity_does_not_save_connection(self, isolated_api):
        tc = isolated_api["client"]
        arn = "arn:aws:iam::123456789012:role/VerifyRole"
        with patch("app.AWSEngine", side_effect=app_module.NoCredentialsError()) as engine:
            res = tc.post("/api/aws/connection", json={"role_arn": arn, "region": "all", "verify": True})
        assert engine.call_args.kwargs["region"] == "us-east-1"
        assert res.status_code == 503
        assert tc.get("/api/aws/onboarding").json()["connections"] == []

    def test_aws_onboarding_generates_and_reuses_external_id(self, isolated_api, monkeypatch):
        monkeypatch.setenv("TUFF_AWS_ACCOUNT_ID", "123456789012")
        monkeypatch.setenv("TUFF_CFN_TEMPLATE_URL", "https://example.org/template.yaml")
        tc = isolated_api["client"]

        res1 = tc.get("/api/aws/onboarding")
        assert res1.status_code == 200
        data1 = res1.json()
        assert data1["external_id"]
        assert "sts:ExternalId" in data1["cloudformation_template"]
        assert data1["external_id"] in data1["cloudformation_template"]
        assert data1["onboarding_configured"] and "templateURL=" in data1["quick_create_url"]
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
            mock_engine_cls.side_effect = RuntimeError("AccessDenied on AssumeRole arn:aws:iam::999888777666:user/secret")
            res = tc.post(
                "/api/aws/connection",
                json={"role_arn": role_arn, "region": "us-east-1", "verify": True},
            )
        assert res.status_code == 400
        detail = res.json()["detail"]
        assert "AWS didn't let Tuff connect" in detail
        assert "999888777666" not in detail
        assert "AssumeRole" not in detail
        assert "AccessDenied" not in detail

    def test_aws_onboarding_hides_placeholder_account_and_broken_quick_create_url(self, isolated_api):
        tc = isolated_api["client"]

        with patch.dict(os.environ, {"TUFF_CFN_TEMPLATE_URL": "", "TUFF_AWS_ACCOUNT_ID": "000000000000"}):
            res = tc.get("/api/aws/onboarding")
        assert res.status_code == 200
        body = res.json()
        assert body["onboarding_configured"] is False
        assert body["quick_create_url"] == ""
        assert body["tuff_aws_account_id"] == ""

        with patch.dict(
            os.environ,
            {
                "TUFF_CFN_TEMPLATE_URL": "https://s3.amazonaws.com/tuff-templates/role.yaml",
                "TUFF_AWS_ACCOUNT_ID": "123456789012",
            },
        ):
            res_cfg = tc.get("/api/aws/onboarding")
        assert res_cfg.status_code == 200
        cfg = res_cfg.json()
        assert cfg["onboarding_configured"] is True
        assert cfg["tuff_aws_account_id"] == "123456789012"
        assert "templateURL=" in cfg["quick_create_url"]

    def test_aws_errors_are_human_friendly_and_redact_secrets(self, startup_api):
        from botocore.exceptions import ClientError, NoCredentialsError

        tc = startup_api["client"]
        uid = startup_api["uid"]
        SessionCls = startup_api["session_cls"]

        # Verify secret redactor masks key-like tokens and DB URIs
        redacted = app_module._redact_secrets_in_text(
            "Key AKIAIOSFODNN7EXAMPLE failed on postgresql://admin:supersecret@db.host/app"
        )
        assert "AKIAIOSFODNN7EXAMPLE" not in redacted
        assert "supersecret" not in redacted
        assert "[REDACTED]" in redacted

        # Verify NoCredentialsError produces friendly setup copy without botocore class name
        no_creds_msg = app_module._humanize_aws_error(NoCredentialsError(), action="verify")
        assert "NoCredentialsError" not in no_creds_msg
        assert "isn't finished being set up" in no_creds_msg

        # Verify /api/analyze fails fast on fatal auth error in region="all"
        with SessionCls() as db:
            db.add(
                AwsConnection(
                    user_id=uid,
                    external_id="ext-fatal-auth",
                    role_arn="arn:aws:iam::123456789012:role/FatalAuthRole",
                    region="us-east-1",
                    is_default=True,
                )
            )
            db.commit()

        with patch("app._build_aws_engine") as mock_build:
            mock_build.side_effect = NoCredentialsError()
            res_analyze = tc.post("/api/analyze", json={"region": "all", "use_ai": False})
        assert res_analyze.status_code == 400
        assert "NoCredentialsError" not in res_analyze.json()["detail"]
        assert "isn't finished being set up" in res_analyze.json()["detail"]

        # Verify /api/iam/least-privilege does not leak raw AWS exceptions
        client_err = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "User: arn:aws:iam::999888777666:user/internal is not authorized",
                }
            },
            "LookupEvents",
        )
        with patch("app._build_aws_engine") as mock_build:
            mock_engine = MagicMock()
            mock_engine.generate_least_privilege_policy_from_cloudtrail.side_effect = client_err
            mock_build.return_value = mock_engine
            res_iam = tc.post(
                "/api/iam/least-privilege",
                json={"principal_name": "deploy-bot", "lookback_days": 7, "region": "us-east-1"},
            )
        assert res_iam.status_code == 502
        iam_detail = res_iam.json()["detail"]
        assert "999888777666" not in iam_detail
        assert "AccessDenied" not in iam_detail
        assert "doesn't have permission" in iam_detail

        # Verify /api/execute does not leak raw AWS messages
        with patch("app._build_aws_engine") as mock_build:
            mock_engine = MagicMock(spec=app_module.AWSEngine)
            mock_engine.assert_instance_stoppable.side_effect = client_err
            mock_build.return_value = mock_engine
            res_exec = tc.post(
                "/api/execute",
                json={
                    "resource_id": "i-0123456789abcdef0",
                    "action_type": "stop_instance",
                    "region": "us-east-1",
                },
            )
        assert res_exec.status_code == 502
        exec_detail = res_exec.json()["detail"]
        assert "999888777666" not in exec_detail
        assert "arn:aws:iam" not in exec_detail

        # Verify 422 validation errors do not echo pasted secrets
        res_422 = tc.post(
            "/api/execute",
            json={
                "resource_id": "i-0123456789abcdef0",
                "action_type": "invalid_action_AKIAIOSFODNN7EXAMPLE",
                "region": "us-east-1",
            },
        )
        assert res_422.status_code == 422
        assert "AKIAIOSFODNN7EXAMPLE" not in res_422.text

    def test_user_sync_and_bootstrap_include_entitlements_and_aws_accounts_count(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        sync_res = tc.post("/api/user/sync")
        assert sync_res.status_code == 200
        sync_body = sync_res.json()
        assert sync_body["tier"] == "free"
        assert sync_body["aws_accounts_count"] == 0
        assert sync_body["entitlements"] == {
            "max_aws_accounts": 1,
            "ai_explanations_per_month": 15,
            "github_pr": False,
            "audit_reports": False,
            "cloudtrail_iam": False,
        }

        boot_res = tc.get("/api/me/bootstrap", params={"include": "profile"})
        assert boot_res.status_code == 200
        profile = boot_res.json()["profile"]
        assert profile["aws_accounts_count"] == 0
        assert profile["entitlements"] == sync_body["entitlements"]

        # Add 1 placeholder (role_arn=None) and 1 connected role, plus upgrade tier to startup
        with SessionCls() as db:
            db.add(AwsConnection(user_id=uid, external_id="ext-placeholder", role_arn=None, region="us-east-1"))
            db.add(
                AwsConnection(
                    user_id=uid,
                    external_id="ext-real-1",
                    role_arn="arn:aws:iam::123456789012:role/TuffRole1",
                    region="us-east-1",
                    is_default=True,
                )
            )
            sub = db.query(UserSubscription).filter_by(user_id=uid).first()
            sub.subscription_tier = "startup"
            db.commit()

        sync2 = tc.post("/api/user/sync").json()
        assert sync2["aws_accounts_count"] == 1
        assert sync2["entitlements"]["max_aws_accounts"] == 10
        assert sync2["entitlements"]["github_pr"] is True

        boot2 = tc.get("/api/me/bootstrap", params={"include": "profile"}).json()["profile"]
        assert boot2["aws_accounts_count"] == 1
        assert boot2["entitlements"]["max_aws_accounts"] == 10
        assert boot2["entitlements"]["audit_reports"] is True

    def test_aws_connection_enforces_tier_account_limit_and_allows_update(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        role_1 = "arn:aws:iam::111111111111:role/TuffRoleOne"
        role_2 = "arn:aws:iam::222222222222:role/TuffRoleTwo"

        # 1st role succeeds on free tier
        r1 = tc.post(
            "/api/aws/connection",
            json={"role_arn": role_1, "region": "us-east-1", "account_alias": "acct-1", "verify": False},
        )
        assert r1.status_code == 200

        # 2nd distinct role blocked with 402 TUFF_ACCOUNT_LIMIT_REACHED on free tier
        r2 = tc.post(
            "/api/aws/connection",
            json={"role_arn": role_2, "region": "us-west-2", "account_alias": "acct-2", "verify": False},
        )
        assert r2.status_code == 402
        assert r2.json()["detail"]["code"] == "TUFF_ACCOUNT_LIMIT_REACHED"

        # Updating the existing role_arn is still permitted at the limit
        r1_update = tc.post(
            "/api/aws/connection",
            json={"role_arn": role_1, "region": "eu-west-1", "account_alias": "acct-1-renamed", "verify": False},
        )
        assert r1_update.status_code == 200
        updated_conn = r1_update.json()["connection"]
        assert updated_conn["region"] == "eu-west-1"
        assert updated_conn["account_alias"] == "acct-1-renamed"

        # Upgrading to indie (max_aws_accounts=3) permits adding the 2nd role
        with SessionCls() as db:
            sub = db.query(UserSubscription).filter_by(user_id=uid).first()
            sub.subscription_tier = "indie"
            db.commit()

        r2_ok = tc.post(
            "/api/aws/connection",
            json={"role_arn": role_2, "region": "us-west-2", "account_alias": "acct-2", "verify": False},
        )
        assert r2_ok.status_code == 200
        assert tc.post("/api/user/sync").json()["aws_accounts_count"] == 2

    def test_aws_connection_set_default_switches_default_and_rejects_other_users(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        with SessionCls() as db:
            c1 = AwsConnection(
                user_id=uid,
                external_id="ext-def-1",
                role_arn="arn:aws:iam::111111111111:role/Role1",
                region="us-east-1",
                is_default=True,
            )
            c2 = AwsConnection(
                user_id=uid,
                external_id="ext-def-2",
                role_arn="arn:aws:iam::222222222222:role/Role2",
                region="us-west-2",
                is_default=False,
            )
            c_other = AwsConnection(
                user_id="another-user-uid",
                external_id="ext-other-1",
                role_arn="arn:aws:iam::333333333333:role/OtherRole",
                region="us-east-1",
                is_default=True,
            )
            db.add_all([c1, c2, c_other])
            db.commit()
            c1_id, c2_id, other_id = c1.id, c2.id, c_other.id

        res = tc.post(f"/api/aws/connection/{c2_id}/default")
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "ok"
        assert body["connection"]["id"] == c2_id
        assert body["connection"]["is_default"] is True

        with SessionCls() as db:
            refreshed_c1 = db.query(AwsConnection).filter_by(id=c1_id).first()
            refreshed_c2 = db.query(AwsConnection).filter_by(id=c2_id).first()
            assert refreshed_c1.is_default is False
            assert refreshed_c2.is_default is True

        # Rejects another user's connection with 404
        res_other = tc.post(f"/api/aws/connection/{other_id}/default")
        assert res_other.status_code == 404

        # Non-existent connection returns 404
        res_missing = tc.post("/api/aws/connection/999999/default")
        assert res_missing.status_code == 404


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

    def test_iam_least_privilege_endpoint(self, startup_api):
        isolated_api = startup_api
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

    def test_execute_revoke_sg_ingress_dry_run_and_live(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        role_arn = "arn:aws:iam::123456789012:role/TuffSGRemediateRole"
        with SessionCls() as db:
            db.add(
                AwsConnection(
                    user_id=uid,
                    external_id="ext-sg-1",
                    role_arn=role_arn,
                    region="us-east-1",
                    is_default=True,
                )
            )
            db.commit()

        mock_engine = MagicMock(spec=app_module.AWSEngine)
        mock_engine.revoke_security_group_ingress.return_value = (
            "Revoked 1 exposed public ingress rule(s) from security group sg-0123456789abcdef0."
        )

        # Dry run returns deterministic artifacts without mutating AWS
        with patch("app.AWSEngine", return_value=mock_engine):
            dry_res = tc.post(
                "/api/execute",
                json={
                    "role_arn": role_arn,
                    "region": "us-east-1",
                    "resource_id": "sg-0123456789abcdef0",
                    "action_type": "revoke_sg_ingress",
                    "dry_run": True,
                },
            )
        assert dry_res.status_code == 200
        assert dry_res.json()["status"] == "dry_run"
        assert "revoke-security-group-ingress" in dry_res.json()["artifacts"]["cli_command"]
        mock_engine.revoke_security_group_ingress.assert_not_called()

        # Live execution invokes revoke_security_group_ingress and returns success
        with patch("app.AWSEngine", return_value=mock_engine):
            live_res = tc.post(
                "/api/execute",
                json={
                    "role_arn": role_arn,
                    "region": "us-east-1",
                    "resource_id": "sg-0123456789abcdef0",
                    "action_type": "revoke_sg_ingress",
                    "dry_run": False,
                },
            )
        assert live_res.status_code == 200
        live_body = live_res.json()
        assert live_body["status"] == "success"
        assert "sg-0123456789abcdef0" in live_body["message"]
        assert "revoke-security-group-ingress" in live_body["artifacts"]["cli_command"]
        mock_engine.revoke_security_group_ingress.assert_called_once_with("sg-0123456789abcdef0")


def _seed_billing_plan(
    session_cls,
    *,
    tier: str = "indie",
    cycle: str = "monthly",
    currency: str = "INR",
    plan_id: str = "plan_1",
    mode: str = "test",
    merchant_account: str = "default",
    pricing_version: str = "v1",
    status: str = "active",
    amount: int | None = None,
) -> str:
    if amount is None:
        amount = app_module.PLAN_CATALOG[tier][cycle]["usd_cents" if currency == "USD" else "inr_paise"]
    catalog_key = build_catalog_key(mode, merchant_account, pricing_version, tier, cycle, currency, amount)
    with session_cls() as db:
        existing = db.get(BillingPlan, catalog_key)
        if existing is None:
            db.add(
                BillingPlan(
                    catalog_key=catalog_key,
                    plan_id=plan_id,
                    mode=mode,
                    merchant_account=merchant_account,
                    pricing_version=pricing_version,
                    tier=tier,
                    billing_cycle=cycle,
                    currency=currency,
                    amount=amount,
                    status=status,
                )
            )
        else:
            existing.plan_id = plan_id
            existing.status = status
        db.commit()
    return catalog_key


@pytest.fixture()
def gateway(monkeypatch):
    gw = MagicMock()
    gw.configured = True
    gw.mode = "test"
    gw.create_plan = MagicMock(side_effect=AssertionError("create_plan must never be called during checkout"))
    gw.list_plans = MagicMock(return_value={"entity": "collection", "count": 0, "items": []})
    gw.list_subscriptions = MagicMock(return_value={"entity": "collection", "count": 0, "items": []})
    gw.create_subscription = MagicMock(return_value={"id": "sub_1"})
    gw.fetch_subscription = MagicMock(return_value={
        "id": "sub_1", "plan_id": "plan_1", "quantity": 1, "status": "created", "paid_count": 0,
    })
    gw.cancel_subscription = MagicMock(return_value={"status": "active"})
    gw.fetch_payment = MagicMock(return_value={})
    monkeypatch.setattr(app_module, "razorpay_gateway", gw)
    monkeypatch.setattr(app_module, "RAZORPAY_KEY_ID", "rzp_test_dummy")
    monkeypatch.setattr(app_module, "RAZORPAY_KEY_SECRET", "test_secret")
    monkeypatch.setattr(app_module, "RAZORPAY_MERCHANT_ACCOUNT", "default")
    monkeypatch.setattr(app_module, "RAZORPAY_PRICING_VERSION", "v1")
    monkeypatch.setenv("RAZORPAY_WEBHOOK_SECRET", "test_webhook")
    return gw


@pytest.mark.parametrize("tier,usd,inr", [
    ("indie", (1900, 19000), (99900, 999900)),
    ("startup", (4900, 49000), (299900, 2999900)),
    ("agency", (12900, 129000), (799900, 7999900)),
])
@pytest.mark.parametrize("currency", ["USD", "INR"])
@pytest.mark.parametrize("cycle", ["monthly", "yearly"])
def test_checkout_prices(isolated_api, gateway, tier, usd, inr, currency, cycle):
    tc = isolated_api["client"]
    expected_amount = (usd if currency == "USD" else inr)[cycle == "yearly"]
    catalog_key = _seed_billing_plan(
        isolated_api["session_cls"],
        tier=tier,
        cycle=cycle,
        currency=currency,
        plan_id=f"plan_{tier}_{cycle}_{currency}",
        amount=expected_amount,
    )
    gateway.fetch_subscription.return_value["plan_id"] = f"plan_{tier}_{cycle}_{currency}"
    payload = {"tier": tier, "plan": cycle, "currency": currency}
    for _ in range(2):
        res = tc.post("/api/subscriptions", json=payload)
        assert res.status_code == 200
        assert res.json() == {"key": "rzp_test_dummy", "subscription_id": "sub_1"}
    gateway.create_plan.assert_not_called()
    gateway.create_subscription.assert_called_once()
    sub_payload = gateway.create_subscription.call_args.args[0]
    assert sub_payload["plan_id"] == f"plan_{tier}_{cycle}_{currency}"
    assert sub_payload["total_count"] == (120 if cycle == "monthly" else 10)
    assert sub_payload["notes"] == {
        "user_id": isolated_api["uid"],
        "tier": tier,
        "plan": cycle,
        "currency": currency,
        "pricing_version": "v1",
        "catalog_key": catalog_key,
    }


def test_recurring_subscription(isolated_api, gateway):
    tc = isolated_api["client"]
    _seed_billing_plan(isolated_api["session_cls"], tier="indie", cycle="monthly", currency="USD", plan_id="plan_1")
    assert tc.post("/api/subscriptions", json={"currency": "USD"}).status_code == 200
    gateway.create_plan.assert_not_called()
    verify = "/api/user/verify-payment"
    payload = {"razorpay_subscription_id": "sub_other", "razorpay_payment_id": "pay_1",
               "razorpay_signature": "invalid"}
    assert tc.post(verify, json=payload).status_code == 404
    payload["razorpay_subscription_id"] = "sub_1"
    assert tc.post(verify, json=payload).status_code == 400
    payload["razorpay_signature"] = hmac.new(b"test_secret", b"pay_1|sub_1", hashlib.sha256).hexdigest()
    pending_res = tc.post(verify, json=payload)
    assert pending_res.status_code == 202
    assert pending_res.json() == {"status": "pending"}
    with isolated_api["session_cls"]() as db:
        u = db.get(UserSubscription, isolated_api["uid"])
        assert u.effective_tier == "free"
        assert u.credits == 1000
    sub = gateway.fetch_subscription.return_value
    sub.update(status="active", paid_count=1, current_end=int(time.time()) + 86400)
    for _ in range(2):
        assert tc.post(verify, json=payload).json()["credits"] == 26000
    assert tc.post("/api/subscriptions", json={}).status_code == 409
    sub.update(paid_count=2, current_end=int(time.time()) + 2 * 86400)
    body = json.dumps({"event": "subscription.charged", "payload": {
        "subscription": {"entity": {"id": "sub_1"}}}}).encode()
    sig = hmac.new(b"test_webhook", body, hashlib.sha256).hexdigest()
    for event, expected in [("evt1", "processed"), ("evt1", "duplicate"), ("evt2", "processed")]:
        result = tc.post("/api/webhooks/razorpay", content=body, headers={
            "x-razorpay-signature": sig, "x-razorpay-event-id": event})
        assert result.json()["status"] == expected
    assert tc.post("/api/user/sync").json()["credits"] == 51000
    assert tc.post("/api/subscriptions/cancel").json()["cancel_requested"]
    gateway.cancel_subscription.assert_called_once_with("sub_1", cancel_at_cycle_end=True)
    sub.update(status="cancelled")
    assert tc.get("/api/subscriptions").json()["status"] == "cancelled"
    assert tc.post("/api/user/sync").json()["tier"] == "indie"
    with isolated_api["session_cls"]() as db:
        db.get(UserSubscription, isolated_api["uid"]).paid_until = datetime.now(timezone.utc) - timedelta(days=1)
        db.commit()
    assert tc.post("/api/user/sync").json()["tier"] == "free"


def test_checkout_never_creates_plans_and_rejects_missing_or_mismatched_mappings(isolated_api, gateway):
    tc = isolated_api["client"]
    SessionCls = isolated_api["session_cls"]

    # Missing mapping -> 503 and never calls create_plan
    missing_res = tc.post("/api/subscriptions", json={"tier": "indie", "plan": "monthly", "currency": "INR"})
    assert missing_res.status_code == 503
    gateway.create_plan.assert_not_called()
    gateway.create_subscription.assert_not_called()

    # Stale/inactive mapping -> 503
    _seed_billing_plan(SessionCls, tier="indie", cycle="monthly", currency="INR", plan_id="plan_stale", status="inactive")
    assert tc.post("/api/subscriptions", json={"tier": "indie", "plan": "monthly", "currency": "INR"}).status_code == 503

    # Wrong mode mapping (live row when gateway is test) -> 503
    _seed_billing_plan(SessionCls, tier="indie", cycle="yearly", currency="INR", plan_id="plan_live", mode="live")
    assert tc.post("/api/subscriptions", json={"tier": "indie", "plan": "yearly", "currency": "INR"}).status_code == 503

    # Wrong pricing_version mapping (v2 row when app uses v1) -> 503
    _seed_billing_plan(SessionCls, tier="startup", cycle="monthly", currency="USD", plan_id="plan_v2", pricing_version="v2")
    assert tc.post("/api/subscriptions", json={"tier": "startup", "plan": "monthly", "currency": "USD"}).status_code == 503

    gateway.create_plan.assert_not_called()
    gateway.create_subscription.assert_not_called()


def test_gateway_maps_razorpay_errors(isolated_api, gateway):
    tc = isolated_api["client"]
    _seed_billing_plan(isolated_api["session_cls"], tier="indie", cycle="monthly", currency="INR", plan_id="plan_inr")
    _seed_billing_plan(isolated_api["session_cls"], tier="indie", cycle="monthly", currency="USD", plan_id="plan_usd")

    gateway.create_subscription.side_effect = RazorpayGatewayError(
        operation="create_subscription",
        category="auth_failed",
        upstream_status=401,
        http_status=503,
        safe_message="Subscription billing isn't enabled on our payment account yet.",
        correlation_id="corr_auth_1",
        retryable=False,
    )
    res_unauth = tc.post("/api/subscriptions", json={"tier": "indie", "plan": "monthly", "currency": "INR"})
    assert res_unauth.status_code == 503
    assert "not configured" not in res_unauth.json()["detail"].lower()
    assert "subscription billing" in res_unauth.json()["detail"].lower()

    gateway.create_subscription.side_effect = RazorpayGatewayError(
        operation="create_subscription",
        category="unsupported_plan",
        upstream_status=400,
        http_status=502,
        safe_message="This payment currency or plan isn't available right now. Try switching between INR and USD.",
        correlation_id="corr_curr_1",
        retryable=False,
    )
    res_curr = tc.post("/api/subscriptions", json={"tier": "indie", "plan": "monthly", "currency": "USD"})
    assert res_curr.status_code == 502
    assert "inr" in res_curr.json()["detail"].lower()
    assert "usd" in res_curr.json()["detail"].lower()


@pytest.mark.parametrize("category", ["timeout", "connection_error", "provider_error"])
def test_interrupted_subscription_create_returns_502_without_retry(isolated_api, gateway, category):
    tc = isolated_api["client"]
    _seed_billing_plan(isolated_api["session_cls"], tier="indie", cycle="monthly", currency="INR", plan_id="plan_1")

    gateway.create_subscription.side_effect = RazorpayGatewayError(
        operation="create_subscription",
        category=category,
        upstream_status=None if category != "provider_error" else 502,
        http_status=504 if category == "timeout" else 502,
        safe_message="Transient error",
        correlation_id=f"corr_{category}",
        retryable=True,
    )
    res = tc.post("/api/subscriptions", json={"tier": "indie", "plan": "monthly", "currency": "INR"})
    assert res.status_code == 502
    assert "couldn't confirm whether checkout started" in res.json()["detail"].lower()
    assert gateway.create_subscription.call_count == 1
    gateway.create_plan.assert_not_called()

    with isolated_api["session_cls"]() as db:
        user = db.get(UserSubscription, isolated_api["uid"])
        assert user is None or user.razorpay_subscription_id is None


def test_subscription_create_db_commit_failure_rolls_back_and_returns_500(isolated_api, gateway):
    tc = isolated_api["client"]
    SessionCls = isolated_api["session_cls"]
    _seed_billing_plan(SessionCls, tier="indie", cycle="monthly", currency="INR", plan_id="plan_1")
    with SessionCls() as db:
        db.add(UserSubscription(user_id=isolated_api["uid"], subscription_tier="free", credits=1000))
        db.commit()

    gateway.create_subscription.return_value = {"id": "sub_orphan_1"}

    from sqlalchemy.orm import Session as SASession
    original_commit = SASession.commit
    fail_next = {"armed": True}

    def failing_commit(self):
        if fail_next["armed"] and any(
            isinstance(obj, UserSubscription) and obj.razorpay_subscription_id == "sub_orphan_1"
            for obj in self.dirty
        ):
            fail_next["armed"] = False
            raise RuntimeError("simulated DB failure")
        return original_commit(self)

    with patch.object(SASession, "commit", failing_commit):
        res = tc.post("/api/subscriptions", json={"tier": "indie", "plan": "monthly", "currency": "INR"})

    assert res.status_code == 500
    assert "could not be saved" in res.json()["detail"].lower()
    with SessionCls() as db:
        user = db.get(UserSubscription, isolated_api["uid"])
        assert user.razorpay_subscription_id is None


def test_webhook_hardening_and_terminal_status_regression_guard(isolated_api, gateway):
    tc = isolated_api["client"]
    uid = isolated_api["uid"]
    SessionCls = isolated_api["session_cls"]

    def send_webhook(event_dict: dict, event_id: str):
        body = json.dumps(event_dict).encode("utf-8")
        sig = hmac.new(b"test_webhook", body, hashlib.sha256).hexdigest()
        return tc.post(
            "/api/webhooks/razorpay",
            content=body,
            headers={"x-razorpay-signature": sig, "x-razorpay-event-id": event_id},
        )

    # 1. Malformed non-dict payload.subscription -> 400 (not 500)
    bad_sub = send_webhook(
        {"event": "subscription.charged", "payload": {"subscription": "not-a-dict"}},
        "evt_bad_sub_1",
    )
    assert bad_sub.status_code == 400

    bad_entity = send_webhook(
        {"event": "subscription.charged", "payload": {"subscription": {"entity": ["bad"]}}},
        "evt_bad_sub_2",
    )
    assert bad_entity.status_code == 400

    missing_id = send_webhook(
        {"event": "subscription.charged", "payload": {"subscription": {"entity": {"id": "  "}}}},
        "evt_bad_sub_3",
    )
    assert missing_id.status_code == 400

    # 2. payment.failed records PaymentWebhookEvent, returns 200, never grants access
    with SessionCls() as db:
        db.add(UserSubscription(user_id=uid, subscription_tier="free", credits=1000))
        db.commit()

    failed_res = send_webhook(
        {
            "event": "payment.failed",
            "payload": {
                "payment": {
                    "entity": {
                        "id": "pay_fail_1",
                        "order_id": "order_fail_1",
                        "status": "failed",
                        "error_code": "BAD_REQUEST_ERROR",
                        "notes": {"user_id": uid},
                    }
                }
            },
        },
        "evt_pay_failed_1",
    )
    assert failed_res.status_code == 200
    assert failed_res.json()["status"] == "processed"
    assert failed_res.json()["event_type"] == "payment.failed"
    with SessionCls() as db:
        assert db.query(PaymentWebhookEvent).filter_by(provider_event_id="evt_pay_failed_1").first() is not None
        u = db.get(UserSubscription, uid)
        assert u.subscription_tier == "free"
        assert u.credits == 1000

    # 3. Lifecycle events (pending / halted / completed / expired) reconcile cleanly
    with SessionCls() as db:
        u = db.get(UserSubscription, uid)
        u.razorpay_subscription_id = "sub_life_1"
        u.billing_plan_id = "plan_1"
        u.billing_tier = "indie"
        u.billing_cycle = "monthly"
        u.billing_currency = "INR"
        u.billing_status = "created"
        u.paid_cycles = 0
        db.commit()

    for idx, (ev_name, remote_status) in enumerate([
        ("subscription.pending", "pending"),
        ("subscription.halted", "halted"),
        ("subscription.completed", "completed"),
    ]):
        gateway.fetch_subscription.return_value = {
            "id": "sub_life_1",
            "plan_id": "plan_1",
            "quantity": 1,
            "status": remote_status,
            "paid_count": 0,
        }
        res = send_webhook(
            {"event": ev_name, "payload": {"subscription": {"entity": {"id": "sub_life_1"}}}},
            f"evt_life_{idx}",
        )
        assert res.status_code == 200
        with SessionCls() as db:
            assert db.get(UserSubscription, uid).billing_status == remote_status

    # 4. Terminal status regression guard: cancelled must NOT regress to created/active
    with SessionCls() as db:
        db.get(UserSubscription, uid).billing_status = "cancelled"
        db.commit()

    for idx, stale_status in enumerate(("created", "active")):
        gateway.fetch_subscription.return_value = {
            "id": "sub_life_1",
            "plan_id": "plan_1",
            "quantity": 1,
            "status": stale_status,
            "paid_count": 0,
        }
        res = send_webhook(
            {"event": "subscription.activated", "payload": {"subscription": {"entity": {"id": "sub_life_1"}}}},
            f"evt_regress_{idx}",
        )
        assert res.status_code == 200
        with SessionCls() as db:
            assert db.get(UserSubscription, uid).billing_status == "cancelled"

    # 5. subscription.expired reconciles cleanly on a non-terminal sub
    with SessionCls() as db:
        db.get(UserSubscription, uid).billing_status = "active"
        db.commit()
    gateway.fetch_subscription.return_value = {
        "id": "sub_life_1",
        "plan_id": "plan_1",
        "quantity": 1,
        "status": "expired",
        "paid_count": 0,
    }
    res_exp = send_webhook(
        {"event": "subscription.expired", "payload": {"subscription": {"entity": {"id": "sub_life_1"}}}},
        "evt_expired_1",
    )
    assert res_exp.status_code == 200
    with SessionCls() as db:
        assert db.get(UserSubscription, uid).billing_status == "expired"


def test_admin_billing_health_endpoint_auth_and_readiness(isolated_api, gateway, monkeypatch):
    tc = isolated_api["client"]

    # Unset secret -> 503
    monkeypatch.delenv("TUFF_ADMIN_SECRET", raising=False)
    assert tc.get("/api/admin/billing/health").status_code == 503

    # Placeholder secret -> 503
    monkeypatch.setenv("TUFF_ADMIN_SECRET", "your_admin_secret_here")
    assert tc.get("/api/admin/billing/health", headers={"X-Tuff-Admin-Secret": "your_admin_secret_here"}).status_code == 503

    # Configured secret: missing or wrong header -> 401
    monkeypatch.setenv("TUFF_ADMIN_SECRET", "super-strong-admin-token-test")
    assert tc.get("/api/admin/billing/health").status_code == 401
    assert tc.get("/api/admin/billing/health", headers={"X-Tuff-Admin-Secret": "wrong-token"}).status_code == 401

    # Valid secret -> 200 with secret-free JSON
    _seed_billing_plan(isolated_api["session_cls"], tier="indie", cycle="monthly", currency="INR", plan_id="plan_h_1")
    res = tc.get("/api/admin/billing/health", headers={"X-Tuff-Admin-Secret": "super-strong-admin-token-test"})
    assert res.status_code == 200
    data = res.json()
    assert data["configured"] is True
    assert data["mode"] == "test"
    assert data["plans_api_ok"] is True
    assert data["subscriptions_api_ok"] is True
    assert data["valid_mappings"] == 1
    assert data["ready"] is False  # Incomplete catalog across all tiers/cycles/currencies
    serialized = json.dumps(data)
    assert "rzp_test_dummy" not in serialized
    assert "test_secret" not in serialized
    assert "test_webhook" not in serialized
    assert "super-strong-admin-token-test" not in serialized


class TestPaymentWebhooksIdempotency:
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
                        "amount": 99900,
                        "currency": "INR",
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

    def test_razorpay_webhook_rejects_placeholder_secret_and_amount_mismatch(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        with SessionCls() as db:
            db.add(UserSubscription(user_id=uid, subscription_tier="free", credits=1000))
            db.add(
                PaymentOrder(
                    order_id="order_rzp_underpaid",
                    user_id=uid,
                    plan="indie:monthly",
                    amount=99900,
                    currency="INR",
                    status="created",
                )
            )
            db.commit()

        payload_bytes = json.dumps({
            "event": "payment.captured",
            "payload": {
                "payment": {
                    "entity": {
                        "id": "pay_rzp_low",
                        "order_id": "order_rzp_underpaid",
                        "amount": 100,
                        "currency": "INR",
                        "notes": {"user_id": uid, "tier": "indie"},
                    }
                }
            },
        }).encode("utf-8")

        # Placeholder webhook secret must fail closed with 503.
        with patch.dict(os.environ, {"RAZORPAY_WEBHOOK_SECRET": "your_razorpay_webhook_secret"}):
            res_placeholder = tc.post("/api/webhooks/razorpay", content=payload_bytes)
        assert res_placeholder.status_code == 503

        secret = "rzp_live_wh_secret_real"
        sig = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
        with patch.dict(os.environ, {"RAZORPAY_WEBHOOK_SECRET": secret}):
            res_low = tc.post(
                "/api/webhooks/razorpay",
                content=payload_bytes,
                headers={
                    "x-razorpay-signature": sig,
                    "x-razorpay-event-id": "evt_rzp_underpaid_1",
                    "Content-Type": "application/json",
                },
            )
        assert res_low.status_code == 200
        assert res_low.json()["status"] == "ignored"

        with SessionCls() as db:
            sub = db.query(UserSubscription).filter_by(user_id=uid).first()
            order = db.query(PaymentOrder).filter_by(order_id="order_rzp_underpaid").first()
            assert order.status == "created"
            assert sub.subscription_tier == "free"
            assert sub.credits == 1000

    def test_verify_payment_rejects_currency_or_status_mismatch(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        with SessionCls() as db:
            db.add(UserSubscription(user_id=uid, subscription_tier="free", credits=1000))
            db.add(
                PaymentOrder(
                    order_id="order_rzp_verify_1",
                    user_id=uid,
                    plan="indie:monthly",
                    amount=99900,
                    currency="INR",
                    status="created",
                )
            )
            db.commit()

        valid_sig = hmac.new(
            b"test_secret", b"order_rzp_verify_1|pay_123", hashlib.sha256
        ).hexdigest()
        mock_gw = MagicMock()
        mock_gw.fetch_payment.return_value = {
            "amount": 99900,
            "order_id": "order_rzp_verify_1",
            "currency": "USD",
            "status": "captured",
        }
        with patch.object(app_module, "PAYMENTS_ENABLED", True), \
             patch.object(app_module, "RAZORPAY_KEY_SECRET", "test_secret"), \
             patch.object(app_module, "razorpay_gateway", mock_gw):
            res_currency = tc.post(
                "/api/user/verify-payment",
                json={
                    "razorpay_order_id": "order_rzp_verify_1",
                    "razorpay_payment_id": "pay_123",
                    "razorpay_signature": valid_sig,
                },
            )
        assert res_currency.status_code == 400

        mock_gw.fetch_payment.return_value = {
            "amount": 99900,
            "order_id": "order_rzp_verify_1",
            "currency": "INR",
            "status": "failed",
        }
        with patch.object(app_module, "PAYMENTS_ENABLED", True), \
             patch.object(app_module, "RAZORPAY_KEY_SECRET", "test_secret"), \
             patch.object(app_module, "razorpay_gateway", mock_gw):
            res_status = tc.post(
                "/api/user/verify-payment",
                json={
                    "razorpay_order_id": "order_rzp_verify_1",
                    "razorpay_payment_id": "pay_123",
                    "razorpay_signature": valid_sig,
                },
            )
        assert res_status.status_code == 400

        mock_gw.fetch_payment.side_effect = RazorpayGatewayError(
            operation="fetch_payment",
            category="timeout",
            upstream_status=None,
            http_status=504,
            safe_message="Razorpay timed out while handling the request. Please retry.",
            correlation_id="corr_pay_to",
            retryable=True,
        )
        with patch.object(app_module, "PAYMENTS_ENABLED", True), \
             patch.object(app_module, "RAZORPAY_KEY_SECRET", "test_secret"), \
             patch.object(app_module, "razorpay_gateway", mock_gw):
            unavailable = tc.post("/api/user/verify-payment", json={
                "razorpay_order_id": "order_rzp_verify_1",
                "razorpay_payment_id": "pay_123",
                "razorpay_signature": valid_sig,
            })
        assert unavailable.status_code == 504
        with SessionCls() as db:
            assert db.get(PaymentOrder, "order_rzp_verify_1").status == "created"
            assert db.get(UserSubscription, uid).credits == 1000

    def test_order_paid_webhook_updates_subscription_idempotently(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        with SessionCls() as db:
            db.add(UserSubscription(user_id=uid, subscription_tier="free", credits=1000))
            db.add(
                PaymentOrder(
                    order_id="order_paid_1",
                    user_id=uid,
                    plan="indie:monthly",
                    amount=99900,
                    currency="INR",
                    status="created",
                )
            )
            db.commit()

        secret = "rzp_webhook_secret_order_paid"
        payload_bytes = json.dumps({
            "event": "order.paid",
            "payload": {
                "order": {
                    "entity": {
                        "id": "order_paid_1",
                        "amount": 99900,
                        "amount_paid": 99900,
                        "currency": "INR",
                        "notes": {"user_id": uid, "tier": "indie"},
                    }
                }
            },
        }).encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
        headers = {"x-razorpay-signature": sig, "x-razorpay-event-id": "evt_order_paid_1"}

        with patch.dict(os.environ, {"RAZORPAY_WEBHOOK_SECRET": secret}, clear=False):
            r1 = tc.post("/api/webhooks/razorpay", content=payload_bytes, headers=headers)
            r2 = tc.post("/api/webhooks/razorpay", content=payload_bytes, headers=headers)

        assert r1.status_code == 200 and r1.json()["status"] == "processed"
        assert r2.status_code == 200 and r2.json()["status"] == "duplicate"
        with SessionCls() as db:
            assert db.get(PaymentOrder, "order_paid_1").status == "paid"
            sub = db.get(UserSubscription, uid)
            assert sub.subscription_tier == "indie"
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

    def test_github_pr_validation_and_success(self, startup_api):
        isolated_api = startup_api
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

    def test_audit_report_html_escapes_untrusted_fields(self, startup_api):
        isolated_api = startup_api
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

    def test_scans_drift_no_comparison_and_with_comparison(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        # 0 scans -> has_comparison=False
        empty_res = tc.get("/api/scans/drift")
        assert empty_res.status_code == 200
        empty_body = empty_res.json()
        assert empty_body["has_comparison"] is False
        assert empty_body["latest_scan_id"] is None
        assert empty_body["waste_delta"] == 0.0

        t0 = datetime(2026, 12, 1, 10, 0, 0)
        with SessionCls() as db:
            db.add(
                InfrastructureLog(
                    scan_id="scan-prev",
                    user_id=uid,
                    region="us-east-1",
                    findings=[
                        {"id": "i-old", "res_type": "EC2", "issue": "Idle Instance", "save": 50.0},
                        {"id": "vol-kept", "res_type": "EBS_Volume", "issue": "Unattached Volume", "save": 20.0},
                    ],
                    findings_count=2,
                    timestamp=t0,
                    status="completed",
                )
            )
            db.commit()

        # 1 scan -> has_comparison=False
        one_res = tc.get("/api/scans/drift")
        assert one_res.status_code == 200
        one_body = one_res.json()
        assert one_body["has_comparison"] is False
        assert one_body["latest_scan_id"] == "scan-prev"
        assert one_body["previous_scan_id"] is None
        assert one_body["latest_monthly_waste"] == 70.0

        # Add a failed scan (ignored) and a second completed scan
        with SessionCls() as db:
            db.add(
                InfrastructureLog(
                    scan_id="scan-failed-ignored",
                    user_id=uid,
                    region="us-east-1",
                    findings=[],
                    findings_count=0,
                    timestamp=t0 + timedelta(hours=1),
                    status="failed",
                )
            )
            db.add(
                InfrastructureLog(
                    scan_id="scan-curr",
                    user_id=uid,
                    region="us-east-1",
                    findings=[
                        {"id": "vol-kept", "res_type": "EBS_Volume", "issue": "Unattached Volume", "save": 20.0},
                        {"id": "sg-open", "res_type": "security_group", "issue": "Open Security Group Ingress", "save": 0.0},
                        {"id": "nat-new", "res_type": "nat_gateway", "issue": "Idle NAT Gateway", "save": 32.40},
                    ],
                    findings_count=3,
                    timestamp=t0 + timedelta(hours=2),
                    status="completed",
                )
            )
            db.commit()

        drift_res = tc.get("/api/scans/drift")
        assert drift_res.status_code == 200
        drift = drift_res.json()
        assert drift["has_comparison"] is True
        assert drift["latest_scan_id"] == "scan-curr"
        assert drift["previous_scan_id"] == "scan-prev"
        assert drift["new_findings_count"] == 2
        assert drift["resolved_findings_count"] == 1
        assert drift["new_security_drift_count"] == 1
        assert drift["previous_monthly_waste"] == 70.0
        assert drift["latest_monthly_waste"] == 52.4
        assert drift["waste_delta"] == -17.6
        assert {f["id"] for f in drift["new_findings"]} == {"sg-open", "nat-new"}
        assert [f["id"] for f in drift["resolved_findings"]] == ["i-old"]

    def test_notification_digest_includes_drift_summary_when_has_comparison_true(self, isolated_api):
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        t0 = datetime(2026, 12, 1, 10, 0, 0)
        with SessionCls() as db:
            db.add_all([
                InfrastructureLog(
                    scan_id="scan-digest-prev",
                    user_id=uid,
                    region="us-east-1",
                    findings=[
                        {"id": "i-resolved", "res_type": "EC2", "issue": "Idle Instance", "severity": "medium", "save": 40.0}
                    ],
                    findings_count=1,
                    timestamp=t0,
                    status="completed",
                ),
                InfrastructureLog(
                    scan_id="scan-digest-curr",
                    user_id=uid,
                    region="us-east-1",
                    findings=[
                        {"id": "sg-new", "res_type": "security_group", "issue": "Open Security Group Ingress", "severity": "critical", "save": 0.0},
                    ],
                    findings_count=1,
                    timestamp=t0 + timedelta(hours=1),
                    status="completed",
                ),
                NotificationChannel(
                    user_id=uid,
                    channel_type="slack",
                    webhook_url="https://hooks.slack.com/services/T00/B00/DRIFT",
                    enabled=True,
                ),
            ])
            db.commit()

        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        mock_http_client = MagicMock()
        mock_http_client.post = AsyncMock(return_value=MagicMock(status_code=200))
        mock_cm = MagicMock()
        mock_cm.__aenter__ = AsyncMock(return_value=mock_http_client)
        mock_cm.__aexit__ = AsyncMock(return_value=None)

        with patch("app.socket.getaddrinfo", return_value=public_dns), \
             patch("app.httpx.AsyncClient", return_value=mock_cm):
            res = tc.post("/api/integrations/notifications/digest")

        assert res.status_code == 200
        assert res.json()["sent"] == 1
        assert res.json()["scan_id"] == "scan-digest-curr"
        posted_json = mock_http_client.post.call_args.kwargs["json"]
        assert "New findings: 1" in posted_json["text"]
        assert "Security drift: 1" in posted_json["text"]
        assert "Resolved: 1" in posted_json["text"]
        assert "Monthly waste delta: $-40.00" in posted_json["text"]

    def test_audit_report_with_account_alias_and_default_fallback(self, startup_api):
        isolated_api = startup_api
        tc = isolated_api["client"]
        uid = isolated_api["uid"]
        SessionCls = isolated_api["session_cls"]

        with SessionCls() as db:
            db.add(
                AwsConnection(
                    user_id=uid,
                    external_id="ext-alias-1",
                    role_arn="arn:aws:iam::123456789012:role/AliasRole",
                    region="us-east-1",
                    account_alias="prod-default-acct",
                    is_default=True,
                )
            )
            db.add(
                InfrastructureLog(
                    scan_id="scan-alias-1",
                    role_arn="arn:aws:iam::123456789012:role/AliasRole",
                    user_id=uid,
                    region="us-east-1",
                    findings=[
                        {
                            "id": "sg-1",
                            "res_type": "security_group",
                            "issue": "Open Security Group Ingress",
                            "severity": "critical",
                            "cost": 0.0,
                            "save": 0.0,
                            "cli_command": "aws ec2 revoke-security-group-ingress --group-id sg-1",
                        }
                    ],
                    findings_count=1,
                    status="completed",
                )
            )
            db.commit()

        # Falls back to default AwsConnection.account_alias when query param omitted
        json_default = tc.get("/api/reports/audit", params={"format": "json"})
        assert json_default.status_code == 200
        assert json_default.json()["account_alias"] == "prod-default-acct"

        # Explicit account_alias overrides connection alias across json, markdown, html
        json_explicit = tc.get(
            "/api/reports/audit",
            params={"format": "json", "account_alias": "staging-eu"},
        )
        assert json_explicit.status_code == 200
        assert json_explicit.json()["account_alias"] == "staging-eu"

        md_res = tc.get(
            "/api/reports/audit",
            params={"format": "markdown", "account_alias": "staging-eu"},
        )
        assert md_res.status_code == 200
        assert "**Account:** `staging-eu`" in md_res.text

        html_res = tc.get(
            "/api/reports/audit",
            params={"format": "html", "account_alias": '<script>alert("alias")</script>'},
        )
        assert html_res.status_code == 200
        assert "<script>" not in html_res.text
        assert "&lt;script&gt;alert(&quot;alias&quot;)&lt;/script&gt;" in html_res.text


def test_scheduled_scan_requires_paid_role_and_uses_no_ai(isolated_api):
    from scheduled_scan import run_scheduled_scan

    uid = isolated_api["uid"]
    with isolated_api["session_cls"]() as db:
        user = UserSubscription(user_id=uid, subscription_tier="free")
        db.add(user)
        db.commit()
        with pytest.raises(ValueError, match="paid"):
            run_scheduled_scan(db, uid)
        user.subscription_tier = "indie"
        db.commit()
        with pytest.raises(ValueError, match="default AWS role"):
            run_scheduled_scan(db, uid)
        role = "arn:aws:iam::123456789012:role/Scheduled"
        db.add(AwsConnection(user_id=uid, role_arn=role, external_id="timer", is_default=True))
        db.commit()
        with patch("app._scan_region", return_value=[]), patch("app._scan_global_resources", return_value=[]):
            scan_id = run_scheduled_scan(db, uid, send_digest=True)
        assert db.query(InfrastructureLog).filter_by(scan_id=scan_id).one().role_arn == role
        assert not user.ai_used
