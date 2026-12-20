import base64
import concurrent.futures
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional
from urllib.parse import urlencode, urlparse

import httpx
import uvicorn
from botocore.exceptions import NoCredentialsError, PartialCredentialsError
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import desc, text
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError
from sqlalchemy.orm import Session

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Prefer backend/.env.local (local overrides), then backend/.env, then fall back
# to the repository root .env (e.g., DATABASE_URL written by `neon init`).
# Existing process environment variables always take precedence.
_HERE = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(_HERE, ".env.local"))
load_dotenv(os.path.join(_HERE, ".env"))
load_dotenv(os.path.join(_HERE, os.pardir, ".env"))

from ai_insights import (
    CREDITS_PER_FINDING,
    ai_configured,
    deterministic_explain_finding,
    explain_finding,
    humanize_insight,
)
from aws_engine import AWSEngine, generate_remediation_artifacts
from db import (
    ActionLog,
    AlertConfig,
    AwsConnection,
    ExecutionLog,
    InfrastructureLog,
    NotificationChannel,
    BillingPlan,
    PaymentOrder,
    PaymentWebhookEvent,
    TriggeredAlert,
    UserSubscription,
    get_db,
    init_db,
    redact_db_credentials,
    utcnow,
)
from razorpay_service import (
    RazorpayGateway,
    RazorpayGatewayError,
    build_catalog_key,
    check_billing_readiness,
    detect_razorpay_mode,
    resolve_plan_mapping,
)
from security import (
    ENVIRONMENT,
    IS_PRODUCTION,
    CredentialDecryptionError,
    _is_placeholder_value,
    decrypt_credential,
    get_current_user,
    is_trusted_sns_url,
    rate_limit,
    validate_startup_security,
    verify_razorpay_webhook_signature,
    verify_webhook_secret,
)

# ---------------------------------------------------------------------------
# Payments
# ---------------------------------------------------------------------------

import razorpay

RAZORPAY_KEY_ID = os.getenv("RAZORPAY_KEY_ID", "").strip()
RAZORPAY_KEY_SECRET = os.getenv("RAZORPAY_KEY_SECRET", "").strip()
RAZORPAY_WEBHOOK_SECRET = os.getenv("RAZORPAY_WEBHOOK_SECRET", "").strip()
RAZORPAY_MERCHANT_ACCOUNT = os.getenv("RAZORPAY_MERCHANT_ID", "").strip() or "default"
RAZORPAY_PRICING_VERSION = os.getenv("RAZORPAY_PRICING_VERSION", "").strip() or "v1"


def _razorpay_webhook_secret() -> str:
    return os.getenv("RAZORPAY_WEBHOOK_SECRET", "").strip()


PAYMENTS_ENABLED = bool(
    RAZORPAY_KEY_ID
    and RAZORPAY_KEY_SECRET
    and not _is_placeholder_value(RAZORPAY_KEY_ID)
    and not _is_placeholder_value(RAZORPAY_KEY_SECRET)
    and not _is_placeholder_value(RAZORPAY_WEBHOOK_SECRET)
    and RAZORPAY_KEY_ID.startswith(("rzp_live_", "rzp_test_"))
)

razorpay_gateway: Optional[RazorpayGateway] = (
    RazorpayGateway(key_id=RAZORPAY_KEY_ID, key_secret=RAZORPAY_KEY_SECRET)
    if PAYMENTS_ENABLED
    else None
)
# Kept only for backward compatibility with legacy test patches; all HTTP calls
# and signature checks go through razorpay_gateway and stdlib HMAC-SHA256.
razorpay_client = (
    razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET)) if PAYMENTS_ENABLED else None
)
if not PAYMENTS_ENABLED:
    logger.warning("Razorpay keys are not configured; upgrade endpoints will return 503.")

PLAN_CATALOG = {
    "indie": {
        "monthly": {"usd_cents": 1900, "inr_paise": 99900, "credits": 25_000},
        "yearly": {"usd_cents": 19000, "inr_paise": 999900, "credits": 300_000},
    },
    "startup": {
        "monthly": {"usd_cents": 4900, "inr_paise": 299900, "credits": 100_000},
        "yearly": {"usd_cents": 49000, "inr_paise": 2999900, "credits": 1_200_000},
    },
    "agency": {
        "monthly": {"usd_cents": 12900, "inr_paise": 799900, "credits": 500_000},
        "yearly": {"usd_cents": 129000, "inr_paise": 7999900, "credits": 6_000_000},
    },
    "pro": {
        "monthly": {"usd_cents": 1900, "inr_paise": 29900, "credits": 10_000},
        "yearly": {"usd_cents": 19000, "inr_paise": 339900, "credits": 120_000},
    },
}

TIER_ENTITLEMENTS = {
    "free": {
        "max_aws_accounts": 1,
        "ai_explanations_per_month": 15,
        "github_pr": False,
        "audit_reports": False,
        "cloudtrail_iam": False,
    },
    "indie": {
        "max_aws_accounts": 3,
        "ai_explanations_per_month": 10000,
        "github_pr": False,
        "audit_reports": False,
        "cloudtrail_iam": False,
    },
    "startup": {
        "max_aws_accounts": 10,
        "ai_explanations_per_month": 50000,
        "github_pr": True,
        "audit_reports": True,
        "cloudtrail_iam": True,
    },
    "agency": {
        "max_aws_accounts": 25,
        "ai_explanations_per_month": 200000,
        "github_pr": True,
        "audit_reports": True,
        "cloudtrail_iam": True,
    },
    "pro": {
        "max_aws_accounts": 10,
        "ai_explanations_per_month": 50000,
        "github_pr": True,
        "audit_reports": True,
        "cloudtrail_iam": True,
    },
}


def _entitlements_for(tier: str) -> dict:
    """Return a copy of the feature and account entitlements for ``tier``."""
    normalized = (tier or "free").strip().lower()
    return dict(TIER_ENTITLEMENTS.get(normalized, TIER_ENTITLEMENTS["free"]))

TUFF_AWS_ACCOUNT_ID = os.getenv("TUFF_AWS_ACCOUNT_ID", "000000000000").strip() or "000000000000"
ALLOW_LIVE_DESTRUCTIVE = os.getenv("TUFF_ALLOW_LIVE_DESTRUCTIVE", "false").lower() == "true"

# Ceiling on how much work one scan request may queue, so a very large AWS
# account cannot tie up the process indefinitely.
MAX_FINDINGS_PER_SCAN = 250
MAX_PARALLEL_REGIONS = 6
MAX_PARALLEL_AI_CALLS = 8

_REGION_PATTERN = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d$")
_RESOURCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9/][A-Za-z0-9._\-/]{0,254}$")
_INSTANCE_TYPE_PATTERN = re.compile(r"^[a-z0-9]+\.[a-z0-9]+$")
_ROLE_ARN_PATTERN = re.compile(r"^arn:aws:iam::\d{12}:role/[\w+=,.@/-]{1,128}$")
_GITHUB_REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_GITHUB_BRANCH_PATTERN = re.compile(r"^[A-Za-z0-9_./-]{1,128}$")

SUPPORTED_ACTIONS = {
    "stop_instance",
    "delete_instance",
    "scale_instance",
    "delete_volume",
    "delete_vpc",
    "stop_rds",
    "delete_rds",
    "secure_s3",
    "revoke_sg_ingress",
    "set_log_retention",
    "release_eip",
    "delete_nat_gateway",
}

# Actions that destroy data or network connectivity. Gated behind
# TUFF_ALLOW_LIVE_DESTRUCTIVE unless dry_run=True.
DESTRUCTIVE_ACTIONS = {
    "delete_instance",
    "delete_volume",
    "delete_vpc",
    "delete_rds",
    "delete_nat_gateway",
}


def format_datetime(dt: Optional[datetime]) -> Optional[str]:
    """Serialise a stored UTC timestamp as an explicit UTC ISO-8601 string.

    Timestamps are stored naive-UTC. Emitting them without a zone made
    browsers parse them as local time, so every log entry appeared shifted by
    the viewer's UTC offset.
    """
    if dt is None:
        return None
    if not isinstance(dt, datetime):
        return str(dt)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def finding_uid(resource_id: str, issue: str) -> str:
    """Stable per-finding key.

    A single resource can raise more than one kind of finding, so the AWS
    resource id alone is not unique. The UI needs a unique key to track which
    row was approved or dismissed.
    """
    return f"{resource_id}::{issue}"


@asynccontextmanager
async def lifespan(_: FastAPI):
    validate_startup_security()
    try:
        init_db()
        logger.info("Database initialized successfully (environment=%s)", ENVIRONMENT)
    except Exception as e:
        logger.error(
            "Database initialization failed during startup: %s. "
            "Server will start in degraded mode; database-dependent routes will fail or retry upon request.",
            redact_db_credentials(str(e)),
        )
    if not ai_configured():
        logger.warning("No AI provider configured; /api/analyze will require use_ai=false.")
    yield


app = FastAPI(
    title="TUFF Backend API",
    description="Cloud Infrastructure Analysis Engine with Tiered AI Processing",
    version="1.0.0",
    lifespan=lifespan,
    # The interactive docs expose every route and schema; keep them off in
    # production deployments.
    docs_url=None if IS_PRODUCTION else "/docs",
    redoc_url=None,
)

_configured_origins = [
    origin.strip()
    for origin in os.getenv("FRONTEND_URL", "http://localhost:3000").split(",")
    if origin.strip()
]

# A wildcard origin combined with credentialed requests is rejected by browsers
# and would allow any site to drive the API on a signed-in user's behalf, so
# the allowed origins are always explicit.
app.add_middleware(
    CORSMiddleware,
    allow_origins=_configured_origins,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_credentials=True,
    allow_headers=["Authorization", "Content-Type"],
)


_SECRET_PATTERNS = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"(://)[^:@/\s]+:[^@/\s]+(@)"),
)


def _redact_secrets_in_text(text_value: str) -> str:
    """Strip key-like tokens and credential URIs from log or stored error strings."""
    cleaned = str(text_value or "")
    for pat in _SECRET_PATTERNS:
        if "://" in pat.pattern:
            cleaned = pat.sub(r"\1***:***\2", cleaned)
        else:
            cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned


def _is_placeholder_aws_account_id(value: str) -> bool:
    cleaned = (value or "").strip()
    return (
        len(cleaned) != 12
        or not cleaned.isdigit()
        or cleaned == "000000000000"
    )


def _aws_error_code(exc: Exception) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        err = resp.get("Error") or {}
        if isinstance(err, dict):
            return str(err.get("Code") or "").strip()
    return ""


def _is_fatal_aws_auth_error(exc: Exception) -> bool:
    """True when retrying other AWS regions cannot succeed due to broken auth/role setup."""
    from botocore.exceptions import NoCredentialsError, PartialCredentialsError

    if isinstance(exc, (NoCredentialsError, PartialCredentialsError)):
        return True
    code = _aws_error_code(exc)
    if code in {
        "InvalidClientTokenId",
        "SignatureDoesNotMatch",
        "ExpiredToken",
        "ExpiredTokenException",
        "UnrecognizedClientException",
        "AuthFailure",
        "InvalidAccessKeyId",
        "MissingAuthenticationToken",
    }:
        return True
    # Only treat AccessDenied as fatal when it came from STS AssumeRole itself.
    if code == "AccessDenied" and "assumerole" in str(exc).lower():
        return True
    return False


def _humanize_aws_error(exc: Exception, action: str = "connect") -> str:
    """Map AWS / botocore failures to plain-English copy without leaking internals."""
    from botocore.exceptions import (
        ConnectTimeoutError,
        EndpointConnectionError,
        NoCredentialsError,
        ParamValidationError,
        PartialCredentialsError,
        ReadTimeoutError,
    )

    code = _aws_error_code(exc)
    lowered = str(exc).lower()

    if isinstance(exc, (NoCredentialsError, PartialCredentialsError)) or "unable to locate credentials" in lowered:
        return (
            "Tuff's AWS connection service isn't finished being set up yet. "
            "Please try again later or contact support."
        )

    if code in {
        "ExpiredToken",
        "ExpiredTokenException",
        "InvalidClientTokenId",
        "InvalidAccessKeyId",
        "SignatureDoesNotMatch",
        "UnrecognizedClientException",
        "AuthFailure",
    }:
        return (
            "Your AWS sign-in details appear invalid or expired. "
            "Please check your connection and try again."
        )

    if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"} or "accessdenied" in lowered or "not authorized to perform" in lowered:
        if action in {"connect", "verify"}:
            return (
                "AWS didn't let Tuff connect to that account. "
                "Make sure your role allows access from Tuff and uses the exact External ID shown above."
            )
        if action == "iam":
            return (
                "Tuff doesn't have permission to review activity logs in your AWS account yet. "
                "Update your AWS connection permissions and try again."
            )
        return (
            "Tuff doesn't have permission to perform this step in your AWS account. "
            "Check your AWS connection permissions and try again."
        )

    if code in {"OptInRequired", "RegionDisabledException"}:
        return (
            "That AWS region isn't turned on for your account yet. "
            "Pick another region or enable it in your AWS account settings."
        )

    if code in {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException"}:
        return "AWS is temporarily busy. Please wait a minute and try again."

    if isinstance(exc, (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError, TimeoutError)):
        return "We couldn't reach AWS right now. Please check your connection and try again."

    if isinstance(exc, ParamValidationError) or code in {"MalformedPolicyDocument", "ValidationError", "InvalidParameterValue", "InvalidParameterCombination"}:
        return "Some of the AWS details didn't look right. Double-check your role and selected region, then try again."

    if code == "VolumeInUse":
        return "That storage volume is currently attached to a running server and can't be removed yet."
    if code == "DependencyViolation":
        return "This item is still linked to other resources in AWS and can't be changed yet."
    if code in {"InvalidInstanceID.NotFound", "InvalidVolume.NotFound", "InvalidGroup.NotFound", "NoSuchBucket", "DBInstanceNotFound"}:
        return "That item is no longer available in your AWS account. Run a fresh scan to update your list."

    if action == "verify":
        return (
            "We couldn't verify access to that AWS account. "
            "Double-check the Role details, region, and External ID, then try again."
        )
    if action == "scan":
        return (
            "We couldn't read your AWS account right now. "
            "Double-check your connection and selected region, then try again."
        )
    if action == "iam":
        return "We couldn't build the permission policy right now. Please try again in a moment."
    if action == "execute":
        return "We couldn't complete that change in AWS. Please check the Logs tab and try again."
    return "We couldn't connect to AWS right now. Please try again in a moment."


def _humanize_github_error(status_code: int, step: str) -> str:
    if status_code == 401:
        return "GitHub didn't accept your access token. Double-check it and try again."
    if status_code == 403:
        return f"Your GitHub token doesn't have permission to {step} in this repository."
    if status_code == 404:
        return f"We couldn't find that repository or branch on GitHub to {step}."
    if status_code == 422:
        return f"GitHub couldn't {step}. The branch or pull request may already exist."
    return f"GitHub couldn't {step} right now. Please try again in a moment."


def _is_db_unavailable_error(exc: Exception) -> bool:
    return isinstance(exc, (OperationalError, ProgrammingError))


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_: Request, exc: RequestValidationError):
    """Return friendly validation errors without echoing raw user inputs (which may hold secrets)."""
    friendly_messages = []
    for err in exc.errors()[:5]:
        loc = err.get("loc") or ()
        field = str(loc[-1]) if loc else ""
        msg = str(err.get("msg") or "Invalid value.").replace("Value error, ", "")
        label = field.replace("_", " ").strip().capitalize()
        if label and label.lower() not in {"body", "query", "path"}:
            friendly_messages.append(f"{label}: {msg}")
        else:
            friendly_messages.append(msg)
    detail = "; ".join(friendly_messages) if friendly_messages else "Please check your inputs and try again."
    return JSONResponse(status_code=422, content={"detail": detail})


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Catch unexpected errors so stack traces and secrets never leak to the UI."""
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Something went wrong on our side. Please try again in a moment."},
    )


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


def _validate_region(value: str, allow_all: bool = False) -> str:
    region = (value or "").strip().lower()
    if allow_all and region == "all":
        return region
    if not _REGION_PATTERN.match(region):
        raise ValueError("must be a valid AWS region such as us-east-1")
    return region


class ScanRequest(BaseModel):
    aws_access_key: str = Field(default="", max_length=4096)
    aws_secret_key: str = Field(default="", max_length=4096)
    role_arn: Optional[str] = Field(default=None, max_length=256)
    region: str = "us-east-1"
    use_ai: bool = True

    @field_validator("region")
    @classmethod
    def check_region(cls, value: str) -> str:
        return _validate_region(value, allow_all=True)


class ExecuteRequest(BaseModel):
    aws_access_key: str = Field(default="", max_length=4096)
    aws_secret_key: str = Field(default="", max_length=4096)
    role_arn: Optional[str] = Field(default=None, max_length=256)
    dry_run: bool = False
    region: str = "us-east-1"
    resource_id: str = Field(min_length=1, max_length=255)
    action_type: str
    target_type: Optional[str] = None

    @field_validator("region")
    @classmethod
    def check_region(cls, value: str) -> str:
        return _validate_region(value)

    @field_validator("resource_id")
    @classmethod
    def check_resource_id(cls, value: str) -> str:
        value = value.strip()
        if not _RESOURCE_ID_PATTERN.match(value):
            raise ValueError("is not a valid AWS resource identifier")
        return value

    @field_validator("action_type")
    @classmethod
    def check_action(cls, value: str) -> str:
        value = (value or "").strip()
        if value not in SUPPORTED_ACTIONS:
            raise ValueError(f"must be one of: {', '.join(sorted(SUPPORTED_ACTIONS))}")
        return value

    @field_validator("target_type")
    @classmethod
    def check_target_type(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        value = value.strip().lower()
        if not _INSTANCE_TYPE_PATTERN.match(value):
            raise ValueError("must look like an EC2 instance type, e.g. t3.micro")
        return value


class AlertConfigRequest(BaseModel):
    resourceType: str = Field(min_length=1, max_length=32)
    metric: str
    threshold: float = Field(ge=0, le=1_000_000)
    thresholdType: str

    @field_validator("metric")
    @classmethod
    def check_metric(cls, value: str) -> str:
        value = (value or "").strip().lower()
        if value not in {"cpu", "save", "cur"}:
            raise ValueError("must be one of: cpu, save, cur")
        return value

    @field_validator("thresholdType")
    @classmethod
    def check_threshold_type(cls, value: str) -> str:
        value = (value or "").strip().lower()
        if value not in {"above", "below"}:
            raise ValueError("must be either 'above' or 'below'")
        return value


class AlertEvaluateRequest(BaseModel):
    findings: list = Field(default_factory=list, max_length=MAX_FINDINGS_PER_SCAN)


class LegacyOrderVerifyRequest(BaseModel):
    razorpay_order_id: str = Field(min_length=1, max_length=128)
    razorpay_payment_id: str = Field(min_length=1, max_length=128)
    razorpay_signature: str = Field(min_length=1, max_length=512)


class PaymentVerifyRequest(BaseModel):
    razorpay_subscription_id: str = Field(min_length=1, max_length=128)
    razorpay_payment_id: str = Field(min_length=1, max_length=128)
    razorpay_signature: str = Field(min_length=1, max_length=512)


PURCHASABLE_CYCLES = ("monthly", "yearly")
PURCHASABLE_TIERS = ("indie", "startup", "agency")


class SubscriptionRequest(BaseModel):
    currency: Literal["USD", "INR"] = "INR"
    plan: str = "monthly"
    tier: str = "indie"

    @field_validator("plan")
    @classmethod
    def check_plan(cls, value: str) -> str:
        value = (value or "").strip().lower()
        if value not in PURCHASABLE_CYCLES:
            raise ValueError(f"must be one of: {', '.join(PURCHASABLE_CYCLES)}")
        return value

    @field_validator("tier")
    @classmethod
    def check_tier(cls, value: str) -> str:
        value = (value or "").strip().lower()
        if value not in PURCHASABLE_TIERS:
            raise ValueError(f"must be one of: {', '.join(PURCHASABLE_TIERS)}")
        return value


class AwsConnectionRequest(BaseModel):
    role_arn: str = Field(default="", max_length=256)
    region: str = "us-east-1"
    account_alias: Optional[str] = Field(default=None, max_length=128)
    verify: bool = False

    @field_validator("region")
    @classmethod
    def check_region(cls, value: str) -> str:
        return _validate_region(value, allow_all=True)


class LeastPrivilegeRequest(BaseModel):
    principal_name: str = Field(default="", max_length=256)
    lookback_days: int = Field(default=30, ge=1, le=90)
    region: str = "us-east-1"
    role_arn: Optional[str] = Field(default=None, max_length=256)
    aws_access_key: str = Field(default="", max_length=4096)
    aws_secret_key: str = Field(default="", max_length=4096)

    @field_validator("region")
    @classmethod
    def check_region(cls, value: str) -> str:
        return _validate_region(value)


class NotificationChannelRequest(BaseModel):
    channel_type: str = Field(min_length=1, max_length=32)
    webhook_url: str = Field(min_length=1, max_length=2048)
    enabled: bool = True


class GitHubPRRequest(BaseModel):
    repo: str = Field(default="", max_length=256)
    file_path: str = Field(default="", max_length=512)
    base_branch: str = Field(default="main", max_length=128)
    terraform_diff: str = Field(default="", max_length=100_000)
    github_token: str = Field(default="", max_length=512)
    title: Optional[str] = Field(default=None, max_length=200)
    branch_name: Optional[str] = Field(default=None, max_length=128)
    resource_id: Optional[str] = Field(default=None, max_length=255)


class HumanizeRequest(BaseModel):
    explanation: str = Field(default="", max_length=4000)
    business_impact: str = Field(default="", max_length=4000)
    recommended_action: str = Field(default="", max_length=4000)


class ActionLogRequest(BaseModel):
    resource_id: str = Field(min_length=1, max_length=255)
    action: str = Field(min_length=1, max_length=32)
    resource_type: str = Field(min_length=1, max_length=128)

    @field_validator("action")
    @classmethod
    def check_action(cls, value: str) -> str:
        value = (value or "").strip()
        if value not in {"Approved", "Dismissed"}:
            raise ValueError("must be either 'Approved' or 'Dismissed'")
        return value


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ensure_user(db: Session, user_id: str) -> UserSubscription:
    """Fetch the caller's subscription row, provisioning it on first use.

    Several endpoints previously assumed ``/api/user/sync`` had already run and
    crashed with an AttributeError when it had not.
    """
    record = db.query(UserSubscription).filter(UserSubscription.user_id == user_id).first()
    if record is None:
        # Explicit grant so new accounts never land with NULL/0 if the column
        # default is missing on an older schema.
        record = UserSubscription(user_id=user_id, subscription_tier="free", credits=1000)
        db.add(record)
        try:
            db.commit()
        except IntegrityError:
            # Login sync and the onboarding dialog can provision the same UID concurrently.
            db.rollback()
            existing = db.get(UserSubscription, user_id)
            if existing is None:
                raise
            return existing
        db.refresh(record)
        logger.info("Provisioned new user profile: %s", user_id)
    return record


def _require_feature(db: Session, uid: str, feature: str) -> None:
    tier = _ensure_user(db, uid).effective_tier
    if not _entitlements_for(tier)[feature]:
        raise HTTPException(status_code=402, detail={
            "code": "TUFF_FEATURE_REQUIRES_UPGRADE",
            "feature": feature,
            "message": "This feature requires Startup or Agency.",
        })


def _lock_subscription(db: Session, uid: str) -> UserSubscription:
    # Serialize quota checks through commit, including across API workers.
    return (
        db.query(UserSubscription)
        .filter_by(user_id=uid)
        .populate_existing()
        .with_for_update()
        .one()
    )


def _monthly_remaining(record: UserSubscription, month: str) -> int:
    limit = _entitlements_for(record.effective_tier)["ai_explanations_per_month"]
    used = (record.ai_used or 0) if record.ai_month == month else 0
    return max(0, limit - used)


def _ai_budget(record: UserSubscription, month: str) -> int:
    remaining = _monthly_remaining(record, month)
    if not remaining:
        raise HTTPException(status_code=402, detail={
            "code": "TUFF_CREDITS_EXHAUSTED",
            "message": "Monthly AI limit reached. Run a scan with AI off or wait for the next UTC month.",
        })
    return remaining


def _safe_rollback(db: Session) -> None:
    """Discard a failed transaction before reusing the session.

    Error handlers that wrote an audit record used to fail silently because the
    session was already in an aborted state.
    """
    try:
        db.rollback()
    except Exception:
        logger.exception("Failed to roll back session")


def _log_scan_failure(db: Session, scan_id: str, user_id: str, region: str, message: str) -> None:
    _safe_rollback(db)
    try:
        db.add(
            InfrastructureLog(
                scan_id=scan_id,
                user_id=user_id,
                region=region,
                findings=[],
                findings_count=0,
                status="failed",
                error_message=_redact_secrets_in_text(message)[:500],
            )
        )
        db.commit()
    except Exception:
        logger.exception("Failed to persist scan failure for %s", scan_id)
        _safe_rollback(db)


def _decrypt_aws_credentials(request) -> tuple:
    try:
        return (
            decrypt_credential(request.aws_access_key, "AWS access key"),
            decrypt_credential(request.aws_secret_key, "AWS secret key"),
        )
    except CredentialDecryptionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _is_live_destructive_allowed() -> bool:
    if ALLOW_LIVE_DESTRUCTIVE:
        return True
    return os.getenv("TUFF_ALLOW_LIVE_DESTRUCTIVE", "false").strip().lower() == "true"


def _resolve_aws_credentials(db: Session, user_id: str, request) -> dict:
    """Resolve AWS credentials in order: explicit role -> saved default role -> keys.

    Never accepts a client-supplied external_id; external_id is always sourced
    from the server-side AwsConnection record owned by ``user_id``.
    """
    if IS_PRODUCTION and (getattr(request, "aws_access_key", "") or getattr(request, "aws_secret_key", "")):
        raise HTTPException(status_code=400, detail="Use a saved IAM role in production.")
    explicit_role = (getattr(request, "role_arn", None) or "").strip()
    if explicit_role:
        if not _ROLE_ARN_PATTERN.match(explicit_role):
            raise HTTPException(
                status_code=400,
                detail="Invalid IAM Role ARN. Expected arn:aws:iam::<12-digit-account-id>:role/<role-name>.",
            )
        conn = (
            db.query(AwsConnection)
            .filter(
                AwsConnection.user_id == user_id,
                AwsConnection.role_arn == explicit_role,
            )
            .first()
        )
        if conn is None:
            raise HTTPException(status_code=403, detail="Connect this IAM role before using it.")
        return {
            "role_arn": explicit_role,
            "external_id": conn.external_id,
            "aws_access_key": "",
            "aws_secret_key": "",
        }

    saved_conn = (
        db.query(AwsConnection)
        .filter(
            AwsConnection.user_id == user_id,
            AwsConnection.is_default == True,  # noqa: E712
            AwsConnection.role_arn.isnot(None),
            AwsConnection.role_arn != "",
        )
        .order_by(AwsConnection.updated_at.desc())
        .first()
    )
    if saved_conn and saved_conn.role_arn:
        return {
            "role_arn": saved_conn.role_arn,
            "external_id": saved_conn.external_id or "",
            "aws_access_key": "",
            "aws_secret_key": "",
        }

    raw_ak = (getattr(request, "aws_access_key", "") or "").strip()
    raw_sk = (getattr(request, "aws_secret_key", "") or "").strip()
    if raw_ak and raw_sk:
        access_key, secret_key = _decrypt_aws_credentials(request)
        return {
            "role_arn": "",
            "external_id": "",
            "aws_access_key": access_key,
            "aws_secret_key": secret_key,
        }

    raise HTTPException(
        status_code=400,
        detail="Please connect your AWS account first before running this action.",
    )


def _build_aws_engine(creds: dict, region: str) -> AWSEngine:
    if creds.get("role_arn"):
        return AWSEngine(
            region=region,
            role_arn=creds["role_arn"],
            external_id=creds.get("external_id", ""),
        )
    return AWSEngine(
        aws_access_key=creds.get("aws_access_key", ""),
        aws_secret_key=creds.get("aws_secret_key", ""),
        region_name=region,
    )


def _serialize_aws_connection(conn: AwsConnection) -> dict:
    return {
        "id": conn.id,
        "role_arn": conn.role_arn,
        "region": conn.region,
        "account_alias": conn.account_alias,
        "external_id": conn.external_id,
        "is_default": bool(conn.is_default),
        "created_at": format_datetime(conn.created_at),
        "updated_at": format_datetime(conn.updated_at),
    }


def _count_connected_aws_accounts(db: Session, user_id: str) -> int:
    """Count AwsConnection rows with a non-empty IAM Role ARN for ``user_id``."""
    return (
        db.query(AwsConnection)
        .filter(
            AwsConnection.user_id == user_id,
            AwsConnection.role_arn.isnot(None),
            AwsConnection.role_arn != "",
        )
        .count()
    )


def _build_cloudformation_template(external_id: str, tuff_account_id: str) -> str:
    return f"""AWSTemplateFormatVersion: '2010-09-09'
Description: Tuff minimal read-only cross-account IAM audit role
Parameters:
  TuffAwsAccountId:
    Type: String
    Default: "{tuff_account_id}"
    Description: Tuff AWS account ID allowed to assume this read-only audit role
  ExternalId:
    Type: String
    Default: "{external_id}"
    Description: Unique per-user ExternalId generated by Tuff to prevent confused-deputy access
Resources:
  TuffReadOnlyRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: TuffReadOnlyAuditRole
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: !Sub "arn:aws:iam::${{TuffAwsAccountId}}:root"
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: !Ref ExternalId
      Policies:
        - PolicyName: TuffReadOnlyAuditPolicy
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Sid: TuffReadOnlyAccess
                Effect: Allow
                Action:
                  - ec2:DescribeInstances
                  - ec2:DescribeInstanceAttribute
                  - ec2:DescribeRegions
                  - ec2:DescribeVolumes
                  - ec2:DescribeVpcs
                  - ec2:DescribeSubnets
                  - ec2:DescribeNetworkInterfaces
                  - ec2:DescribeNatGateways
                  - ec2:DescribeInternetGateways
                  - ec2:DescribeEgressOnlyInternetGateways
                  - ec2:DescribeRouteTables
                  - ec2:DescribeSecurityGroups
                  - ec2:DescribeNetworkAcls
                  - ec2:DescribeVpcEndpoints
                  - ec2:DescribeVpcPeeringConnections
                  - ec2:DescribeVpnGateways
                  - ec2:DescribeAddresses
                  - ec2:DescribeSnapshots
                  - rds:DescribeDBInstances
                  - s3:ListAllMyBuckets
                  - s3:GetBucketPublicAccessBlock
                  - s3:GetBucketLocation
                  - cloudwatch:GetMetricStatistics
                  - cloudwatch:ListMetrics
                  - logs:DescribeLogGroups
                  - elasticloadbalancing:DescribeLoadBalancers
                  - autoscaling:DescribeAutoScalingGroups
                  - autoscaling:DescribeAutoScalingInstances
                  - cloudtrail:LookupEvents
                  - access-analyzer:ValidatePolicy
                Resource: "*"
Outputs:
  RoleArn:
    Description: Copy this Role ARN into Tuff
    Value: !GetAtt TuffReadOnlyRole.Arn
"""


def _parse_order_plan(raw_plan: Optional[str], fallback_tier: str = "pro") -> tuple[str, str]:
    raw = (raw_plan or "monthly").strip().lower()
    if ":" in raw:
        tier_part, cycle_part = raw.split(":", 1)
    else:
        tier_part, cycle_part = fallback_tier, raw
    tier = tier_part if tier_part in PLAN_CATALOG else "pro"
    cycle = cycle_part if cycle_part in {"monthly", "yearly"} else "monthly"
    return tier, cycle


def _is_disallowed_ip(ip_obj) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _validate_webhook_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    try:
        parsed = urlparse(url)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid webhook URL.")

    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Webhook URL must use HTTPS.")
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="Webhook URL must not include embedded credentials.")

    host = parsed.hostname.strip().lower().rstrip(".")
    if (
        not host
        or host in {"localhost", "localhost.localdomain", "metadata.google.internal"}
        or host.endswith((".localhost", ".local", ".internal", ".localdomain"))
    ):
        raise HTTPException(status_code=400, detail="Webhook URL cannot target local or internal hosts.")

    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_disallowed_ip(ip_obj):
            raise HTTPException(status_code=400, detail="Webhook URL cannot target private or loopback IP addresses.")
    else:
        try:
            addr_info = socket.getaddrinfo(host, None)
            for info in addr_info:
                resolved_ip = info[4][0].split("%", 1)[0]
                if _is_disallowed_ip(ipaddress.ip_address(resolved_ip)):
                    raise HTTPException(
                        status_code=400,
                        detail="Webhook URL resolves to a disallowed private or internal IP address.",
                    )
        except socket.gaierror:
            pass

    return url


def _parse_metric(raw) -> Optional[float]:
    """Read a number out of a display string such as ``"$174/mo"`` or ``"3.2%"``.

    ``float()`` on these raises, which previously surfaced as a 500 from alert
    evaluation.
    """
    if isinstance(raw, (int, float)):
        return float(raw)
    if not isinstance(raw, str):
        return None
    match = re.search(r"-?\d+(?:\.\d+)?", raw.replace(",", ""))
    return float(match.group()) if match else None


# ---------------------------------------------------------------------------
# User & billing
# ---------------------------------------------------------------------------


@app.post("/api/user/sync")
def sync_user_tier(current_user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    Called by the frontend immediately after a successful Firebase login.
    Checks if the user exists. If not, provisions a free-tier profile.
    """
    try:
        user_record = _ensure_user(db, current_user["uid"])
        return JSONResponse(content={
            "status": "synchronized",
            "tier": user_record.effective_tier,
            "credits": user_record.credits,
            "user_id": user_record.user_id,
            "ai_remaining": _monthly_remaining(user_record, utcnow().strftime("%Y-%m")),
            "credits_per_finding": CREDITS_PER_FINDING,
            "entitlements": _entitlements_for(user_record.effective_tier),
            "aws_accounts_count": _count_connected_aws_accounts(db, user_record.user_id),
        })
    except Exception:
        logger.exception("Failed to synchronize user profile")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not load your profile. Please try again.")


@app.get("/api/me/bootstrap")
def bootstrap_me(
    include: str = Query(
        "profile",
        description="Comma-separated slices: profile, alerts, logs (or all)",
    ),
    logs_limit: int = Query(100, ge=1, le=500),
    alerts_limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Single auth + single DB session for dashboard slices.

    Replaces the old parallel sync/config/logs/triggered fan-out that paid
    Firebase verify and a database checkout four times on every reload.
    """
    t0 = time.perf_counter()
    requested = {part.strip().lower() for part in include.split(",") if part.strip()}
    if "all" in requested:
        requested = {"profile", "alerts", "logs"}
    if not requested:
        requested = {"profile"}

    unknown = requested - {"profile", "alerts", "logs"}
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown include value(s): {', '.join(sorted(unknown))}",
        )

    uid = current_user["uid"]
    payload: dict = {"status": "ok", "include": sorted(requested)}

    try:
        if "profile" in requested:
            user_record = _ensure_user(db, uid)
            payload["profile"] = {
                "tier": user_record.effective_tier,
                "credits": user_record.credits,
                "user_id": user_record.user_id,
                "ai_remaining": _monthly_remaining(user_record, utcnow().strftime("%Y-%m")),
                "credits_per_finding": CREDITS_PER_FINDING,
                "entitlements": _entitlements_for(user_record.effective_tier),
                "aws_accounts_count": _count_connected_aws_accounts(db, uid),
            }

        if "alerts" in requested:
            configs = (
                db.query(AlertConfig)
                .filter(AlertConfig.active == True, AlertConfig.user_id == uid)  # noqa: E712
                .order_by(AlertConfig.created_at.desc())
                .all()
            )
            alerts = (
                db.query(TriggeredAlert)
                .filter(TriggeredAlert.user_id == uid)
                .order_by(TriggeredAlert.timestamp.desc())
                .limit(alerts_limit)
                .all()
            )
            payload["alerts"] = {
                "configs": [
                    {
                        "id": c.id,
                        "resourceType": c.resource_type,
                        "metric": c.metric,
                        "threshold": c.threshold,
                        "thresholdType": c.threshold_type,
                        "created_at": format_datetime(c.created_at),
                    }
                    for c in configs
                ],
                "triggered": [
                    {
                        "id": alert.id,
                        "configId": alert.config_id,
                        "resourceId": alert.resource_id,
                        "resourceType": alert.resource_type,
                        "metric": alert.metric,
                        "value": alert.value,
                        "threshold": alert.threshold,
                        "condition": alert.condition,
                        "timestamp": format_datetime(alert.timestamp),
                    }
                    for alert in alerts
                ],
            }

        if "logs" in requested:
            logs = (
                db.query(ActionLog)
                .filter(ActionLog.user_id == uid)
                .order_by(ActionLog.timestamp.desc())
                .limit(logs_limit)
                .all()
            )
            payload["logs"] = [
                {
                    "id": log.id,
                    "resource_id": log.resource_id,
                    "action": log.action,
                    "type": log.resource_type,
                    "timestamp": format_datetime(log.timestamp),
                }
                for log in logs
            ]

        payload["timing_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        return JSONResponse(content=payload)
    except HTTPException:
        raise
    except OperationalError as exc:
        _safe_rollback(db)
        logger.warning("Dashboard database operation failed (%s)", type(exc.orig).__name__)
        raise HTTPException(503, "The dashboard database is temporarily unavailable. Please refresh shortly.") from exc
    except Exception:
        logger.exception("Failed to bootstrap user profile")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not load your dashboard data.")


_TERMINAL = {"completed", "expired", "cancelled"}


def _verify_order_signature(
    order_id: str, payment_id: str, signature: str, key_secret: str
) -> bool:
    """Verify a Razorpay order checkout HMAC-SHA256 signature in constant time."""
    if not order_id or not payment_id or not signature or not key_secret:
        return False
    expected = hmac.new(
        key_secret.encode("utf-8"),
        f"{order_id}|{payment_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(signature.strip().lower(), expected)


def _verify_subscription_signature(
    subscription_id: str, payment_id: str, signature: str, key_secret: str
) -> bool:
    """Verify a Razorpay subscription checkout HMAC-SHA256 signature in constant time."""
    if not subscription_id or not payment_id or not signature or not key_secret:
        return False
    expected = hmac.new(
        key_secret.encode("utf-8"),
        f"{payment_id}|{subscription_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(signature.strip().lower(), expected)


def _require_gateway() -> RazorpayGateway:
    if razorpay_gateway is None:
        raise HTTPException(503, "Razorpay subscriptions are not configured.")
    return razorpay_gateway


def _gateway(operation, *args, **kwargs):
    _require_gateway()
    try:
        return operation(*args, **kwargs)
    except RazorpayGatewayError as exc:
        logger.warning(
            "Razorpay gateway error operation=%s category=%s upstream_status=%s correlation_id=%s retryable=%s",
            exc.operation,
            exc.category,
            exc.upstream_status,
            exc.correlation_id,
            exc.retryable,
        )
        raise HTTPException(status_code=exc.http_status, detail=exc.safe_message) from exc
    except Exception as exc:
        detail = _redact_secrets_in_text(str(exc))[:300]
        logger.warning("Unexpected Razorpay error (%s): %s", type(exc).__name__, detail)
        raise HTTPException(
            502,
            "Razorpay could not complete the request. Please contact support if this persists.",
        ) from exc


def _plan_spec(req: SubscriptionRequest) -> tuple[str, int, str]:
    if (
        req.tier not in PURCHASABLE_TIERS
        or req.plan not in PURCHASABLE_CYCLES
        or req.currency not in ("INR", "USD")
        or req.tier not in PLAN_CATALOG
        or req.plan not in PLAN_CATALOG[req.tier]
    ):
        raise HTTPException(400, "Invalid subscription plan selection.")
    amount = PLAN_CATALOG[req.tier][req.plan]["usd_cents" if req.currency == "USD" else "inr_paise"]
    mode = detect_razorpay_mode(RAZORPAY_KEY_ID)
    catalog_key = build_catalog_key(
        mode,
        RAZORPAY_MERCHANT_ACCOUNT,
        RAZORPAY_PRICING_VERSION,
        req.tier,
        req.plan,
        req.currency,
        amount,
    )
    return mode, amount, catalog_key


def _plan_id(db: Session, req: SubscriptionRequest) -> str:
    """Strictly read-only lookup for a pre-provisioned Razorpay plan mapping."""
    mode, amount, catalog_key = _plan_spec(req)
    plan_id = resolve_plan_mapping(
        db,
        mode=mode,
        merchant_account=RAZORPAY_MERCHANT_ACCOUNT,
        pricing_version=RAZORPAY_PRICING_VERSION,
        tier=req.tier,
        cycle=req.plan,
        currency=req.currency,
        amount=amount,
    )
    if not plan_id:
        hint_mode = mode if mode in ("test", "live") else "<mode>"
        logger.warning(
            "Missing pre-provisioned Razorpay plan mapping catalog_key=%s. "
            "Run: python -m scripts.sync_razorpay_plans --apply --mode %s",
            catalog_key,
            hint_mode,
        )
        raise HTTPException(
            503,
            f"This plan ({req.currency}) isn't available for checkout right now. "
            "Please try another currency or contact support.",
        )
    return plan_id


def _reconcile(user):
    """Use Razorpay's current billing counter even for late or replayed events."""
    gw = _require_gateway()
    sub = _gateway(gw.fetch_subscription, user.razorpay_subscription_id)
    if (
        sub.get("id") != user.razorpay_subscription_id
        or sub.get("plan_id") != user.billing_plan_id
        or sub.get("quantity") != 1
    ):
        raise HTTPException(502, "Subscription does not match the original checkout.")
    count = sub.get("paid_count") or 0
    if count < (user.paid_cycles or 0):
        raise HTTPException(502, "Subscription update is still pending.")
    remote_status = sub.get("status")
    if user.billing_status in _TERMINAL and remote_status not in _TERMINAL:
        logger.warning(
            "Ignoring non-terminal Razorpay status regression for subscription %s: local=%s remote=%s",
            user.razorpay_subscription_id,
            user.billing_status,
            remote_status,
        )
    elif remote_status:
        user.billing_status = remote_status
    user.razorpay_customer_id = sub.get("customer_id") or user.razorpay_customer_id
    if count > (user.paid_cycles or 0):
        if not sub.get("current_end"):
            raise HTTPException(502, "Awaiting Razorpay billing period.")
        user.paid_until = datetime.fromtimestamp(sub["current_end"], timezone.utc).replace(tzinfo=None)
        user.subscription_tier = user.billing_tier
        grant = PLAN_CATALOG[user.billing_tier][user.billing_cycle]["credits"]
        user.credits += grant * (count - (user.paid_cycles or 0))
        user.paid_cycles = count


def _billing_info(user):
    return {
        "status": user.billing_status, "cancel_requested": bool(user.cancel_requested),
        "paid_until": format_datetime(user.paid_until), "plan": user.billing_cycle,
        "has_access": bool(user.paid_until and user.paid_until > utcnow()),
        "currency": user.billing_currency, "tier": user.billing_tier,
    }


@app.get("/api/admin/billing/health")
def admin_billing_health(request: Request, db: Session = Depends(get_db)):
    """Secret-gated billing readiness check exposing zero credentials or API keys."""
    expected_secret = os.getenv("TUFF_ADMIN_SECRET", "").strip()
    if not expected_secret or _is_placeholder_value(expected_secret):
        raise HTTPException(
            status_code=503,
            detail="Admin billing health endpoint is not configured.",
        )
    provided_secret = request.headers.get("x-tuff-admin-secret", "").strip()
    if not provided_secret or not hmac.compare_digest(provided_secret, expected_secret):
        raise HTTPException(status_code=401, detail="Invalid admin secret.")
    return check_billing_readiness(
        db,
        razorpay_gateway,
        PLAN_CATALOG,
        PURCHASABLE_TIERS,
        key_id=RAZORPAY_KEY_ID,
        key_secret=RAZORPAY_KEY_SECRET,
        webhook_secret=_razorpay_webhook_secret(),
        merchant_account=RAZORPAY_MERCHANT_ACCOUNT,
        pricing_version=RAZORPAY_PRICING_VERSION,
    )


@app.get("/api/subscriptions")
def subscription_status(current_user: dict = Depends(rate_limit(30, 60, "billing-status")),
                        db: Session = Depends(get_db)):
    user = db.get(UserSubscription, current_user["uid"])
    if not user or not user.billing_plan_id:
        return {"status": None}
    if user.billing_status not in _TERMINAL:
        try:
            user = _lock_subscription(db, user.user_id)
            _reconcile(user)
            db.commit()
        except Exception:
            _safe_rollback(db)
            raise
    return _billing_info(user)


@app.post("/api/subscriptions")
def create_subscription(req: SubscriptionRequest, current_user: dict = Depends(rate_limit(10, 300, "buy")),
                        db: Session = Depends(get_db)):
    if razorpay_gateway is None:
        raise HTTPException(503, "Configure Razorpay keys and the webhook secret before checkout.")
    _, _, catalog_key = _plan_spec(req)
    uid = current_user["uid"]

    # Check any existing subscription first so duplicate/unfinished checkouts are
    # handled cleanly even if a catalog entry was later rotated or disabled.
    existing = db.get(UserSubscription, uid)
    if existing and existing.razorpay_subscription_id:
        if not existing.billing_plan_id:
            raise HTTPException(409, "Contact support to review your existing subscription.")
        try:
            user = _lock_subscription(db, uid)
            _reconcile(user)
            db.commit()
        except Exception:
            _safe_rollback(db)
            raise
        if user.billing_status == "created":
            if (user.billing_tier, user.billing_cycle, user.billing_currency) == (req.tier, req.plan, req.currency):
                return {"subscription_id": user.razorpay_subscription_id, "key": RAZORPAY_KEY_ID}
            raise HTTPException(409, "Cancel your unfinished checkout before choosing another plan.")
        if user.billing_status not in _TERMINAL or (user.paid_until and user.paid_until > utcnow()):
            raise HTTPException(409, "You already have a subscription. Check its status before subscribing again.")

    # Resolve the pre-provisioned plan mapping BEFORE acquiring a write lock.
    plan_id = _plan_id(db, req)

    _ensure_user(db, uid)
    user = _lock_subscription(db, uid)
    if user.razorpay_subscription_id:
        if not user.billing_plan_id:
            raise HTTPException(409, "Contact support to review your existing subscription.")
        if user.billing_status == "created":
            if (user.billing_tier, user.billing_cycle, user.billing_currency) == (req.tier, req.plan, req.currency):
                return {"subscription_id": user.razorpay_subscription_id, "key": RAZORPAY_KEY_ID}
            raise HTTPException(409, "Cancel your unfinished checkout before choosing another plan.")
        if user.billing_status not in _TERMINAL or (user.paid_until and user.paid_until > utcnow()):
            raise HTTPException(409, "You already have a subscription. Check its status before subscribing again.")

    gw = _require_gateway()
    payload = {
        "plan_id": plan_id,
        "quantity": 1,
        "customer_notify": True,
        "total_count": 120 if req.plan == "monthly" else 10,
        "expire_by": int(time.time()) + 1800,
        "notes": {
            "user_id": uid,
            "tier": req.tier,
            "plan": req.plan,
            "currency": req.currency,
            "pricing_version": RAZORPAY_PRICING_VERSION,
            "catalog_key": catalog_key,
        },
    }
    try:
        sub = gw.create_subscription(payload)
    except RazorpayGatewayError as exc:
        _safe_rollback(db)
        if exc.category in {"timeout", "connection_error", "provider_error"}:
            logger.warning(
                "Ambiguous Razorpay subscription create; reconciliation required "
                "user_id=%s catalog_key=%s category=%s correlation_id=%s",
                uid,
                catalog_key,
                exc.category,
                exc.correlation_id,
            )
            raise HTTPException(
                502,
                "We couldn't confirm whether checkout started. Please wait a moment and check your billing status before trying again.",
            ) from exc
        logger.warning(
            "Razorpay subscription create failed user_id=%s catalog_key=%s category=%s correlation_id=%s",
            uid,
            catalog_key,
            exc.category,
            exc.correlation_id,
        )
        raise HTTPException(status_code=exc.http_status, detail=exc.safe_message) from exc
    except Exception as exc:
        _safe_rollback(db)
        detail = _redact_secrets_in_text(str(exc))[:300]
        logger.warning(
            "Unexpected error during subscription create user_id=%s catalog_key=%s (%s): %s",
            uid,
            catalog_key,
            type(exc).__name__,
            detail,
        )
        raise HTTPException(
            502,
            "We couldn't confirm whether checkout started. Please wait a moment and check your billing status before trying again.",
        ) from exc

    sub_id = sub.get("id") if isinstance(sub, dict) else None
    if not isinstance(sub_id, str) or not sub_id.strip():
        _safe_rollback(db)
        logger.warning(
            "Razorpay create_subscription returned no ID user_id=%s catalog_key=%s",
            uid,
            catalog_key,
        )
        raise HTTPException(
            502,
            "We couldn't confirm whether checkout started. Please wait a moment and check your billing status before trying again.",
        )

    user.razorpay_subscription_id = sub_id
    user.billing_plan_id = plan_id
    user.billing_tier = req.tier
    user.billing_currency = req.currency
    user.billing_cycle = req.plan
    user.billing_status = "created"
    user.paid_cycles = 0
    user.cancel_requested = False
    try:
        db.commit()
    except Exception:
        _safe_rollback(db)
        logger.exception(
            "Failed to persist created Razorpay subscription; reconciliation required "
            "sub_id=%s user_id=%s catalog_key=%s",
            sub_id,
            uid,
            catalog_key,
        )
        raise HTTPException(
            status_code=500,
            detail="Checkout was created but could not be saved. Please contact support.",
        )
    return {"subscription_id": sub_id, "key": RAZORPAY_KEY_ID}


def _verify_legacy_order(req: LegacyOrderVerifyRequest, current_user: dict, db: Session):
    """Complete an outstanding order issued before subscription checkout."""
    if not PAYMENTS_ENABLED:
        raise HTTPException(status_code=503, detail="Payments are not configured on this deployment.")

    user_id = current_user["uid"]

    order = (
        db.query(PaymentOrder)
        .filter(PaymentOrder.order_id == req.razorpay_order_id)
        .with_for_update()
        .first()
    )
    if order is None:
        raise HTTPException(status_code=404, detail="Unknown payment order.")
    if order.user_id != user_id:
        # Never confirm or deny another user's order; treat it as not found.
        logger.warning("User %s attempted to redeem order owned by %s", user_id, order.user_id)
        raise HTTPException(status_code=404, detail="Unknown payment order.")
    if order.status == "paid":
        # Idempotent: replaying a completed payment must not grant credits again.
        user_record = _ensure_user(db, user_id)
        return {"status": "success", "tier": user_record.effective_tier, "credits": user_record.credits}

    if not _verify_order_signature(
        req.razorpay_order_id,
        req.razorpay_payment_id,
        req.razorpay_signature,
        RAZORPAY_KEY_SECRET,
    ):
        order.status = "failed"
        try:
            db.commit()
        except Exception:
            _safe_rollback(db)
        raise HTTPException(status_code=400, detail="Invalid payment signature.")

    try:
        # Confirm with Razorpay that the captured amount, currency, order, and
        # status match our server-side PaymentOrder so a tampered client cannot
        # upgrade by paying less or replaying a failed/refunded payment.
        gw = _require_gateway()
        payment = _gateway(gw.fetch_payment, req.razorpay_payment_id)
        paid_amount = int(payment.get("amount", 0))
        paid_currency = str(payment.get("currency") or "").strip().upper()
        paid_status = str(payment.get("status") or "").strip().lower()
        if (
            paid_amount < order.amount
            or payment.get("order_id") != order.order_id
            or paid_currency != str(order.currency or "INR").upper()
            or paid_status != "captured"
        ):
            logger.warning(
                "Payment %s rejected for order %s (status=%s, currency=%s)",
                req.razorpay_payment_id,
                order.order_id,
                paid_status or "unknown",
                paid_currency or "unknown",
            )
            raise HTTPException(status_code=400, detail="Payment does not match the order.")
    except HTTPException:
        _safe_rollback(db)
        raise
    except (ValueError, TypeError, AttributeError) as exc:
        _safe_rollback(db)
        raise HTTPException(502, "Could not confirm payment details. Please retry.") from exc

    try:
        tier, cycle = _parse_order_plan(order.plan, fallback_tier="pro")
        credits_to_grant = PLAN_CATALOG[tier][cycle]["credits"]
        _ensure_user(db, user_id)
        user_record = _lock_subscription(db, user_id)
        user_record.subscription_tier = tier
        # The plan comes from the order recorded at checkout, never from the
        # request body, so the granted amount cannot be inflated by the client.
        user_record.credits += credits_to_grant
        user_record.razorpay_customer_id = user_record.razorpay_customer_id or user_id
        user_record.updated_at = utcnow()

        order.status = "paid"
        order.payment_id = req.razorpay_payment_id
        order.updated_at = utcnow()
        db.commit()
    except Exception:
        logger.exception("Failed to apply upgrade for order %s", order.order_id)
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Payment captured but the upgrade failed. Please contact support.")

    logger.info("User %s upgraded to %s via order %s", user_id, tier, order.order_id)
    return {"status": "success", "tier": tier, "credits": user_record.credits}


@app.post("/api/user/verify-payment")
def verify_payment(req: PaymentVerifyRequest | LegacyOrderVerifyRequest, current_user: dict = Depends(rate_limit(15, 300, "verify")),
                   db: Session = Depends(get_db)):
    if isinstance(req, LegacyOrderVerifyRequest):
        return _verify_legacy_order(req, current_user, db)
    if razorpay_gateway is None:
        raise HTTPException(503, "Payments are not configured.")
    uid = current_user["uid"]
    user = db.query(UserSubscription).filter_by(user_id=uid).with_for_update().first()
    if not user or not user.billing_plan_id or user.razorpay_subscription_id != req.razorpay_subscription_id:
        raise HTTPException(404, "Subscription not found.")
    if not _verify_subscription_signature(
        user.razorpay_subscription_id,
        req.razorpay_payment_id,
        req.razorpay_signature,
        RAZORPAY_KEY_SECRET,
    ):
        raise HTTPException(400, "Invalid subscription signature.")
    try:
        _reconcile(user)
        db.commit()
    except Exception:
        _safe_rollback(db)
        raise
    if not user.paid_cycles or user.effective_tier == "free":
        return JSONResponse(status_code=202, content={"status": "pending"})
    return {"status": "success", "tier": user.effective_tier, "credits": user.credits}


@app.post("/api/subscriptions/cancel")
def cancel_subscription(current_user: dict = Depends(rate_limit(10, 300, "cancel")),
                        db: Session = Depends(get_db)):
    user = db.query(UserSubscription).filter_by(user_id=current_user["uid"]).with_for_update().first()
    if not user or not user.billing_plan_id:
        raise HTTPException(404, "Subscription not found.")
    try:
        _reconcile(user)
        if user.billing_status not in _TERMINAL and not user.cancel_requested:
            gw = _require_gateway()
            result = _gateway(
                gw.cancel_subscription,
                user.razorpay_subscription_id,
                cancel_at_cycle_end=(user.billing_status == "active"),
            )
            user.billing_status = result.get("status") or user.billing_status
            user.cancel_requested = True
        db.commit()
    except Exception:
        _safe_rollback(db)
        raise
    return _billing_info(user)


async def _webhook_body(request: Request):
    return await request.body()


@app.post("/api/webhooks/razorpay")
def razorpay_webhook(request: Request, db: Session = Depends(get_db),
                     raw_body: bytes = Depends(_webhook_body)):
    """Handle Razorpay server-to-server webhooks with HMAC-SHA256 verification."""
    secret = _razorpay_webhook_secret()
    if not secret or _is_placeholder_value(secret):
        raise HTTPException(status_code=503, detail="Razorpay webhook verification is not configured.")

    signature = request.headers.get("x-razorpay-signature", "")
    if not verify_razorpay_webhook_signature(raw_body, signature, secret):
        raise HTTPException(status_code=401, detail="Invalid Razorpay webhook signature.")

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Webhook body must be valid JSON.")

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Webhook body must be a JSON object.")

    event_type = str(payload.get("event") or "unknown").strip()
    provider_event_id = (
        request.headers.get("x-razorpay-event-id", "").strip()
        or str(payload.get("id") or "").strip()
        or f"rzp_{hashlib.sha256(raw_body).hexdigest()}"
    )

    payload_obj = payload.get("payload") if isinstance(payload.get("payload"), dict) else {}
    payment_wrapper = payload_obj.get("payment")
    payment_entity = (
        payment_wrapper.get("entity")
        if isinstance(payment_wrapper, dict) and isinstance(payment_wrapper.get("entity"), dict)
        else {}
    )
    order_wrapper = payload_obj.get("order")
    order_entity = (
        order_wrapper.get("entity")
        if isinstance(order_wrapper, dict) and isinstance(order_wrapper.get("entity"), dict)
        else {}
    )
    order_id = payment_entity.get("order_id") or order_entity.get("id")
    payment_id = payment_entity.get("id")
    notes = payment_entity.get("notes") if isinstance(payment_entity.get("notes"), dict) else {}
    if not notes and isinstance(order_entity.get("notes"), dict):
        notes = order_entity.get("notes")
    event_user_id = notes.get("user_id") if isinstance(notes.get("user_id"), str) else None

    existing = (
        db.query(PaymentWebhookEvent)
        .filter(PaymentWebhookEvent.provider_event_id == provider_event_id)
        .first()
    )
    if existing is not None:
        return {"status": "duplicate", "event_id": provider_event_id}

    try:
        webhook_event = PaymentWebhookEvent(
            provider="razorpay",
            provider_event_id=provider_event_id,
            event_type=event_type,
            user_id=event_user_id,
            payload_hash=hashlib.sha256(raw_body).hexdigest(),
        )
        db.add(webhook_event)

        if event_type.startswith("subscription."):
            sub_wrapper = payload_obj.get("subscription")
            if not isinstance(sub_wrapper, dict):
                raise HTTPException(400, "Malformed subscription payload.")
            sub_entity = sub_wrapper.get("entity")
            if not isinstance(sub_entity, dict):
                raise HTTPException(400, "Malformed subscription payload.")
            sub_id = sub_entity.get("id")
            if not isinstance(sub_id, str) or not sub_id.strip():
                raise HTTPException(400, "Missing subscription ID.")
            sub_id = sub_id.strip()
            user = db.query(UserSubscription).filter_by(razorpay_subscription_id=sub_id).with_for_update().one_or_none()
            if user and user.billing_plan_id:
                webhook_event.user_id = user.user_id
                _reconcile(user)

        elif event_type == "payment.failed":
            safe_reason = _redact_secrets_in_text(
                str(payment_entity.get("error_code") or payment_entity.get("status") or "failed")
            )[:64]
            logger.info(
                "Razorpay payment.failed webhook recorded event_id=%s has_order=%s reason=%s",
                provider_event_id,
                bool(order_id),
                safe_reason,
            )

        elif event_type in {"payment.captured", "order.paid"} and order_id:
            order = (
                db.query(PaymentOrder)
                .filter(PaymentOrder.order_id == order_id)
                .with_for_update()
                .first()
            )
            if order is not None and order.status != "paid":
                raw_amount = payment_entity.get("amount")
                if raw_amount is None:
                    raw_amount = order_entity.get("amount_paid", order_entity.get("amount"))
                raw_currency = payment_entity.get("currency") or order_entity.get("currency")
                try:
                    amount_mismatch = int(raw_amount) < order.amount
                except (TypeError, ValueError):
                    amount_mismatch = True
                currency_mismatch = str(raw_currency or "").strip().upper() != str(order.currency).upper()
                if amount_mismatch or currency_mismatch:
                    logger.warning(
                        "Razorpay webhook event %s rejected for order %s (amount_mismatch=%s, currency_mismatch=%s)",
                        provider_event_id,
                        order.order_id,
                        amount_mismatch,
                        currency_mismatch,
                    )
                    db.commit()
                    return {"status": "ignored", "event_id": provider_event_id}

                tier, cycle = _parse_order_plan(
                    order.plan, fallback_tier=str(notes.get("tier") or "pro")
                )
                credits_to_grant = PLAN_CATALOG[tier][cycle]["credits"]
                order.status = "paid"
                order.payment_id = payment_id or order.payment_id
                order.updated_at = utcnow()
                webhook_event.user_id = order.user_id

                user_record = (
                    db.query(UserSubscription)
                    .filter(UserSubscription.user_id == order.user_id)
                    .with_for_update()
                    .first()
                )
                if user_record is None:
                    user_record = UserSubscription(
                        user_id=order.user_id,
                        subscription_tier=tier,
                        credits=1000 + credits_to_grant,
                        razorpay_customer_id=order.user_id,
                    )
                    db.add(user_record)
                else:
                    user_record.subscription_tier = tier
                    user_record.credits = (user_record.credits or 0) + credits_to_grant
                    user_record.razorpay_customer_id = (
                        user_record.razorpay_customer_id or order.user_id
                    )
                    user_record.updated_at = utcnow()

        db.commit()
    except HTTPException:
        _safe_rollback(db)
        raise
    except IntegrityError:
        _safe_rollback(db)
        if not db.query(PaymentWebhookEvent).filter_by(provider_event_id=provider_event_id).first():
            raise
        return {"status": "duplicate", "event_id": provider_event_id}
    except Exception:
        logger.exception("Failed processing Razorpay webhook event %s", provider_event_id)
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not process Razorpay webhook.")

    return {"status": "processed", "event_id": provider_event_id, "event_type": event_type}


# ---------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------


@app.post("/api/webhooks/aws")
async def aws_eventbridge_webhook(
    request: Request,
    user_id: str = Query(min_length=1, max_length=128, description="Tuff user the events belong to"),
    _: None = Depends(verify_webhook_secret),
    db: Session = Depends(get_db),
):
    """Receive resource-deletion events from AWS EventBridge/SNS.

    Requires the ``X-Tuff-Webhook-Secret`` header and a ``user_id`` so events
    only ever mutate the findings of the account that configured the rule.
    """
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Request body must be JSON.")

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object.")

    try:
        if payload.get("Type") == "SubscriptionConfirmation":
            subscribe_url = payload.get("SubscribeURL")
            if not subscribe_url or not is_trusted_sns_url(subscribe_url):
                # The URL comes straight from the request body, so confirming an
                # arbitrary one would turn this endpoint into an SSRF primitive.
                logger.warning("Refusing SNS confirmation for untrusted URL")
                raise HTTPException(status_code=400, detail="Untrusted SNS confirmation URL.")

            import httpx

            async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                await client.get(subscribe_url)
            logger.info("Confirmed SNS subscription for user %s", user_id)
            return {"status": "confirmed"}

        message = payload.get("Message")
        event = payload
        if isinstance(message, str):
            try:
                import json

                event = json.loads(message)
            except ValueError:
                event = payload
        elif isinstance(message, dict):
            event = message

        detail = event.get("detail", {}) if isinstance(event, dict) else {}
        event_name = detail.get("eventName", "")
        request_parameters = detail.get("requestParameters", {}) or {}

        deleted_resource_ids = []
        if event_name == "TerminateInstances":
            for inst in request_parameters.get("instancesSet", {}).get("items", []):
                if isinstance(inst, dict) and inst.get("instanceId"):
                    deleted_resource_ids.append(inst["instanceId"])
        elif event_name == "DeleteVolume":
            deleted_resource_ids.append(request_parameters.get("volumeId"))
        elif event_name == "DeleteDBInstance":
            deleted_resource_ids.append(request_parameters.get("dBInstanceIdentifier"))
        elif event_name == "DeleteBucket":
            deleted_resource_ids.append(request_parameters.get("bucketName"))
        elif event_name == "DeleteVpc":
            deleted_resource_ids.append(request_parameters.get("vpcId"))

        deleted_resource_ids = [r for r in deleted_resource_ids if isinstance(r, str) and r]
        if not deleted_resource_ids:
            return {"status": "ignored", "reason": "Not a recognized deletion event"}

        logger.info("Resources %s deleted in AWS; pruning findings for %s", deleted_resource_ids, user_id)

        # Scoped to the owning user: an earlier version scanned the 100 most
        # recent scans across every tenant, letting one caller strip findings
        # out of other users' scan history.
        recent_logs = (
            db.query(InfrastructureLog)
            .filter(InfrastructureLog.user_id == user_id)
            .order_by(desc(InfrastructureLog.timestamp))
            .limit(50)
            .all()
        )

        deleted = set(deleted_resource_ids)
        updated_count = 0
        for log in recent_logs:
            original_findings = log.findings or []
            new_findings = [f for f in original_findings if f.get("id") not in deleted]
            if len(new_findings) != len(original_findings):
                log.findings = new_findings
                log.findings_count = len(new_findings)
                updated_count += 1

        if updated_count:
            db.commit()
            logger.info("Updated %s infrastructure logs from AWS events", updated_count)

        return {"status": "success", "updated_logs": updated_count}

    except HTTPException:
        raise
    except Exception:
        logger.exception("Error processing AWS webhook")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not process the webhook event.")


# ---------------------------------------------------------------------------
# AWS Cross-Account Role Onboarding
# ---------------------------------------------------------------------------


@app.get("/api/aws/onboarding")
def get_aws_onboarding(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return the user's server-generated ExternalId, CloudFormation template, onboarding readiness flag, Quick-Create URL, and saved IAM connections.

    Sets ``onboarding_configured`` to ``True`` only when ``TUFF_CFN_TEMPLATE_URL`` is set
    and ``TUFF_AWS_ACCOUNT_ID`` is a valid non-placeholder 12-digit ID; otherwise leaves
    ``quick_create_url`` (and placeholder/invalid ``tuff_aws_account_id``) as ``""``.
    """
    uid = current_user["uid"]
    tuff_account_id = os.getenv("TUFF_AWS_ACCOUNT_ID", "").strip() or TUFF_AWS_ACCOUNT_ID

    try:
        # Concurrent onboarding requests must return the same ExternalId.
        _ensure_user(db, uid)
        _lock_subscription(db, uid)
        connections = (
            db.query(AwsConnection)
            .filter(AwsConnection.user_id == uid)
            .order_by(AwsConnection.is_default.desc(), AwsConnection.created_at.desc())
            .all()
        )
        placeholder = next((c for c in connections if not c.role_arn), None)
        if placeholder is None:
            has_configured = any(bool(c.role_arn) for c in connections)
            placeholder = AwsConnection(
                user_id=uid,
                external_id=secrets.token_urlsafe(24),
                role_arn=None,
                region="us-east-1",
                is_default=not has_configured,
            )
            db.add(placeholder)
            db.commit()
            db.refresh(placeholder)

        external_id = placeholder.external_id
        if _is_placeholder_aws_account_id(tuff_account_id):
            tuff_account_id = ""
        template = _build_cloudformation_template(external_id, tuff_account_id) if tuff_account_id else ""
        template_url = os.getenv("TUFF_CFN_TEMPLATE_URL", "").strip()
        quick_create_url = ""
        if tuff_account_id and template_url.startswith("https://"):
            quick_create_url = (
                "https://console.aws.amazon.com/cloudformation/home?#/stacks/quickcreate?"
                + urlencode({
                    "stackName": "TuffReadOnlyAuditRole",
                    "param_TuffAwsAccountId": tuff_account_id,
                    "param_ExternalId": external_id,
                    "templateURL": template_url,
                })
            )

        configured = [_serialize_aws_connection(c) for c in connections if c.role_arn]
        return JSONResponse(content={
            "external_id": external_id,
            "tuff_aws_account_id": tuff_account_id,
            "cloudformation_template": template,
            "quick_create_url": quick_create_url,
            "onboarding_configured": bool(quick_create_url),
            "connections": configured,
        })
    except Exception as exc:
        logger.exception("Failed to prepare AWS onboarding for %s", uid)
        _safe_rollback(db)
        if _is_db_unavailable_error(exc):
            raise HTTPException(
                status_code=503,
                detail="We couldn't reach our database right now. Please try again in a moment.",
            )
        raise HTTPException(status_code=500, detail="Could not load AWS setup details right now. Please try again.")


@app.post("/api/aws/connection")
def save_aws_connection(
    request: AwsConnectionRequest,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Save (and optionally STS-verify) a cross-account IAM Role ARN as the user's default AWS connection."""
    uid = current_user["uid"]
    role_arn = (request.role_arn or "").strip()
    if not _ROLE_ARN_PATTERN.match(role_arn):
        raise HTTPException(
            status_code=400,
            detail="Invalid IAM Role ARN. Expected arn:aws:iam::<12-digit-account-id>:role/<role-name>.",
        )

    alias = request.account_alias.strip() if request.account_alias else None
    _ensure_user(db, uid)
    user_record = _lock_subscription(db, uid)

    try:
        conn = (
            db.query(AwsConnection)
            .filter(AwsConnection.user_id == uid, AwsConnection.role_arn == role_arn)
            .first()
        )
        if conn is None:
            tier = (user_record.effective_tier or "free").strip().lower()
            limit = _entitlements_for(tier)["max_aws_accounts"]
            if _count_connected_aws_accounts(db, uid) >= limit:
                raise HTTPException(
                    status_code=402,
                    detail={
                        "code": "TUFF_ACCOUNT_LIMIT_REACHED",
                        "message": (
                            f"Your {tier} plan allows up to {limit} connected AWS account(s). "
                            "Upgrade to connect more accounts."
                        ),
                    },
                )
            conn = (
                db.query(AwsConnection)
                .filter(AwsConnection.user_id == uid, AwsConnection.role_arn.is_(None))
                .order_by(AwsConnection.created_at.desc())
                .first()
            )
        is_new = conn is None
        if is_new:
            conn = AwsConnection(
                user_id=uid,
                external_id=secrets.token_urlsafe(24),
                role_arn=role_arn,
                region=request.region,
                account_alias=alias,
                is_default=True,
            )
        else:
            conn.role_arn = role_arn
            conn.region = request.region
            if alias is not None:
                conn.account_alias = alias
            conn.is_default = True
            conn.updated_at = utcnow()

        if request.verify:
            try:
                engine = AWSEngine(
                    region="us-east-1" if request.region == "all" else request.region,
                    role_arn=role_arn,
                    external_id=conn.external_id,
                )
                engine.client("sts").get_caller_identity()
            except (NoCredentialsError, PartialCredentialsError) as exc:
                _safe_rollback(db)
                raise HTTPException(503, "The Tuff backend needs an AWS identity to assume this role.") from exc
            except Exception as exc:
                logger.warning("Failed to verify IAM role assumption for %s: %s", uid, _redact_secrets_in_text(str(exc)))
                _safe_rollback(db)
                raise HTTPException(
                    status_code=400,
                    detail=_humanize_aws_error(exc, action="verify"),
                )

        if is_new:
            db.add(conn)
            db.flush()

        db.query(AwsConnection).filter(
            AwsConnection.user_id == uid,
            AwsConnection.id != conn.id,
        ).update({"is_default": False}, synchronize_session=False)

        db.commit()
        db.refresh(conn)
        return JSONResponse(content={
            "status": "success",
            "connection": _serialize_aws_connection(conn),
        })
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to save AWS connection for %s", uid)
        _safe_rollback(db)
        if _is_db_unavailable_error(exc):
            raise HTTPException(
                status_code=503,
                detail="We couldn't reach our database right now. Please try again in a moment.",
            )
        raise HTTPException(status_code=500, detail="Could not save your AWS connection right now. Please try again.")


@app.delete("/api/aws/connection/{connection_id}")
def delete_aws_connection(
    connection_id: int,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Delete a saved AWS IAM connection owned by the caller and promote a fallback default if needed."""
    uid = current_user["uid"]
    try:
        conn = (
            db.query(AwsConnection)
            .filter(AwsConnection.id == connection_id, AwsConnection.user_id == uid)
            .first()
        )
        if conn is None:
            raise HTTPException(status_code=404, detail="AWS connection not found.")

        was_default = bool(conn.is_default)
        db.delete(conn)
        db.flush()

        if was_default:
            replacement = (
                db.query(AwsConnection)
                .filter(
                    AwsConnection.user_id == uid,
                    AwsConnection.role_arn.isnot(None),
                    AwsConnection.role_arn != "",
                )
                .order_by(AwsConnection.updated_at.desc())
                .first()
            )
            if replacement is not None:
                replacement.is_default = True

        db.commit()
        return JSONResponse(content={"status": "success", "message": "AWS connection deleted."})
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to delete AWS connection %s", connection_id)
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not delete AWS connection.")


@app.post("/api/aws/connection/{connection_id}/default")
def set_default_aws_connection(
    connection_id: int,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Promote an existing configured AWS connection owned by the caller to be the default."""
    uid = current_user["uid"]
    try:
        conn = (
            db.query(AwsConnection)
            .filter(AwsConnection.id == connection_id, AwsConnection.user_id == uid)
            .first()
        )
        if conn is None:
            raise HTTPException(status_code=404, detail="AWS connection not found.")
        if not (conn.role_arn or "").strip():
            raise HTTPException(status_code=400, detail="AWS connection does not have a Role ARN configured.")

        db.query(AwsConnection).filter(
            AwsConnection.user_id == uid,
            AwsConnection.id != conn.id,
        ).update({"is_default": False}, synchronize_session=False)
        conn.is_default = True
        conn.updated_at = utcnow()
        db.commit()
        db.refresh(conn)
        return JSONResponse(content={
            "status": "ok",
            "connection": _serialize_aws_connection(conn),
        })
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to set default AWS connection %s", connection_id)
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not set default AWS connection.")


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def _scan_region(creds: dict, region: str) -> list:
    engine = _build_aws_engine(creds, region)
    return engine.execute_full_scan(include_global=False)


def _scan_global_resources(creds: dict) -> list:
    """Account-scoped checks that must run once per analyze, not per region.

    S3 listing is global; tying it to us-east-1 previously meant a Mumbai-only
    (or any non-us-east-1) scan silently skipped every bucket.
    """
    engine = _build_aws_engine(creds, "us-east-1")
    try:
        return engine.scan_public_s3()
    except Exception as e:
        logger.warning("Global S3 scan failed: %s", e)
        return []


def _list_enabled_regions(creds: dict) -> list:
    """Regions to scan for region=all.

    Prefer ``ec2:DescribeRegions`` so we only hit regions the account has
    opted into. If that permission is missing (common on tightly scoped IAM
    users), fall back to botocore's built-in commercial region list — individual
    region scans already tolerate AccessDenied / opt-in errors.
    """
    from botocore.exceptions import BotoCoreError, ClientError

    engine = _build_aws_engine(creds, "us-east-1")

    try:
        ec2_client = engine.client("ec2")
        regions = sorted(r["RegionName"] for r in ec2_client.describe_regions()["Regions"])
        if regions:
            return regions
    except (ClientError, BotoCoreError) as e:
        if _is_fatal_aws_auth_error(e):
            raise
        code = ""
        if isinstance(e, ClientError):
            code = e.response.get("Error", {}).get("Code", "")
        logger.warning(
            "ec2:DescribeRegions unavailable (%s); falling back to botocore region list",
            code or type(e).__name__,
        )

    fallback = sorted(engine.session.get_available_regions("ec2") or [])
    if not fallback:
        # Last resort hard-coded commercial set if botocore data is missing.
        fallback = [
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "eu-west-1", "eu-west-2", "eu-central-1",
            "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
            "ca-central-1", "sa-east-1",
        ]
    return fallback


@app.post("/api/analyze")
def analyze_infrastructure(
    request: ScanRequest,
    current_user: dict = Depends(rate_limit(6, 300, "analyze")),
    db: Session = Depends(get_db),
):
    scan_id = str(uuid.uuid4())
    user_id = current_user["uid"]

    if request.use_ai and not ai_configured():
        raise HTTPException(status_code=503, detail="AI analysis is not configured on this deployment.")

    creds = _resolve_aws_credentials(db, user_id, request)

    user_record = _ensure_user(db, user_id)
    user_tier = (user_record.effective_tier or "free").lower().strip()
    if request.use_ai:
        _ai_budget(user_record, utcnow().strftime("%Y-%m"))

    logger.info(
        "Starting cloud audit region=%s scan=%s tier=%s use_ai=%s",
        request.region, scan_id, user_tier, request.use_ai,
    )

    try:
        if request.region == "all":
            regions = _list_enabled_regions(creds)
            logger.info("All-regions scan will cover %s region(s)", len(regions))
        else:
            regions = [request.region]

        raw_findings = []
        failed_regions = []
        first_region_error: Optional[Exception] = None
        # Regions are scanned concurrently; sequentially walking ~17 regions
        # regularly exceeded the request timeout.
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(MAX_PARALLEL_REGIONS, len(regions))
        ) as executor:
            future_map = {
                executor.submit(_scan_region, creds, reg): reg for reg in regions
            }
            for future in concurrent.futures.as_completed(future_map):
                reg = future_map[future]
                try:
                    raw_findings.extend(future.result())
                except Exception as e:
                    logger.warning("Failed to scan region %s: %s", reg, _redact_secrets_in_text(str(e)))
                    if first_region_error is None:
                        first_region_error = e
                    failed_regions.append(reg)

        # Always run account-global scanners once, regardless of which region
        # the user selected (including ap-south-1 / Mumbai-only scans).
        global_findings = _scan_global_resources(creds)
        if global_findings:
            logger.info("Global scanners added %s finding(s)", len(global_findings))
            raw_findings.extend(global_findings)

        if failed_regions and len(failed_regions) == len(regions) and not raw_findings:
            friendly = (
                _humanize_aws_error(first_region_error, action="scan")
                if first_region_error is not None
                else "We couldn't read any of the selected AWS regions. Double-check your connection and permissions."
            )
            raise HTTPException(
                status_code=400,
                detail=friendly,
            )

        raw_findings = raw_findings[:MAX_FINDINGS_PER_SCAN]
        affordable = MAX_FINDINGS_PER_SCAN
        if request.use_ai:
            user_record = _lock_subscription(db, user_id)
            month = utcnow().strftime("%Y-%m")
            affordable = _ai_budget(user_record, month)
        analyzable = raw_findings[:affordable]
        deferred = raw_findings[affordable:]

        logger.info(
            "Scan %s produced %s findings; analysing %s under '%s' quota (use_ai=%s)",
            scan_id, len(raw_findings), len(analyzable), user_tier, request.use_ai,
        )

        def process_finding(finding):
            # No database access here: this runs on a worker thread and the
            # request's SQLAlchemy session is not thread-safe.
            try:
                if request.use_ai:
                    analysis, cost = explain_finding(finding)
                else:
                    analysis, cost = deterministic_explain_finding(finding)
                return finding, analysis, cost, None
            except RuntimeError as e:
                return finding, None, 0, str(e)

        results = []
        if analyzable:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(MAX_PARALLEL_AI_CALLS, len(analyzable))
            ) as executor:
                results = list(executor.map(process_finding, analyzable))

        quota_error = next(
            (
                err
                for _, _, _, err in results
                if err
                and any(
                    marker in err
                    for marker in ("ERROR_QUOTA_EXCEEDED", "ERROR_SESSION_LIMIT_EXCEEDED")
                )
            ),
            None,
        )
        if request.use_ai and quota_error and not any(analysis for _, analysis, _, _ in results):
            # Provider rate limit — not a Tuff Pro upsell.
            _log_scan_failure(db, scan_id, user_id, request.region, quota_error)
            if "ERROR_INSUFFICIENT_FUNDS" in quota_error:
                raise HTTPException(status_code=503, detail="The AI provider is temporarily unavailable. Please try again later.")
            raise HTTPException(status_code=503, detail="The AI provider is currently overloaded. Please try again later.")

        ai_evaluated_queue = []
        minimal_findings = []
        credits_used = 0
        degraded = 0

        for finding, analysis, cost, error in results:
            credits_used += cost
            if analysis is None:
                degraded += 1
                analysis = {
                    "explanation": "Automated analysis is temporarily unavailable for this resource.",
                    "business_impact": "Review this resource manually before acting.",
                    "recommended_action": finding.get("recommendation", "Investigate resource configuration."),
                    "priority": finding.get("severity", "medium"),
                    "estimated_savings": finding.get("estimated_monthly_cost", 0),
                }
            ai_evaluated_queue.append(_build_finding_payload(finding, analysis, request.region))
            minimal_findings.append(_build_minimal_finding(finding, analysis))

        for finding in deferred:
            analysis, _ = deterministic_explain_finding(finding)
            payload = _build_finding_payload(finding, analysis, request.region)
            payload["requires_upgrade"] = True
            ai_evaluated_queue.append(payload)
            minimal_findings.append(_build_minimal_finding(finding, analysis))

        if request.use_ai:
            if user_record.ai_month != month:
                user_record.ai_month = month
                user_record.ai_used = 0
            user_record.ai_used = (user_record.ai_used or 0) + len(results) - degraded
            user_record.credits = max(0, user_record.credits - credits_used)

        db.add(InfrastructureLog(
            scan_id=scan_id,
            user_id=user_id,
            role_arn=creds["role_arn"] or None,
            region=request.region,
            findings=minimal_findings,
            findings_count=len(minimal_findings),
            status="completed" if not failed_regions else "partial",
            error_message=f"Could not scan: {', '.join(failed_regions)}" if failed_regions else None,
        ))
        db.commit()
        db.refresh(user_record)
        return JSONResponse(content={
            "status": "success",
            "data": ai_evaluated_queue,
            "scan_id": scan_id,
            "timestamp": format_datetime(utcnow()),
            "findings_count": len(ai_evaluated_queue),
            "tier_applied": user_tier,
            "use_ai": request.use_ai,
            "credits_remaining": user_record.credits,
            "deferred_count": len(deferred),
            "degraded_count": degraded,
            "failed_regions": failed_regions,
        })

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Core infrastructure analysis failed for scan %s", scan_id)
        _log_scan_failure(db, scan_id, user_id, request.region, str(e))
        if _is_fatal_aws_auth_error(e):
            raise HTTPException(
                status_code=400,
                detail=_humanize_aws_error(e, action="scan"),
            )
        raise HTTPException(
            status_code=500,
            detail="We couldn't finish scanning your AWS account right now. Please try again in a moment.",
        )


def _build_finding_payload(finding: dict, analysis: dict, requested_region: str) -> dict:
    metrics = finding.get("metrics", {}) or {}
    # Prefer explicit finding flag; fall back to metrics for older scanners.
    actionable = finding.get("actionable")
    if actionable is None:
        actionable = metrics.get("actionable", True)
    artifacts = generate_remediation_artifacts(finding)
    return {
        "uid": finding_uid(finding["resource_id"], finding["issue"]),
        "id": finding["resource_id"],
        "type": f"{finding['issue']} ({finding['resource_type']})",
        "inst": metrics.get("instance_type", finding["resource_type"]),
        "cpu": f"{metrics.get('cpu_avg', 0)}%",
        "region": finding.get("region", requested_region),
        "cur": f"${finding.get('estimated_monthly_cost', 0)}/mo",
        "save": f"${analysis.get('estimated_savings', 0)}/mo",
        "severity": finding.get("severity", "medium"),
        "metrics": metrics,
        "explanation": analysis.get("explanation"),
        "business_impact": analysis.get("business_impact"),
        "recommended_action": analysis.get("recommended_action"),
        "priority": analysis.get("priority", "medium"),
        "actionable": bool(actionable),
        "blocking_dependencies": metrics.get("blocking_dependencies") or [],
        "remediation_mode": metrics.get("remediation_mode"),
        "cli_command": artifacts.get("cli_command"),
        "terraform_diff": artifacts.get("terraform_diff"),
        "reversible": bool(artifacts.get("reversible", True)),
    }


def _build_minimal_finding(finding: dict, analysis: dict) -> dict:
    artifacts = generate_remediation_artifacts(finding)
    return {
        "id": finding["resource_id"],
        "uid": finding_uid(finding["resource_id"], finding["issue"]),
        "res_type": finding["resource_type"],
        "issue": finding["issue"],
        "severity": finding.get("severity") or "medium",
        "region": finding.get("region", ""),
        "cost": finding.get("estimated_monthly_cost", 0),
        "save": analysis.get("estimated_savings", 0),
        "cli_command": artifacts.get("cli_command"),
        "terraform_diff": artifacts.get("terraform_diff"),
        "reversible": bool(artifacts.get("reversible", True)),
    }


# ---------------------------------------------------------------------------
# Remediation
# ---------------------------------------------------------------------------


_ACTION_TO_RESOURCE_META = {
    "stop_instance": ("EC2", "Idle Instance"),
    "delete_instance": ("EC2", "Stopped Instance"),
    "scale_instance": ("EC2", "Scaling Candidate"),
    "delete_volume": ("EBS_Volume", "Unattached Volume"),
    "delete_vpc": ("VPC", "Unused VPC"),
    "stop_rds": ("RDS", "Idle Database Instance"),
    "delete_rds": ("RDS", "Idle Database Instance"),
    "secure_s3": ("S3_Bucket", "Public Access Block Disabled"),
    "revoke_sg_ingress": ("Security_Group", "Overly Permissive Ingress Rule"),
    "set_log_retention": ("cloudwatch_log_group", "Unbounded Log Retention"),
    "release_eip": ("elastic_ip", "Unattached Elastic IP"),
    "delete_nat_gateway": ("nat_gateway", "Idle NAT Gateway"),
}


def _finding_for_execute_request(request: ExecuteRequest) -> dict:
    res_type, issue = _ACTION_TO_RESOURCE_META.get(
        request.action_type, ("AWS_Resource", request.action_type)
    )
    metrics = {}
    if request.action_type == "scale_instance":
        metrics["suggested_type"] = request.target_type or "t3.micro"
    return {
        "resource_id": request.resource_id,
        "resource_type": res_type,
        "issue": issue,
        "region": request.region,
        "metrics": metrics,
    }


@app.post("/api/execute")
def execute_remediation(
    request: ExecuteRequest,
    current_user: dict = Depends(rate_limit(30, 300, "execute")),
    db: Session = Depends(get_db),
):
    user_id = current_user["uid"]
    creds = _resolve_aws_credentials(db, user_id, request)
    artifacts = generate_remediation_artifacts(_finding_for_execute_request(request))

    if request.action_type in DESTRUCTIVE_ACTIONS:
        logger.warning(
            "Destructive action requested: user=%s action=%s resource=%s region=%s dry_run=%s",
            user_id, request.action_type, request.resource_id, request.region, request.dry_run,
        )
        if not request.dry_run and not _is_live_destructive_allowed():
            raise HTTPException(
                status_code=403,
                detail={
                    "message": (
                        "Live destructive remediation is disabled by default. "
                        "Apply the deterministic CLI/Terraform fix instead."
                    ),
                    "artifacts": artifacts,
                },
            )

    try:
        logger.info(
            "Execution command %s for %s (user %s dry_run=%s)",
            request.action_type, request.resource_id, user_id, request.dry_run,
        )
        aws_engine = _build_aws_engine(creds, request.region)
        resource_id = request.resource_id

        if request.dry_run:
            if request.action_type in {"stop_instance", "scale_instance"}:
                aws_engine.assert_instance_stoppable(resource_id)
            elif request.action_type == "delete_instance":
                aws_engine.assert_instance_terminable(resource_id)
            elif request.action_type == "delete_volume":
                aws_engine.assert_volume_deletable(resource_id)
            elif request.action_type == "stop_rds":
                aws_engine.assert_rds_stoppable(resource_id)

            return JSONResponse(content={
                "status": "dry_run",
                "dry_run": True,
                "action_type": request.action_type,
                "resource_id": resource_id,
                "message": (
                    f"Dry-run pre-flight passed for {request.action_type} on {resource_id}. "
                    "No AWS resources were mutated."
                ),
                "artifacts": artifacts,
                "timestamp": format_datetime(utcnow()),
            })

        if request.action_type == "stop_instance":
            aws_engine.assert_instance_stoppable(resource_id)
            aws_engine.client("ec2").stop_instances(InstanceIds=[resource_id])
            msg = f"Stopped idle EC2 instance {resource_id}."

        elif request.action_type == "delete_instance":
            aws_engine.assert_instance_terminable(resource_id)
            aws_engine.client("ec2").terminate_instances(InstanceIds=[resource_id])
            msg = f"Terminated EC2 instance {resource_id}."

        elif request.action_type == "delete_volume":
            aws_engine.assert_volume_deletable(resource_id)
            snapshot_id = aws_engine.snapshot_volume_before_delete(resource_id)
            aws_engine.client("ec2").delete_volume(VolumeId=resource_id)
            msg = (
                f"Created safety snapshot {snapshot_id} and deleted "
                f"unattached EBS volume {resource_id}."
            )

        elif request.action_type == "delete_vpc":
            msg = aws_engine.delete_vpc_safely(resource_id)

        elif request.action_type == "stop_rds":
            aws_engine.assert_rds_stoppable(resource_id)
            aws_engine.client("rds").stop_db_instance(DBInstanceIdentifier=resource_id)
            msg = f"Stopped idle RDS instance {resource_id}. Storage is still billed while stopped."

        elif request.action_type == "delete_rds":
            # A final snapshot is taken unconditionally. The previous
            # SkipFinalSnapshot=True destroyed the only copy of the data.
            pages = aws_engine.client("rds").describe_db_instances(DBInstanceIdentifier=resource_id)
            databases = pages.get("DBInstances") or []
            if databases and databases[0].get("DeletionProtection"):
                raise RuntimeError(
                    f"RDS {resource_id} has deletion protection enabled. "
                    "Disable it in AWS, then retry."
                )
            snapshot_id = f"tuff-final-{resource_id[:30]}-{utcnow().strftime('%Y%m%d%H%M%S')}"
            aws_engine.client("rds").delete_db_instance(
                DBInstanceIdentifier=resource_id,
                SkipFinalSnapshot=False,
                FinalDBSnapshotIdentifier=snapshot_id,
            )
            msg = f"Deleted RDS instance {resource_id} after taking final snapshot {snapshot_id}."

        elif request.action_type == "secure_s3":
            aws_engine.client("s3").put_public_access_block(
                Bucket=resource_id,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
            msg = f"Enabled Public Access Block on S3 bucket {resource_id}."

        elif request.action_type == "revoke_sg_ingress":
            result = aws_engine.revoke_security_group_ingress(resource_id)
            msg = (
                result
                if isinstance(result, str) and result
                else f"Revoked overly permissive ingress rules on security group {resource_id}."
            )

        elif request.action_type == "scale_instance":
            aws_engine.assert_instance_stoppable(resource_id)
            ec2 = aws_engine.client("ec2")
            # `target_type` is Optional and defaults to None, so falling back
            # with `or` is required; getattr's default never applied because
            # the attribute exists.
            target_type = request.target_type or "t3.micro"
            logger.info("Stopping %s for rightsizing to %s", resource_id, target_type)
            ec2.stop_instances(InstanceIds=[resource_id])
            ec2.get_waiter("instance_stopped").wait(
                InstanceIds=[resource_id],
                WaiterConfig={"Delay": 15, "MaxAttempts": 40},
            )
            ec2.modify_instance_attribute(
                InstanceId=resource_id, InstanceType={"Value": target_type}
            )
            ec2.start_instances(InstanceIds=[resource_id])
            msg = f"Resized instance {resource_id} to {target_type} and restarted it."

        elif request.action_type == "set_log_retention":
            msg = aws_engine.set_log_group_retention(resource_id)

        elif request.action_type == "release_eip":
            msg = aws_engine.release_elastic_ip(resource_id)

        elif request.action_type == "delete_nat_gateway":
            msg = aws_engine.delete_nat_gateway(resource_id)

        else:  # pragma: no cover - the request model already rejects these
            raise HTTPException(status_code=400, detail="Unsupported action.")

        logger.info("Execution successful: %s", msg)

        exec_log = ExecutionLog(
            user_id=user_id,
            resource_id=resource_id,
            action_type=request.action_type,
            result={"status": "success", "message": msg, "timestamp": format_datetime(utcnow())},
            execution_status="success",
        )
        db.add(exec_log)
        db.commit()

        return JSONResponse(content={
            "status": "success",
            "message": msg,
            "artifacts": artifacts,
            "timestamp": format_datetime(utcnow()),
            "execution_id": exec_log.id,
        })

    except HTTPException:
        # Validation problems must not be relabelled as pipeline crashes.
        raise
    except Exception as e:
        logger.exception("Execution failed on resource %s", request.resource_id)
        _safe_rollback(db)

        # Translate AWS refusals into safe, plain-English messages so internal
        # ARNs, account IDs, or encoded IAM diagnostics never leak to the UI.
        if isinstance(e, RuntimeError) and "deletion protection" in str(e).lower():
            user_message = (
                "This database has deletion protection turned on in AWS. "
                "Turn it off in your AWS console first, then try again."
            )
        else:
            user_message = _humanize_aws_error(e, action="execute")

        try:
            db.add(
                ExecutionLog(
                    user_id=user_id,
                    resource_id=request.resource_id,
                    action_type=request.action_type,
                    result={
                        "status": "failed",
                        "error": _redact_secrets_in_text(str(e))[:1000],
                        "timestamp": format_datetime(utcnow()),
                    },
                    execution_status="failed",
                )
            )
            db.commit()
        except Exception:
            logger.exception("Failed to persist execution failure")
            _safe_rollback(db)

        raise HTTPException(status_code=502, detail=user_message)


@app.post("/api/iam/least-privilege")
def generate_least_privilege_iam_policy(
    request: LeastPrivilegeRequest,
    current_user: dict = Depends(rate_limit(10, 300, "iam")),
    db: Session = Depends(get_db),
):
    """Synthesize a CloudTrail-derived least-privilege IAM policy and validate it with AWS Access Analyzer."""
    _require_feature(db, current_user["uid"], "cloudtrail_iam")
    creds = _resolve_aws_credentials(db, current_user["uid"], request)
    try:
        aws_engine = _build_aws_engine(creds, request.region)
        policy_result = aws_engine.generate_least_privilege_policy_from_cloudtrail(
            principal_name=request.principal_name.strip(),
            lookback_days=request.lookback_days,
        )
        return JSONResponse(content={"status": "success", **policy_result})
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Failed to generate least-privilege IAM policy")
        raise HTTPException(
            status_code=502,
            detail=_humanize_aws_error(exc, action="iam"),
        )


# ---------------------------------------------------------------------------
# Logs
# ---------------------------------------------------------------------------


@app.get("/api/logs/infrastructure")
def get_infrastructure_logs(
    limit: int = Query(50, ge=1, le=200),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        logs = (
            db.query(InfrastructureLog)
            .filter(InfrastructureLog.user_id == current_user["uid"])
            .order_by(InfrastructureLog.timestamp.desc())
            .limit(limit)
            .all()
        )
        return JSONResponse(content={
            "status": "success",
            "logs": [
                {
                    "scan_id": log.scan_id,
                    "region": log.region,
                    "findings_count": log.findings_count,
                    "status": log.status,
                    "timestamp": format_datetime(log.timestamp),
                    "error": log.error_message,
                }
                for log in logs
            ],
        })
    except Exception:
        logger.exception("Failed to retrieve infrastructure logs")
        raise HTTPException(status_code=500, detail="Could not load scan history.")


@app.get("/api/logs/infrastructure/{scan_id}")
def get_scan_details(
    scan_id: str,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        log = (
            db.query(InfrastructureLog)
            .filter(
                InfrastructureLog.scan_id == scan_id,
                InfrastructureLog.user_id == current_user["uid"],
            )
            .first()
        )
        if not log:
            raise HTTPException(status_code=404, detail="Scan not found.")

        return JSONResponse(content={
            "status": "success",
            "scan": {
                "scan_id": log.scan_id,
                "region": log.region,
                "findings_count": log.findings_count,
                "findings": log.findings,
                "status": log.status,
                "timestamp": format_datetime(log.timestamp),
            },
        })
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to retrieve scan details")
        raise HTTPException(status_code=500, detail="Could not load that scan.")


def _finding_drift_key(finding: dict) -> tuple:
    """Return a stable ``(resource_id, resource_type)`` tuple for scan-over-scan matching."""
    return (
        finding.get("id") or finding.get("resource_id"),
        finding.get("type") or finding.get("res_type") or finding.get("resource_type"),
    )


def _is_security_drift_finding(finding: dict) -> bool:
    """Return True if the finding represents S3, Security Group, or IAM security drift."""
    rtype = str(
        finding.get("type")
        or finding.get("res_type")
        or finding.get("resource_type")
        or ""
    ).lower()
    rtype_spaced = rtype.replace("_", " ")
    return (
        "s3" in rtype_spaced
        or "security group" in rtype_spaced
        or "securitygroup" in rtype_spaced
        or "iam" in rtype_spaced
    )


def _finding_monthly_waste(finding: dict) -> float:
    """Extract estimated monthly USD waste from a finding dict, defaulting to ``0.0``."""
    for key in ("save", "estimated_savings", "estimated_monthly_cost", "cost"):
        if finding.get(key) is not None:
            parsed = _parse_metric(finding.get(key))
            if parsed is not None:
                return parsed
    return 0.0


def _active_connection(db: Session, uid: str):
    return (
        db.query(AwsConnection)
        .filter_by(user_id=uid, is_default=True)
        .filter(AwsConnection.role_arn.isnot(None), AwsConnection.role_arn != "")
        .order_by(AwsConnection.updated_at.desc())
        .first()
    )


def _workspace_scans(db: Session, uid: str, connection):
    return (
        db.query(InfrastructureLog)
        .filter(
            InfrastructureLog.user_id == uid,
            InfrastructureLog.role_arn == (connection.role_arn if connection else None),
            InfrastructureLog.status.in_(["completed", "partial"]),
        )
        .order_by(InfrastructureLog.timestamp.desc(), InfrastructureLog.id.desc())
    )


def _compute_scan_drift(logs: list[InfrastructureLog]) -> dict:
    if not logs:
        return {
            "has_comparison": False,
            "latest_scan_id": None,
            "previous_scan_id": None,
            "latest_timestamp": None,
            "previous_timestamp": None,
            "new_findings_count": 0,
            "resolved_findings_count": 0,
            "new_security_drift_count": 0,
            "latest_monthly_waste": 0.0,
            "previous_monthly_waste": 0.0,
            "waste_delta": 0.0,
            "new_findings": [],
            "resolved_findings": [],
        }

    latest_log = logs[0]
    latest_findings = [f for f in (latest_log.findings or []) if isinstance(f, dict)]
    latest_monthly_waste = round(sum(_finding_monthly_waste(f) for f in latest_findings), 2)

    if len(logs) < 2:
        return {
            "has_comparison": False,
            "latest_scan_id": latest_log.scan_id,
            "previous_scan_id": None,
            "latest_timestamp": format_datetime(latest_log.timestamp),
            "previous_timestamp": None,
            "new_findings_count": 0,
            "resolved_findings_count": 0,
            "new_security_drift_count": 0,
            "latest_monthly_waste": latest_monthly_waste,
            "previous_monthly_waste": 0.0,
            "waste_delta": 0.0,
            "new_findings": [],
            "resolved_findings": [],
        }

    previous_log = logs[1]
    prev_findings = [f for f in (previous_log.findings or []) if isinstance(f, dict)]
    previous_monthly_waste = round(sum(_finding_monthly_waste(f) for f in prev_findings), 2)

    prev_keys = {_finding_drift_key(f) for f in prev_findings}
    latest_keys = {_finding_drift_key(f) for f in latest_findings}

    new_findings = [f for f in latest_findings if _finding_drift_key(f) not in prev_keys]
    resolved_findings = [f for f in prev_findings if _finding_drift_key(f) not in latest_keys]
    new_security_drifts = [f for f in new_findings if _is_security_drift_finding(f)]
    waste_delta = round(latest_monthly_waste - previous_monthly_waste, 2)

    return {
        "has_comparison": True,
        "latest_scan_id": latest_log.scan_id,
        "previous_scan_id": previous_log.scan_id,
        "latest_timestamp": format_datetime(latest_log.timestamp),
        "previous_timestamp": format_datetime(previous_log.timestamp),
        "new_findings_count": len(new_findings),
        "resolved_findings_count": len(resolved_findings),
        "new_security_drift_count": len(new_security_drifts),
        "latest_monthly_waste": latest_monthly_waste,
        "previous_monthly_waste": previous_monthly_waste,
        "waste_delta": waste_delta,
        "new_findings": new_findings[:20],
        "resolved_findings": resolved_findings[:20],
    }


@app.get("/api/scans/drift")
def get_scan_drift(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Compare the caller's two most recent completed/partial scans for drift and waste delta."""
    try:
        uid = current_user["uid"]
        logs = _workspace_scans(db, uid, _active_connection(db, uid)).limit(2).all()
        drift = _compute_scan_drift(logs)
        return JSONResponse(content={"status": "success", **drift})
    except Exception:
        logger.exception("Failed to compute scan drift for %s", current_user["uid"])
        raise HTTPException(status_code=500, detail="Could not compute scan drift.")


@app.get("/api/logs/execution")
def get_execution_logs(
    limit: int = Query(50, ge=1, le=200),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        logs = (
            db.query(ExecutionLog)
            .filter(ExecutionLog.user_id == current_user["uid"])
            .order_by(ExecutionLog.timestamp.desc())
            .limit(limit)
            .all()
        )
        return JSONResponse(content={
            "status": "success",
            "logs": [
                {
                    "id": log.id,
                    "resource_id": log.resource_id,
                    "action_type": log.action_type,
                    "status": log.execution_status,
                    "result": log.result,
                    "timestamp": format_datetime(log.timestamp),
                }
                for log in logs
            ],
        })
    except Exception:
        logger.exception("Failed to retrieve execution logs")
        raise HTTPException(status_code=500, detail="Could not load execution history.")


# ---------------------------------------------------------------------------
# IAM policy
# ---------------------------------------------------------------------------


@app.post("/api/generate-iam-policy")
def generate_iam_policy(current_user: dict = Depends(get_current_user)):
    logger.info("Serving IAM policy to %s", current_user["uid"])
    static_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TUFFReadOnlyAccess",
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceAttribute",
                    "ec2:DescribeRegions",
                    "ec2:DescribeVolumes",
                    "ec2:DescribeVpcs",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:DescribeNatGateways",
                    "ec2:DescribeInternetGateways",
                    "ec2:DescribeEgressOnlyInternetGateways",
                    "ec2:DescribeRouteTables",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeNetworkAcls",
                    "ec2:DescribeVpcEndpoints",
                    "ec2:DescribeVpcPeeringConnections",
                    "ec2:DescribeVpnGateways",
                    "rds:DescribeDBInstances",
                    "s3:ListAllMyBuckets",
                    "s3:GetBucketPublicAccessBlock",
                    "s3:GetBucketLocation",
                    "cloudwatch:GetMetricStatistics",
                    "cloudwatch:ListMetrics",
                    "autoscaling:DescribeAutoScalingGroups",
                    "autoscaling:DescribeAutoScalingInstances"
                ],
                "Resource": "*"
            },
            {
                "Sid": "TUFFRemediationAccess",
                "Effect": "Allow",
                "Action": [
                    "ec2:StopInstances",
                    "ec2:StartInstances",
                    "ec2:TerminateInstances",
                    "ec2:DeleteVolume",
                    "ec2:DeleteVpc",
                    "ec2:DeleteSubnet",
                    "ec2:DeleteInternetGateway",
                    "ec2:DetachInternetGateway",
                    "ec2:DeleteEgressOnlyInternetGateway",
                    "ec2:DeleteRouteTable",
                    "ec2:DisassociateRouteTable",
                    "ec2:DeleteSecurityGroup",
                    "ec2:DeleteNetworkAcl",
                    "ec2:ModifyInstanceAttribute",
                    "rds:StopDBInstance",
                    "rds:DeleteDBInstance",
                    "rds:CreateDBSnapshot",
                    "s3:PutBucketPublicAccessBlock"
                ],
                # Many EC2 mutate actions do not support resource-level ARNs;
                # listing instance/vpc ARNs makes the AWS console reject the
                # policy ("Invalid ARN" / "Policy validation failed").
                "Resource": "*"
            },
            {
                "Sid": "TUFFAutoScalingRemediationAccess",
                "Effect": "Allow",
                "Action": [
                    "autoscaling:SetDesiredCapacity",
                    "autoscaling:TerminateInstanceInAutoScalingGroup",
                    "autoscaling:UpdateAutoScalingGroup",
                    "autoscaling:SuspendProcesses",
                    "autoscaling:ResumeProcesses"
                ],
                "Resource": "*"
            },
            {
                "Sid": "TUFFEventBridgeAccess",
                "Effect": "Allow",
                "Action": [
                    "events:PutRule",
                    "events:PutTargets",
                    "sns:CreateTopic",
                    "sns:Subscribe"
                ],
                "Resource": "*"
            }
        ]
    }
    return JSONResponse(content={
        "status": "success",
        "policy": static_policy,
        "timestamp": format_datetime(utcnow()),
        "description": "IAM permissions required for TUFF scanning and remediation",
        "note": (
            "Scanning only needs the TUFFReadOnlyAccess statement. Remove the other "
            "statements if you never want Tuff to be able to change your infrastructure. "
            "Remediation statements use Resource '*' because many EC2 actions do not "
            "support resource-level ARNs and fail AWS IAM policy validation otherwise. "
            "Include ec2:DescribeRegions so All Regions can discover account-enabled "
            "regions; without it Tuff falls back to a built-in region list."
        ),
    })


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


@app.post("/api/alerts/config")
def create_alert_config(
    request: AlertConfigRequest,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user_id = current_user["uid"]
    try:
        active_count = (
            db.query(AlertConfig)
            .filter(AlertConfig.user_id == user_id, AlertConfig.active == True)  # noqa: E712
            .count()
        )
        if active_count >= 50:
            raise HTTPException(status_code=400, detail="You have reached the limit of 50 active alerts.")

        alert_config = AlertConfig(
            id=str(uuid.uuid4()),
            user_id=user_id,
            resource_type=request.resourceType,
            metric=request.metric,
            threshold=request.threshold,
            threshold_type=request.thresholdType,
            active=True,
        )
        db.add(alert_config)
        db.commit()
        db.refresh(alert_config)
        logger.info("Alert config created for %s: %s", user_id, alert_config.id)
        return JSONResponse(content={
            "status": "success",
            "alert": {
                "id": alert_config.id,
                "resourceType": alert_config.resource_type,
                "metric": alert_config.metric,
                "threshold": alert_config.threshold,
                "thresholdType": alert_config.threshold_type,
                "created_at": format_datetime(alert_config.created_at),
            },
        })
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to create alert config")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not save the alert.")


@app.get("/api/alerts/config")
def get_alert_configs(
    current_user: dict = Depends(get_current_user), db: Session = Depends(get_db)
):
    try:
        configs = (
            db.query(AlertConfig)
            .filter(AlertConfig.active == True, AlertConfig.user_id == current_user["uid"])  # noqa: E712
            .order_by(AlertConfig.created_at.desc())
            .all()
        )
        return JSONResponse(content={
            "status": "success",
            "configs": [
                {
                    "id": c.id,
                    "resourceType": c.resource_type,
                    "metric": c.metric,
                    "threshold": c.threshold,
                    "thresholdType": c.threshold_type,
                    "created_at": format_datetime(c.created_at),
                }
                for c in configs
            ],
        })
    except Exception:
        logger.exception("Failed to retrieve alert configs")
        raise HTTPException(status_code=500, detail="Could not load your alerts.")


@app.delete("/api/alerts/config/{config_id}")
def delete_alert_config(
    config_id: str,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        config = (
            db.query(AlertConfig)
            .filter(AlertConfig.id == config_id, AlertConfig.user_id == current_user["uid"])
            .first()
        )
        if not config:
            raise HTTPException(status_code=404, detail="Alert not found.")

        config.active = False
        db.commit()
        logger.info("Alert config deactivated: %s", config_id)
        return JSONResponse(content={"status": "success", "message": "Alert removed."})
    except HTTPException:
        # Without this the 404 above was caught below and reported as a 500.
        raise
    except Exception:
        logger.exception("Failed to delete alert config")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not remove the alert.")


@app.post("/api/alerts/evaluate")
def evaluate_alerts(
    request: AlertEvaluateRequest,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user_id = current_user["uid"]
    try:
        # Alert definitions are read from the database rather than accepted from
        # the request, so a caller cannot evaluate against thresholds or config
        # ids that do not belong to them.
        configs = (
            db.query(AlertConfig)
            .filter(AlertConfig.user_id == user_id, AlertConfig.active == True)  # noqa: E712
            .all()
        )
        if not configs:
            return JSONResponse(content={"status": "success", "alerts": []})

        dedupe_window_start = utcnow() - timedelta(hours=1)
        recent_keys = {
            (row.config_id, row.resource_id)
            for row in db.query(TriggeredAlert.config_id, TriggeredAlert.resource_id)
            .filter(
                TriggeredAlert.user_id == user_id,
                TriggeredAlert.timestamp >= dedupe_window_start,
            )
            .all()
        }

        triggered_alerts = []
        for config in configs:
            for finding in request.findings:
                if not isinstance(finding, dict):
                    continue

                resource_id = finding.get("id")
                finding_type = finding.get("type") or ""
                if not resource_id or config.resource_type not in finding_type:
                    continue

                metric_value = _parse_metric(finding.get(config.metric))
                if metric_value is None:
                    continue

                if config.threshold_type == "below":
                    triggered = metric_value < config.threshold
                else:
                    triggered = metric_value > config.threshold
                if not triggered:
                    continue

                key = (config.id, resource_id)
                if key in recent_keys:
                    # The dashboard re-evaluates whenever findings change; without
                    # this the history filled up with copies of the same alert.
                    continue
                recent_keys.add(key)

                record = TriggeredAlert(
                    user_id=user_id,
                    config_id=config.id,
                    resource_id=resource_id,
                    resource_type=finding_type,
                    metric=config.metric,
                    value=metric_value,
                    threshold=config.threshold,
                    condition=config.threshold_type,
                )
                db.add(record)
                triggered_alerts.append(record)

        db.commit()
        logger.info("Alert evaluation for %s: %s new alerts", user_id, len(triggered_alerts))
        return JSONResponse(content={
            "status": "success",
            "alerts": [
                {
                    "id": record.id,
                    "configId": record.config_id,
                    "resourceId": record.resource_id,
                    "resourceType": record.resource_type,
                    "metric": record.metric,
                    "value": record.value,
                    "threshold": record.threshold,
                    "condition": record.condition,
                    "timestamp": format_datetime(record.timestamp),
                }
                for record in triggered_alerts
            ],
        })
    except Exception:
        logger.exception("Failed to evaluate alerts")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not evaluate your alerts.")


@app.get("/api/alerts/triggered")
def get_triggered_alerts(
    limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        alerts = (
            db.query(TriggeredAlert)
            .filter(TriggeredAlert.user_id == current_user["uid"])
            .order_by(TriggeredAlert.timestamp.desc())
            .limit(limit)
            .all()
        )
        return JSONResponse(content={
            "status": "success",
            "alerts": [
                {
                    "id": alert.id,
                    "configId": alert.config_id,
                    "resourceId": alert.resource_id,
                    "resourceType": alert.resource_type,
                    "metric": alert.metric,
                    "value": alert.value,
                    "threshold": alert.threshold,
                    "condition": alert.condition,
                    "timestamp": format_datetime(alert.timestamp),
                }
                for alert in alerts
            ],
        })
    except Exception:
        logger.exception("Failed to retrieve triggered alerts")
        raise HTTPException(status_code=500, detail="Could not load alert history.")


# ---------------------------------------------------------------------------
# AI helpers & action log
# ---------------------------------------------------------------------------


@app.post("/api/humanize")
def humanize(
    request: HumanizeRequest, current_user: dict = Depends(rate_limit(30, 300, "humanize"))
):
    try:
        humanized_text = humanize_insight(
            request.explanation, request.business_impact, request.recommended_action
        )
        return JSONResponse(content={"status": "success", "humanized_text": humanized_text})
    except Exception:
        logger.exception("Failed to humanize insight")
        raise HTTPException(status_code=502, detail="Could not generate a plain-English summary.")


@app.post("/api/action-logs")
def save_action_log(
    request: ActionLogRequest,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    user_id = current_user["uid"]
    try:
        log_id = str(uuid.uuid4())
        db.add(
            ActionLog(
                id=log_id,
                user_id=user_id,
                resource_id=request.resource_id,
                action=request.action,
                resource_type=request.resource_type,
            )
        )
        db.commit()
        return JSONResponse(content={
            "status": "success",
            "log_id": log_id,
            "timestamp": format_datetime(utcnow()),
        })
    except Exception:
        logger.exception("Failed to save action log")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not record that action.")


@app.get("/api/action-logs")
def get_action_logs(
    limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        logs = (
            db.query(ActionLog)
            .filter(ActionLog.user_id == current_user["uid"])
            .order_by(ActionLog.timestamp.desc())
            .limit(limit)
            .all()
        )
        return JSONResponse(content={
            "status": "success",
            "logs": [
                {
                    "id": log.id,
                    "resource_id": log.resource_id,
                    "action": log.action,
                    "type": log.resource_type,
                    "timestamp": format_datetime(log.timestamp),
                }
                for log in logs
            ],
        })
    except Exception:
        logger.exception("Failed to retrieve action logs")
        raise HTTPException(status_code=500, detail="Could not load your action history.")


# ---------------------------------------------------------------------------
# Integrations: Slack/Discord Digests, GitHub PRs & White-Label Audit Reports
# ---------------------------------------------------------------------------


def _serialize_notification_channel(channel: NotificationChannel) -> dict:
    return {
        "id": channel.id,
        "channel_type": channel.channel_type,
        "webhook_url": channel.webhook_url,
        "enabled": bool(channel.enabled),
        "created_at": format_datetime(channel.created_at),
    }


def _build_digest_payload(
    channel_type: str,
    log: Optional[InfrastructureLog],
    drift: Optional[dict] = None,
) -> dict:
    findings = (log.findings or []) if log and isinstance(log.findings, list) else []
    total_savings = round(
        sum(float(f.get("save") or 0) for f in findings if isinstance(f, dict)), 2
    )
    region = log.region if log else "N/A"
    scan_id = log.scan_id if log else "none"
    top_lines = []
    for f in findings[:5]:
        if not isinstance(f, dict):
            continue
        top_lines.append(
            f"• *{f.get('res_type', 'Resource')}* `{f.get('id', '?')}` "
            f"({f.get('severity', 'medium')}) — {f.get('issue', 'Finding')} "
            f"[save ${float(f.get('save') or 0):.2f}/mo]"
        )
    summary_text = (
        f"Tuff Drift Digest | Region: {region} | Findings: {len(findings)} | "
        f"Est. Monthly Savings: ${total_savings:.2f}"
    )
    drift_line = ""
    if drift and drift.get("has_comparison"):
        drift_line = (
            f"New findings: {drift['new_findings_count']} | "
            f"Security drift: {drift['new_security_drift_count']} | "
            f"Resolved: {drift['resolved_findings_count']} | "
            f"Monthly waste delta: ${float(drift.get('waste_delta') or 0):.2f}"
        )
        summary_text = f"{summary_text} | {drift_line}"

    if channel_type == "discord":
        fields = [
            {
                "name": f"{f.get('res_type', 'Resource')} ({f.get('severity', 'medium')})",
                "value": f"`{f.get('id', '?')}` — {f.get('issue', 'Finding')} (${float(f.get('save') or 0):.2f}/mo)",
                "inline": False,
            }
            for f in findings[:5]
            if isinstance(f, dict)
        ]
        description = (
            f"Scan `{scan_id}` in **{region}** found **{len(findings)}** "
            f"issue(s) totaling **${total_savings:.2f}/mo** in potential savings."
        )
        if drift_line:
            description = f"{description}\n{drift_line}"
        return {
            "content": summary_text,
            "embeds": [
                {
                    "title": "Tuff FinOps Infrastructure Drift Digest",
                    "description": description,
                    "color": 0x10B981,
                    "fields": fields,
                }
            ],
        }

    section_text = (
        f"*Scan:* `{scan_id}` | *Region:* `{region}`\n"
        f"*Findings:* {len(findings)} | *Est. Savings:* `${total_savings:.2f}/mo`"
    )
    if drift_line:
        section_text = f"{section_text}\n{drift_line}"
    blocks = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": "Tuff FinOps Drift Digest"},
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": section_text,
            },
        },
    ]
    if top_lines:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": "\n".join(top_lines)},
        })
    return {"text": summary_text, "blocks": blocks}


@app.get("/api/integrations/notifications")
def list_notification_channels(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List outbound Slack and Discord notification channels configured by the authenticated user."""
    channels = (
        db.query(NotificationChannel)
        .filter(NotificationChannel.user_id == current_user["uid"])
        .order_by(NotificationChannel.created_at.desc())
        .all()
    )
    return JSONResponse(content={
        "status": "success",
        "channels": [_serialize_notification_channel(c) for c in channels],
    })


@app.post("/api/integrations/notifications")
def create_notification_channel(
    request: NotificationChannelRequest,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Register a validated HTTPS Slack or Discord webhook channel for scan digest alerts."""
    channel_type = (request.channel_type or "").strip().lower()
    if channel_type not in {"slack", "discord"}:
        raise HTTPException(
            status_code=400,
            detail="channel_type must be either 'slack' or 'discord'.",
        )

    validated_url = _validate_webhook_url(request.webhook_url)
    uid = current_user["uid"]

    try:
        channel = NotificationChannel(
            user_id=uid,
            channel_type=channel_type,
            webhook_url=validated_url,
            enabled=request.enabled,
        )
        db.add(channel)
        db.commit()
        db.refresh(channel)
        return JSONResponse(content={
            "status": "success",
            "channel": _serialize_notification_channel(channel),
        })
    except Exception:
        logger.exception("Failed to create notification channel for %s", uid)
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not save notification channel.")


@app.delete("/api/integrations/notifications/{channel_id}")
def delete_notification_channel(
    channel_id: int,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Delete a notification channel owned by the authenticated user."""
    uid = current_user["uid"]
    try:
        channel = (
            db.query(NotificationChannel)
            .filter(NotificationChannel.id == channel_id, NotificationChannel.user_id == uid)
            .first()
        )
        if channel is None:
            raise HTTPException(status_code=404, detail="Notification channel not found.")
        db.delete(channel)
        db.commit()
        return JSONResponse(content={"status": "success", "message": "Notification channel deleted."})
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to delete notification channel %s", channel_id)
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not delete notification channel.")


@app.post("/api/integrations/notifications/digest")
async def send_notification_digest(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return await _dispatch_digest(db, current_user["uid"])


async def _dispatch_digest(db: Session, uid: str, expected_scan_id: Optional[str] = None):
    """Skip a scheduled delivery if the workspace or latest scan changed."""
    logs = _workspace_scans(db, uid, _active_connection(db, uid)).limit(2).all()
    latest_log = logs[0] if logs else None
    if expected_scan_id and (not latest_log or latest_log.scan_id != expected_scan_id):
        raise RuntimeError("Workspace changed before digest delivery.")
    channels = (
        db.query(NotificationChannel)
        .filter(NotificationChannel.user_id == uid, NotificationChannel.enabled == True)  # noqa: E712
        .all()
    )
    if not channels:
        return JSONResponse(content={
            "status": "skipped",
            "sent": 0,
            "failed": 0,
            "scan_id": latest_log.scan_id if latest_log else None,
            "message": "No enabled notification channels configured.",
        })

    drift = _compute_scan_drift(logs)
    sent = 0
    failed = 0
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        for channel in channels:
            try:
                safe_url = _validate_webhook_url(channel.webhook_url)
                payload = _build_digest_payload(channel.channel_type, latest_log, drift=drift)
                resp = await client.post(safe_url, json=payload)
                if resp.status_code < 400:
                    sent += 1
                else:
                    failed += 1
                    logger.warning(
                        "Webhook delivery failed for channel %s (status=%s)",
                        channel.id, resp.status_code,
                    )
            except Exception:
                failed += 1
                logger.warning("Webhook delivery errored for channel %s", channel.id, exc_info=True)

    return JSONResponse(content={
        "status": "success" if sent > 0 or failed == 0 else "partial",
        "sent": sent,
        "failed": failed,
        "scan_id": latest_log.scan_id if latest_log else None,
    })


@app.post("/api/integrations/github/pr")
async def create_github_remediation_pr(
    request: GitHubPRRequest,
    current_user: dict = Depends(rate_limit(10, 300, "github_pr")),
    db: Session = Depends(get_db),
):
    """Create a branch, commit a Terraform HCL remediation diff, and open a GitHub Pull Request."""
    _require_feature(db, current_user["uid"], "github_pr")
    repo = (request.repo or "").strip()
    if not _GITHUB_REPO_PATTERN.match(repo):
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub repository format. Expected 'owner/repo'.",
        )

    file_path = (request.file_path or "").strip().lstrip("/")
    if (
        not file_path
        or "\\" in file_path
        or ".." in file_path.split("/")
        or any(ch.isspace() for ch in file_path)
    ):
        raise HTTPException(status_code=400, detail="Invalid repository file_path.")

    base_branch = (request.base_branch or "main").strip()
    if not _GITHUB_BRANCH_PATTERN.match(base_branch) or ".." in base_branch:
        raise HTTPException(status_code=400, detail="Invalid base_branch name.")

    terraform_diff = (request.terraform_diff or "").strip()
    if not terraform_diff:
        raise HTTPException(status_code=400, detail="terraform_diff must not be empty.")

    github_token = (request.github_token or "").strip()
    if not github_token:
        raise HTTPException(status_code=400, detail="github_token is required.")

    branch = (request.branch_name or f"tuff/remediation-{uuid.uuid4().hex[:8]}").strip()
    if not _GITHUB_BRANCH_PATTERN.match(branch) or ".." in branch:
        raise HTTPException(status_code=400, detail="Invalid branch_name.")

    headers = {
        "Authorization": f"Bearer {github_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    api_base = "https://api.github.com"

    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            ref_resp = await client.get(
                f"{api_base}/repos/{repo}/git/ref/heads/{base_branch}",
                headers=headers,
            )
            if ref_resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=_humanize_github_error(ref_resp.status_code, "find that repository or branch"),
                )
            base_sha = ref_resp.json()["object"]["sha"]

            create_ref_resp = await client.post(
                f"{api_base}/repos/{repo}/git/refs",
                headers=headers,
                json={"ref": f"refs/heads/{branch}", "sha": base_sha},
            )
            if create_ref_resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=_humanize_github_error(create_ref_resp.status_code, "create a branch"),
                )

            existing_resp = await client.get(
                f"{api_base}/repos/{repo}/contents/{file_path}",
                headers=headers,
                params={"ref": branch},
            )
            existing_sha = None
            new_content = f"# Tuff FinOps Terraform Remediation\n{terraform_diff}\n"
            if existing_resp.status_code == 200:
                existing_data = existing_resp.json()
                existing_sha = existing_data.get("sha")
                raw_existing_b64 = existing_data.get("content", "")
                if raw_existing_b64:
                    decoded_existing = base64.b64decode(raw_existing_b64).decode(
                        "utf-8", errors="replace"
                    )
                    new_content = (
                        decoded_existing.rstrip()
                        + "\n\n# --- Tuff FinOps Remediation ---\n"
                        + terraform_diff
                        + "\n"
                    )

            commit_body: dict = {
                "message": request.title or f"chore(finops): apply Tuff remediation for {file_path}",
                "content": base64.b64encode(new_content.encode("utf-8")).decode("ascii"),
                "branch": branch,
            }
            if existing_sha:
                commit_body["sha"] = existing_sha

            put_resp = await client.put(
                f"{api_base}/repos/{repo}/contents/{file_path}",
                headers=headers,
                json=commit_body,
            )
            if put_resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=_humanize_github_error(put_resp.status_code, "save the file"),
                )

            pr_title = request.title or (
                f"Tuff FinOps Remediation: {request.resource_id}"
                if request.resource_id
                else f"Tuff FinOps Remediation ({file_path})"
            )
            pr_body = (
                "Automated Infrastructure-as-Code remediation proposed by Tuff FinOps.\n\n"
                f"```hcl\n{terraform_diff}\n```"
            )
            pr_resp = await client.post(
                f"{api_base}/repos/{repo}/pulls",
                headers=headers,
                json={
                    "title": pr_title,
                    "head": branch,
                    "base": base_branch,
                    "body": pr_body,
                },
            )
            if pr_resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=_humanize_github_error(pr_resp.status_code, "open the pull request"),
                )
            pr_data = pr_resp.json()
            return JSONResponse(content={
                "status": "success",
                "pr_url": pr_data.get("html_url"),
                "pr_number": pr_data.get("number"),
                "branch": branch,
            })
    except HTTPException:
        raise
    except Exception:
        logger.exception("GitHub PR creation failed for user %s repo %s", current_user["uid"], repo)
        raise HTTPException(status_code=502, detail="Could not create GitHub pull request.")


@app.get("/api/reports/audit")
def export_audit_report(
    format: str = Query("json"),
    brand_name: str = Query("Tuff FinOps", min_length=1, max_length=100),
    account_alias: Optional[str] = Query(None, max_length=100),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Export the caller's latest infrastructure scan as JSON, Markdown, or white-label HTML."""
    fmt = (format or "json").strip().lower()
    if fmt not in {"json", "markdown", "html"}:
        raise HTTPException(
            status_code=400,
            detail="format must be one of: json, markdown, html",
        )

    uid = current_user["uid"]
    _require_feature(db, uid, "audit_reports")
    connection = _active_connection(db, uid)
    resolved_account_alias = (account_alias or "").strip() or (
        connection.account_alias if connection else None
    )
    latest_log = _workspace_scans(db, uid, connection).first()
    findings = (
        [f for f in (latest_log.findings or []) if isinstance(f, dict)]
        if latest_log
        else []
    )
    total_cost = round(sum(float(f.get("cost") or 0) for f in findings), 2)
    total_savings = round(sum(float(f.get("save") or 0) for f in findings), 2)
    severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = str(f.get("severity") or "medium").strip().lower()
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

    generated_at = format_datetime(utcnow())
    scan_id = latest_log.scan_id if latest_log else None
    region = latest_log.region if latest_log else "N/A"

    if fmt == "json":
        return JSONResponse(content={
            "brand_name": brand_name,
            "account_alias": resolved_account_alias,
            "generated_at": generated_at,
            "scan_id": scan_id,
            "region": region,
            "total_findings": len(findings),
            "total_monthly_cost": total_cost,
            "total_monthly_savings": total_savings,
            "severity_breakdown": severity_breakdown,
            "findings": findings,
        })

    if fmt == "markdown":
        lines = [
            f"# {brand_name} — Cloud FinOps Audit Report",
            "",
            f"- **Generated:** {generated_at}",
        ]
        if resolved_account_alias:
            lines.append(f"- **Account:** `{resolved_account_alias}`")
        lines.extend([
            f"- **Scan ID:** `{scan_id or 'none'}`",
            f"- **Region:** `{region}`",
            f"- **Total Findings:** {len(findings)}",
            f"- **Total Monthly Cost:** ${total_cost:.2f}/mo",
            f"- **Estimated Monthly Savings:** ${total_savings:.2f}/mo",
            "",
            "## Findings",
            "",
        ])
        if not findings:
            lines.append("_No findings recorded yet._")
        else:
            lines.extend([
                "| Resource ID | Type | Issue | Severity | Cost/mo | Savings/mo |",
                "| --- | --- | --- | --- | --- | --- |",
            ])
            for f in findings:
                lines.append(
                    f"| `{f.get('id', '')}` | {f.get('res_type', '')} | {f.get('issue', '')} "
                    f"| {f.get('severity', '')} | ${float(f.get('cost') or 0):.2f} "
                    f"| ${float(f.get('save') or 0):.2f} |"
                )
        return PlainTextResponse(content="\n".join(lines), media_type="text/markdown")

    esc = lambda val: html.escape(str(val or ""), quote=True)
    account_header = (
        f" | <strong>Account:</strong> {esc(resolved_account_alias)}"
        if resolved_account_alias
        else ""
    )
    rows_html = []
    for f in findings:
        rows_html.append(
            "<tr>"
            f"<td><code>{esc(f.get('id'))}</code></td>"
            f"<td>{esc(f.get('res_type'))}</td>"
            f"<td>{esc(f.get('issue'))}</td>"
            f"<td>{esc(f.get('severity'))}</td>"
            f"<td>${float(f.get('cost') or 0):.2f}/mo</td>"
            f"<td>${float(f.get('save') or 0):.2f}/mo</td>"
            f"<td><code>{esc(f.get('cli_command'))}</code></td>"
            "</tr>"
        )
    table_body = "\n".join(rows_html) if rows_html else (
        '<tr><td colspan="7">No findings recorded yet.</td></tr>'
    )
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{esc(brand_name)} — Cloud FinOps Audit Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #0f172a; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 1.5rem; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.6rem; text-align: left; font-size: 0.9rem; }}
    th {{ background: #f8fafc; }}
    code {{ background: #f1f5f9; padding: 0.15rem 0.35rem; border-radius: 4px; }}
  </style>
</head>
<body>
  <h1>{esc(brand_name)} — Cloud FinOps Audit Report</h1>
  <p><strong>Generated:</strong> {esc(generated_at)}{account_header} | <strong>Scan ID:</strong> <code>{esc(scan_id or 'none')}</code> | <strong>Region:</strong> {esc(region)}</p>
  <p><strong>Total Findings:</strong> {len(findings)} | <strong>Current Monthly Cost:</strong> ${total_cost:.2f}/mo | <strong>Estimated Monthly Savings:</strong> ${total_savings:.2f}/mo</p>
  <table>
    <thead>
      <tr>
        <th>Resource ID</th>
        <th>Type</th>
        <th>Issue</th>
        <th>Severity</th>
        <th>Cost</th>
        <th>Savings</th>
        <th>CLI Remediation</th>
      </tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</body>
</html>"""
    return HTMLResponse(content=html_doc)


@app.get("/api/health")
def health_check():
    """Return service health, AI/billing configuration status, and destructive-execution gate state."""
    return {
        "status": "healthy",
        "service": "TUFF Backend",
        "version": "1.0.0",
        "ai_configured": ai_configured(),
        "payments_configured": PAYMENTS_ENABLED,
        "live_destructive_enabled": _is_live_destructive_allowed(),
    }


@app.get("/api/health/timing")
def health_timing(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Split auth vs DB latency so slow reloads are diagnosable.

    Auth cost is mostly paid inside ``get_current_user`` before this body runs;
    ``auth_dependency_ms`` is only the residual. ``db_select_ms`` is a bare
    ``SELECT 1`` against PostgreSQL (Neon) — if that alone is tens of seconds, the
    cold-wake or network path is the bottleneck.
    """
    body_t0 = time.perf_counter()
    db_t0 = time.perf_counter()
    db.execute(text("SELECT 1"))
    db_ms = (time.perf_counter() - db_t0) * 1000
    return {
        "status": "ok",
        "uid": current_user.get("uid"),
        "db_select_ms": round(db_ms, 1),
        "handler_ms": round((time.perf_counter() - body_t0) * 1000, 1),
        "hint": (
            "Compare server log 'Firebase token verified … ms' (or cache hit) "
            "with db_select_ms. Large db_select_ms ⇒ database connect/cold-wake path; "
            "large verify ms ⇒ Firebase/network."
        ),
    }


@app.get("/")
def root():
    return {
        "message": "TUFF Backend API",
        "health": "/api/health",
        "main_endpoint": "/api/analyze",
    }


if __name__ == "__main__":
    uvicorn.run(
        "app:app",
        host=os.getenv("BACKEND_HOST", "127.0.0.1"),
        port=int(os.getenv("BACKEND_PORT", "8000")),
        reload=not IS_PRODUCTION,
    )
