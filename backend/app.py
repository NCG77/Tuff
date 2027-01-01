import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from calendar import monthrange
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional, Union
from urllib.parse import quote, urlencode, urlparse

import httpx
import uvicorn
from botocore.exceptions import NoCredentialsError, PartialCredentialsError
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import bindparam, desc, func, text
from sqlalchemy.exc import IntegrityError, OperationalError, ProgrammingError
from sqlalchemy.orm import Session

# Prefer backend/.env.local (local overrides), then backend/.env, then fall back
# to the repository root .env (e.g., DATABASE_URL written by `neon init`).
# Existing process environment variables always take precedence.
_HERE = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(_HERE, ".env.local"))
load_dotenv(os.path.join(_HERE, ".env"))
load_dotenv(os.path.join(_HERE, os.pardir, ".env"))

from logging_config import configure_logging, request_id_var
from redaction import redact_secrets_in_text

configure_logging()
logger = logging.getLogger(__name__)

from ai_insights import (
    CREDITS_PER_FINDING,
    ai_configured,
    deterministic_explain_finding,
    explain_finding,
    humanize_insight,
)
from aws_engine import (
    AWSEngine,
    build_terraform_onboarding_module,
    generate_remediation_artifacts,
)
from confirmations import (
    DESTRUCTIVE_ACTIONS,
    ConfirmationError,
    consume_confirmation,
    is_destructive,
    issue_confirmation,
)
from crypto import CryptoError, crypto_configured, decrypt_secret, encrypt_secret
import db as db_module
from db import (
    ActionLog,
    AlertConfig,
    AwsConnection,
    AwsWebhookEvent,
    BillingInvoice,
    BillingPlan,
    BillingProfile,
    ExecutionLog,
    InfrastructureLog,
    NotificationChannel,
    PaymentOrder,
    PaymentWebhookEvent,
    PayPalSale,
    RemediationJob,
    ScanSchedule,
    TriggeredAlert,
    UserSubscription,
    bind_rls_user,
    get_db,
    init_db,
    redact_db_credentials,
    utcnow,
)
from invoice_pdf import format_minor_amount, render_invoice_pdf
from egress import (
    EgressValidationError,
    mask_email,
    mask_webhook_url,
    safe_post_json,
    validate_notification_url,
)
from email_service import send_email
from paypal_billing import PayPalBilling, decimal_amount
from scan_runner import (
    MAX_FINDINGS_PER_SCAN,
    TIER_ENTITLEMENTS,
    AiUnavailableError,
    AllRegionsFailedError,
    QuotaExhaustedError,
    entitlements_for,
    execute_scan,
    finding_uid,
    monthly_ai_remaining,
    normalize_tier,
    refund_ai_quota,
    reserve_ai_quota,
)
from security import (
    ENVIRONMENT,
    IS_PRODUCTION,
    CredentialDecryptionError,
    _is_placeholder_value,
    check_rate_limit,
    decrypt_credential,
    get_current_user,
    is_trusted_sns_url,
    rate_limit,
    validate_startup_security,
    verify_razorpay_webhook_signature,
)
from sns_verify import is_strict_sns_url, verify_sns_message


def _scrub_sentry_value(value):
    if isinstance(value, str):
        return redact_secrets_in_text(value)
    if isinstance(value, dict):
        return {k: _scrub_sentry_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_sentry_value(item) for item in value]
    return value


def _sentry_before_send(event, _hint):
    return _scrub_sentry_value(event)


_SENTRY_DSN = os.getenv("SENTRY_DSN", "").strip()
if _SENTRY_DSN and not _is_placeholder_value(_SENTRY_DSN):
    try:  # pragma: no cover - optional runtime telemetry
        import sentry_sdk

        sentry_sdk.init(
            dsn=_SENTRY_DSN,
            environment=ENVIRONMENT,
            send_default_pii=False,
            before_send=_sentry_before_send,
        )
        logger.info("Sentry error reporting initialized (environment=%s)", ENVIRONMENT)
    except Exception as exc:
        logger.warning("Sentry initialization skipped (%s)", type(exc).__name__)

# ---------------------------------------------------------------------------
# Payments
# ---------------------------------------------------------------------------

import razorpay

RAZORPAY_KEY_ID = os.getenv("RAZORPAY_KEY_ID", "").strip()
RAZORPAY_KEY_SECRET = os.getenv("RAZORPAY_KEY_SECRET", "").strip()
PAYMENTS_ENABLED = bool(
    RAZORPAY_KEY_ID
    and RAZORPAY_KEY_SECRET
    and not _is_placeholder_value(RAZORPAY_KEY_ID)
    and not _is_placeholder_value(RAZORPAY_KEY_SECRET)
    and not _is_placeholder_value(os.getenv("RAZORPAY_WEBHOOK_SECRET", ""))
    and RAZORPAY_KEY_ID.startswith(("rzp_live_", "rzp_test_"))
)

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
}

_TIER_RANK = {"free": 0, "indie": 1, "startup": 2, "agency": 3}

MAX_WEBHOOK_BODY_BYTES = 1024 * 1024  # 1 MiB
MAX_NOTIFICATION_CHANNELS = 10
MAX_ACTION_LOGS_PER_USER = 1000
_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_EMAIL_PATTERN = re.compile(r"^[^@\s\r\n]+@[^@\s\r\n]+\.[^@\s\r\n]+$")


def _entitlements_for(tier: str) -> dict:
    """Return a copy of the feature and account entitlements for ``tier``."""
    return entitlements_for(tier)

TUFF_AWS_ACCOUNT_ID = os.getenv("TUFF_AWS_ACCOUNT_ID", "000000000000").strip() or "000000000000"
ALLOW_LIVE_DESTRUCTIVE = os.getenv("TUFF_ALLOW_LIVE_DESTRUCTIVE", "false").lower() == "true"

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


def _validate_cors_origins(origins: list[str], *, is_production: bool) -> list[str]:
    if is_production and any(origin == "*" for origin in origins):
        raise RuntimeError(
            "Wildcard '*' CORS origin is forbidden outside development/test."
        )
    return origins


_configured_origins = _validate_cors_origins(
    [
        origin.strip()
        for origin in os.getenv("FRONTEND_URL", "http://localhost:3000").split(",")
        if origin.strip()
    ],
    is_production=IS_PRODUCTION,
)

# A wildcard origin combined with credentialed requests is rejected by browsers
# and would allow any site to drive the API on a signed-in user's behalf, so
# the allowed origins are always explicit.
app.add_middleware(
    CORSMiddleware,
    allow_origins=_configured_origins,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_credentials=True,
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    expose_headers=["Retry-After", "X-Request-ID"],
)


@app.middleware("http")
async def security_headers_and_request_id_middleware(request: Request, call_next):
    incoming_rid = request.headers.get("x-request-id", "").strip()
    rid = incoming_rid if _REQUEST_ID_PATTERN.fullmatch(incoming_rid) else uuid.uuid4().hex
    token = request_id_var.set(rid)
    t0 = time.perf_counter()
    response = None
    try:
        response = await call_next(request)
    finally:
        duration_ms = round((time.perf_counter() - t0) * 1000, 1)
        status_code = response.status_code if response is not None else 500
        logger.info(
            "http_request",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status": status_code,
                "duration_ms": duration_ms,
            },
        )
        request_id_var.reset(token)

    response.headers["X-Request-ID"] = rid
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault(
        "Strict-Transport-Security", "max-age=63072000; includeSubDomains"
    )
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


def _redact_secrets_in_text(text_value: str) -> str:
    """Strip key-like tokens and credential URIs from log or stored error strings."""
    return redact_secrets_in_text(str(text_value or ""))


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
    services: Optional[list[str]] = Field(default=None, max_length=20)

    @field_validator("region")
    @classmethod
    def check_region(cls, value: str) -> str:
        return _validate_region(value, allow_all=True)


class ExecuteConfirmRequest(BaseModel):
    aws_access_key: str = Field(default="", max_length=4096)
    aws_secret_key: str = Field(default="", max_length=4096)
    role_arn: Optional[str] = Field(default=None, max_length=256)
    region: str = "us-east-1"
    resource_id: str = Field(min_length=1, max_length=255)
    action_type: str
    target_type: Optional[str] = None
    scan_id: Optional[str] = Field(default=None, max_length=128)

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


class ExecuteRequest(BaseModel):
    aws_access_key: str = Field(default="", max_length=4096)
    aws_secret_key: str = Field(default="", max_length=4096)
    role_arn: Optional[str] = Field(default=None, max_length=256)
    dry_run: bool = False
    region: str = "us-east-1"
    resource_id: str = Field(min_length=1, max_length=255)
    action_type: str
    target_type: Optional[str] = None
    confirmation_token: Optional[str] = Field(default=None, max_length=256)
    confirm_resource_id: Optional[str] = Field(default=None, max_length=255)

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
    connection_id: Optional[int] = None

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


class AlertFindingItem(BaseModel):
    id: str = Field(min_length=1, max_length=255)
    type: str = Field(default="", max_length=256)
    cpu: Optional[Union[float, int, str]] = None
    save: Optional[Union[float, int, str]] = None
    cur: Optional[Union[float, int, str]] = None


class AlertEvaluateRequest(BaseModel):
    findings: list[AlertFindingItem] = Field(default_factory=list, max_length=MAX_FINDINGS_PER_SCAN)
    connection_id: Optional[int] = None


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
    webhook_url: Optional[str] = Field(default=None, max_length=2048)
    target: Optional[str] = Field(default=None, max_length=2048)
    enabled: bool = True
    connection_id: Optional[int] = None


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
    connection_id: Optional[int] = None
    reason: Optional[str] = Field(default=None, max_length=1000)
    expires_at: Optional[datetime] = None

    @field_validator("action")
    @classmethod
    def check_action(cls, value: str) -> str:
        value = (value or "").strip()
        if value not in {"Approved", "Dismissed"}:
            raise ValueError("must be either 'Approved' or 'Dismissed'")
        return value


class ScanScheduleRequest(BaseModel):
    connection_id: int
    cadence: Literal["daily", "weekly"] = "daily"
    regions: list[str] = Field(default_factory=lambda: ["us-east-1"], min_length=1, max_length=25)
    use_ai: bool = False
    send_digest: bool = True
    enabled: bool = True

    @field_validator("regions")
    @classmethod
    def check_regions(cls, values: list[str]) -> list[str]:
        cleaned = [_validate_region(r, allow_all=True) for r in values]
        if "all" in cleaned and len(cleaned) > 1:
            return ["all"]
        return list(dict.fromkeys(cleaned))


class SubscriptionUpgradeRequest(BaseModel):
    tier: str
    plan: str = "monthly"
    currency: Literal["USD", "INR"] = "INR"

    @field_validator("tier")
    @classmethod
    def check_tier(cls, value: str) -> str:
        value = (value or "").strip().lower()
        if value not in PURCHASABLE_TIERS:
            raise ValueError(f"must be one of: {', '.join(PURCHASABLE_TIERS)}")
        return value

    @field_validator("plan")
    @classmethod
    def check_plan(cls, value: str) -> str:
        value = (value or "").strip().lower()
        if value not in PURCHASABLE_CYCLES:
            raise ValueError(f"must be one of: {', '.join(PURCHASABLE_CYCLES)}")
        return value


class BillingProfileRequest(BaseModel):
    billing_name: Optional[str] = Field(default=None, max_length=160)
    billing_email: Optional[str] = Field(default=None, max_length=160)
    address_line1: Optional[str] = Field(default=None, max_length=200)
    address_line2: Optional[str] = Field(default=None, max_length=200)
    city: Optional[str] = Field(default=None, max_length=100)
    state: Optional[str] = Field(default=None, max_length=100)
    postal_code: Optional[str] = Field(default=None, max_length=32)
    country: Optional[str] = Field(default=None, max_length=80)
    tax_id: Optional[str] = Field(default=None, max_length=64)

    @field_validator("billing_email")
    @classmethod
    def check_billing_email(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not _EMAIL_PATTERN.fullmatch(cleaned):
            raise ValueError("must be a valid email address")
        return cleaned

    @field_validator("tax_id")
    @classmethod
    def check_tax_id(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not re.fullmatch(r"[A-Za-z0-9 ._/-]{3,64}", cleaned):
            raise ValueError("contains unsupported characters")
        return cleaned


# ---------------------------------------------------------------------------
# Helpers & RLS Tenant Session
# ---------------------------------------------------------------------------


def get_tenant_db(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Session:
    """Bind PostgreSQL RLS tenant context for the authenticated caller."""
    bind_rls_user(db, current_user["uid"])
    return db


def _is_postgres(db: Session) -> bool:
    try:
        bind = db.get_bind()
    except Exception:
        bind = getattr(db, "bind", None)
    return bool(bind is not None and bind.dialect.name == "postgresql")


def _lookup_subscription_owner(db: Session, rzp_sub_id: str) -> Optional[str]:
    if _is_postgres(db):
        row = db.execute(
            text("SELECT lookup_subscription_owner(:sid)"), {"sid": rzp_sub_id}
        ).scalar()
        return row or None
    user = (
        db.query(UserSubscription.user_id)
        .filter_by(razorpay_subscription_id=rzp_sub_id)
        .first()
    )
    return user[0] if user else None


def _lookup_order_owner(db: Session, rzp_order_id: str) -> Optional[str]:
    if _is_postgres(db):
        row = db.execute(
            text("SELECT lookup_order_owner(:oid)"), {"oid": rzp_order_id}
        ).scalar()
        return row or None
    order = db.query(PaymentOrder.user_id).filter_by(order_id=rzp_order_id).first()
    return order[0] if order else None


def _lookup_paypal_subscription_owner(db: Session, pp_sub_id: str) -> Optional[str]:
    if _is_postgres(db):
        row = db.execute(
            text("SELECT lookup_paypal_subscription_owner(:sid)"), {"sid": pp_sub_id}
        ).scalar()
        return row or None
    user = (
        db.query(UserSubscription.user_id)
        .filter_by(paypal_subscription_id=pp_sub_id)
        .first()
    )
    return user[0] if user else None


def _lookup_webhook_token(
    db: Session, token_hash: str
) -> Optional[tuple[str, int, Optional[str]]]:
    if _is_postgres(db):
        row = db.execute(
            text(
                "SELECT user_id, connection_id, topic_arn "
                "FROM lookup_webhook_token(:th)"
            ),
            {"th": token_hash},
        ).first()
        if not row:
            return None
        return (row[0], int(row[1]), row[2])
    conn = (
        db.query(AwsConnection)
        .filter(AwsConnection.webhook_token_hash == token_hash)
        .first()
    )
    if not conn:
        return None
    return (conn.user_id, conn.id, conn.webhook_topic_arn)


def _ip_rate_limit(limit: int, window_seconds: int, scope: str):
    """Build a dependency that throttles unauthenticated webhook routes by client IP."""

    def dependency(request: Request) -> None:
        client_ip = (request.client.host if request.client else "unknown") or "unknown"
        retry_after = check_rate_limit(f"{scope}:{client_ip}", limit, window_seconds)
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail=f"Too many requests. Please retry in {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )

    return dependency


def _verify_admin_secret(request: Request) -> None:
    expected = os.getenv("TUFF_ADMIN_SECRET", "").strip()
    if not expected or _is_placeholder_value(expected):
        raise HTTPException(status_code=503, detail="Admin endpoint is not configured.")
    provided = request.headers.get("x-tuff-admin-secret", "")
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Invalid admin credentials.")


async def _read_body_capped(request: Request, max_bytes: int = MAX_WEBHOOK_BODY_BYTES) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                raise HTTPException(status_code=413, detail="Payload too large.")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length header.")

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail="Payload too large.")
        chunks.append(chunk)
    return b"".join(chunks)


def _ensure_user(db: Session, user_id: str) -> UserSubscription:
    """Fetch the caller's subscription row, provisioning it on first use."""
    record = db.query(UserSubscription).filter(UserSubscription.user_id == user_id).first()
    if record is None:
        record = UserSubscription(user_id=user_id, subscription_tier="free", credits=1000)
        db.add(record)
        try:
            db.commit()
        except IntegrityError:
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
    if not _entitlements_for(tier).get(feature, False):
        raise HTTPException(status_code=402, detail={
            "code": "TUFF_FEATURE_REQUIRES_UPGRADE",
            "feature": feature,
            "message": "Upgrade your plan to unlock this feature.",
        })


def _lock_subscription(db: Session, uid: str) -> UserSubscription:
    return (
        db.query(UserSubscription)
        .filter_by(user_id=uid)
        .populate_existing()
        .with_for_update()
        .one()
    )


def _monthly_remaining(record: UserSubscription, month: str) -> int:
    return monthly_ai_remaining(record, month)


def _ai_budget(record: UserSubscription, month: str) -> int:
    remaining = _monthly_remaining(record, month)
    if not remaining:
        raise HTTPException(status_code=402, detail={
            "code": "TUFF_CREDITS_EXHAUSTED",
            "message": "Monthly AI limit reached. Run a scan with AI off or wait for the next UTC month.",
        })
    return remaining


def _resolve_owned_connection(
    db: Session, user_id: str, connection_id: Optional[int]
) -> Optional[AwsConnection]:
    if connection_id is None:
        return None
    conn = (
        db.query(AwsConnection)
        .filter(AwsConnection.id == connection_id, AwsConnection.user_id == user_id)
        .first()
    )
    if conn is None:
        raise HTTPException(status_code=404, detail="AWS connection not found.")
    return conn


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
            "connection_id": conn.id,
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
            "connection_id": saved_conn.id,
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
            "connection_id": None,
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
                  - s3:GetBucketPolicy
                  - s3:GetEncryptionConfiguration
                  - s3:GetBucketVersioning
                  - s3:GetLifecycleConfiguration
                  - cloudwatch:GetMetricData
                  - cloudwatch:GetMetricStatistics
                  - cloudwatch:ListMetrics
                  - logs:DescribeLogGroups
                  - elasticloadbalancing:DescribeLoadBalancers
                  - autoscaling:DescribeAutoScalingGroups
                  - autoscaling:DescribeAutoScalingInstances
                  - sagemaker:ListEndpoints
                  - sagemaker:DescribeEndpoint
                  - bedrock:ListProvisionedModelThroughputs
                  - pricing:GetProducts
                  - cloudtrail:LookupEvents
                  - access-analyzer:ValidatePolicy
                Resource: "*"
Outputs:
  RoleArn:
    Description: Copy this Role ARN into Tuff
    Value: !GetAtt TuffReadOnlyRole.Arn
"""


def _parse_order_plan(raw_plan: Optional[str], fallback_tier: Optional[str] = None) -> tuple[str, str]:
    raw = (raw_plan or "").strip().lower()
    if ":" in raw:
        tier_part, cycle_part = raw.split(":", 1)
    else:
        tier_part = (fallback_tier or "").strip().lower()
        cycle_part = raw or "monthly"
    tier_part = tier_part.strip().lower()
    cycle_part = cycle_part.strip().lower()
    if tier_part not in PLAN_CATALOG:
        raise ValueError(f"Unknown billing tier: {tier_part!r}")
    if cycle_part not in {"monthly", "yearly"}:
        raise ValueError(f"Unknown billing cycle: {cycle_part!r}")
    return tier_part, cycle_part


def _validate_webhook_url(raw_url: str, channel_type: str = "slack") -> str:
    try:
        return validate_notification_url(channel_type, raw_url)
    except EgressValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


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
def sync_user_tier(current_user: dict = Depends(get_current_user), db: Session = Depends(get_tenant_db)):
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
        description="Comma-separated slices: profile, alerts, logs, latest_scan, drift (or all)",
    ),
    logs_limit: int = Query(100, ge=1, le=500),
    alerts_limit: int = Query(100, ge=1, le=500),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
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

    unknown = requested - {"profile", "alerts", "logs", "latest_scan", "drift"}
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown include value(s): {', '.join(sorted(unknown))}",
        )

    uid = current_user["uid"]
    payload: dict = {"status": "ok", "include": sorted(requested)}

    try:
        user_record = None
        entitlements = None
        if "profile" in requested or "drift" in requested:
            user_record = _ensure_user(db, uid)
            entitlements = _entitlements_for(user_record.effective_tier)

        if "profile" in requested:
            payload["profile"] = {
                "tier": user_record.effective_tier,
                "credits": user_record.credits,
                "user_id": user_record.user_id,
                "ai_remaining": _monthly_remaining(user_record, utcnow().strftime("%Y-%m")),
                "credits_per_finding": CREDITS_PER_FINDING,
                "entitlements": entitlements,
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
                        "connection_id": c.connection_id,
                        "role_arn": c.role_arn,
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
                        "connection_id": alert.connection_id,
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
                    "connection_id": log.connection_id,
                    "reason": log.reason,
                    "expires_at": format_datetime(log.expires_at),
                    "timestamp": format_datetime(log.timestamp),
                }
                for log in logs
            ]

        if "latest_scan" in requested:
            latest_log = (
                db.query(InfrastructureLog)
                .filter(
                    InfrastructureLog.user_id == uid,
                    InfrastructureLog.status.in_(["completed", "partial"]),
                )
                .order_by(InfrastructureLog.timestamp.desc(), InfrastructureLog.id.desc())
                .first()
            )
            payload["latest_scan"] = (
                {
                    "scan_id": latest_log.scan_id,
                    "region": latest_log.region,
                    "findings_count": latest_log.findings_count,
                    "findings": latest_log.findings,
                    "status": latest_log.status,
                    "timestamp": format_datetime(latest_log.timestamp),
                }
                if latest_log
                else None
            )

        if "drift" in requested:
            if entitlements and entitlements.get("drift_history"):
                drift_logs = _workspace_scans(db, uid, _active_connection(db, uid)).limit(2).all()
                payload["drift"] = _compute_scan_drift(drift_logs)
            else:
                payload["drift"] = None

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


def _gateway(operation, *args, checkout_currency=None):
    if razorpay_client is None:
        raise HTTPException(503, "Razorpay subscriptions are not configured.")
    try:
        return operation(*args, timeout=10)
    except razorpay.errors.BadRequestError as exc:
        reason = str(exc).strip().lower()
        if checkout_currency and "currency" in reason and (
            "not supported" in reason or "unsupported" in reason
        ):
            logger.warning("Razorpay rejected subscription currency %s", checkout_currency)
            raise HTTPException(422, detail={
                "code": "TUFF_SUBSCRIPTION_CURRENCY_UNAVAILABLE",
                "currency": checkout_currency,
                "message": f"Razorpay does not currently accept {checkout_currency} subscriptions for Tuff.",
            }) from exc
        logger.warning("Razorpay rejected %s", getattr(operation, "__qualname__", "request"))
        raise HTTPException(502, "Razorpay rejected the request. Please contact support.") from exc
    except Exception as exc:
        logger.warning("Razorpay request failed (%s)", type(exc).__name__)
        raise HTTPException(502, "Razorpay could not complete the request. Please retry.") from exc


def _plan_id(db, req):
    amount = PLAN_CATALOG[req.tier][req.plan]["usd_cents" if req.currency == "USD" else "inr_paise"]
    key = f"{RAZORPAY_KEY_ID}:{req.tier}:{req.plan}:{req.currency}:{amount}"
    cached = db.get(BillingPlan, key)
    if cached:
        return cached.plan_id
    plan = _gateway(razorpay_client.plan.create, {
        "period": req.plan, "interval": 1,
        "item": {"name": f"Tuff {req.tier.title()} {req.plan}",
                 "amount": amount, "currency": req.currency},
    }, checkout_currency=req.currency)
    try:
        with db.begin_nested():
            db.add(BillingPlan(catalog_key=key, plan_id=plan["id"]))
    except IntegrityError:
        # Another customer requested the same plan concurrently.
        return db.get(BillingPlan, key).plan_id
    return plan["id"]


def _fetch_razorpay_sub(rzp_sub_id: str) -> dict:
    if not razorpay_client:
        raise HTTPException(503, "Razorpay subscriptions are not configured.")
    return _gateway(razorpay_client.subscription.fetch, rzp_sub_id)


def _clear_scheduled_change(user: UserSubscription) -> None:
    user.scheduled_tier = None
    user.scheduled_cycle = None
    user.scheduled_currency = None
    user.scheduled_effective_at = None


def _make_invoice_number(provider: str, payment_ref: str, issued_at: datetime) -> str:
    digest = hashlib.sha256(f"{provider}:{payment_ref}".encode()).hexdigest()[:8].upper()
    return f"TUFF-{issued_at.strftime('%Y%m')}-{digest}"


def _record_billing_invoice(
    db: Optional[Session],
    *,
    user_id: str,
    provider: str,
    provider_payment_id: str,
    subscription_id: Optional[str],
    tier: str,
    billing_cycle: str,
    amount_minor: int,
    currency: str,
    status: str = "paid",
    period_start: Optional[datetime] = None,
    period_end: Optional[datetime] = None,
    issued_at: Optional[datetime] = None,
) -> Optional[BillingInvoice]:
    if db is None:
        return None
    existing = (
        db.query(BillingInvoice)
        .filter(
            BillingInvoice.user_id == user_id,
            BillingInvoice.provider == provider,
            BillingInvoice.provider_payment_id == provider_payment_id,
        )
        .first()
    )
    if existing is not None:
        return existing

    ts = issued_at or utcnow()
    inv_num = _make_invoice_number(provider, f"{user_id}:{provider_payment_id}", ts)
    invoice = BillingInvoice(
        id=f"inv_{uuid.uuid4().hex[:16]}",
        user_id=user_id,
        invoice_number=inv_num,
        provider=provider,
        provider_payment_id=provider_payment_id,
        subscription_id=subscription_id,
        tier=tier,
        billing_cycle=billing_cycle,
        amount_minor=int(amount_minor),
        currency=(currency or "USD").upper(),
        status=status,
        period_start=period_start,
        period_end=period_end,
        issued_at=ts,
    )
    try:
        with db.begin_nested():
            db.add(invoice)
            db.flush()
    except IntegrityError:
        return (
            db.query(BillingInvoice)
            .filter(
                BillingInvoice.user_id == user_id,
                BillingInvoice.provider == provider,
                BillingInvoice.provider_payment_id == provider_payment_id,
            )
            .first()
        )
    return invoice


def _apply_razorpay_sub(user: UserSubscription, sub: dict, db: Optional[Session] = None) -> None:
    """Apply an already-fetched Razorpay subscription payload onto a locked row."""
    if (sub["id"] != user.razorpay_subscription_id or sub["plan_id"] != user.billing_plan_id
            or sub.get("quantity") != 1):
        raise HTTPException(502, "Subscription does not match the original checkout.")
    count = sub.get("paid_count") or 0
    if count < (user.paid_cycles or 0):
        raise HTTPException(502, "Subscription update is still pending.")
    user.billing_status = sub["status"]
    user.razorpay_customer_id = sub.get("customer_id") or user.razorpay_customer_id
    if count > (user.paid_cycles or 0):
        if not sub.get("current_end"):
            raise HTTPException(502, "Awaiting Razorpay billing period.")
        period_end = datetime.fromtimestamp(sub["current_end"], timezone.utc).replace(tzinfo=None)
        period_start = (
            datetime.fromtimestamp(sub["current_start"], timezone.utc).replace(tzinfo=None)
            if sub.get("current_start")
            else utcnow()
        )
        user.paid_until = period_end
        user.subscription_tier = user.billing_tier
        _clear_scheduled_change(user)
        catalog_entry = PLAN_CATALOG[user.billing_tier][user.billing_cycle]
        grant = catalog_entry["credits"]
        user.credits += grant * (count - (user.paid_cycles or 0))
        user.paid_cycles = count
        session = db or Session.object_session(user)
        currency = (user.billing_currency or "INR").upper()
        amount_minor = catalog_entry["usd_cents" if currency == "USD" else "inr_paise"]
        _record_billing_invoice(
            session,
            user_id=user.user_id,
            provider="razorpay",
            provider_payment_id=f"{user.razorpay_subscription_id}:cycle:{count}",
            subscription_id=user.razorpay_subscription_id,
            tier=user.billing_tier,
            billing_cycle=user.billing_cycle or "monthly",
            amount_minor=amount_minor,
            currency=currency,
            status="paid",
            period_start=period_start,
            period_end=period_end,
            issued_at=period_start,
        )


def _reconcile(user: UserSubscription) -> None:
    """Fetch Razorpay state and apply it (only call outside row locks)."""
    sub = _fetch_razorpay_sub(user.razorpay_subscription_id)
    _apply_razorpay_sub(user, sub)


_PAYPAL_STATE_MAP = {
    "APPROVAL_PENDING": "created", "APPROVED": "authenticated",
    "ACTIVE": "active", "SUSPENDED": "paused", "CANCELLED": "cancelled",
    "EXPIRED": "expired",
}


def _fetch_paypal_sub(pp_sub_id: str, paypal: Optional[PayPalBilling] = None) -> dict:
    client = paypal or PayPalBilling()
    return client._subscription_details(pp_sub_id)


def _apply_paypal_sub(user: UserSubscription, sub: dict) -> None:
    """Apply an already-fetched PayPal subscription payload onto a locked row."""
    if sub.get("id") != user.paypal_subscription_id or sub.get("plan_id") != user.billing_plan_id:
        raise HTTPException(502, "PayPal subscription does not match the original checkout.")
    status = _PAYPAL_STATE_MAP.get(sub.get("status"))
    if not status:
        raise HTTPException(502, "PayPal returned an unknown subscription status.")
    user.billing_status = status


def _reconcile_paypal(user: UserSubscription, paypal: PayPalBilling) -> None:
    sub = _fetch_paypal_sub(user.paypal_subscription_id, paypal)
    _apply_paypal_sub(user, sub)


def _fetch_remote_subscription(user: UserSubscription) -> tuple[str, dict]:
    if user.paypal_subscription_id:
        return ("paypal", _fetch_paypal_sub(user.paypal_subscription_id))
    return ("razorpay", _fetch_razorpay_sub(user.razorpay_subscription_id))


def _apply_remote_subscription(user: UserSubscription, provider: str, payload: dict) -> None:
    if provider == "paypal":
        _apply_paypal_sub(user, payload)
    else:
        _apply_razorpay_sub(user, payload)


def _reconcile_billing(user: UserSubscription) -> None:
    provider, payload = _fetch_remote_subscription(user)
    _apply_remote_subscription(user, provider, payload)


def _resolve_paypal_origin(origin: Optional[str]) -> str:
    resolved = origin if origin in _configured_origins else next(iter(_configured_origins), "")
    paypal = PayPalBilling()
    if paypal.mode == "live" and urlparse(resolved).scheme != "https":
        raise HTTPException(503, "PayPal checkout requires an HTTPS return address.")
    if urlparse(resolved).scheme not in {"http", "https"}:
        raise HTTPException(503, "PayPal checkout requires a configured return address.")
    return resolved


def _create_paypal_remote(
    db: Session,
    uid: str,
    old_pp_id: Optional[str],
    old_rzp_id: Optional[str],
    tier: str,
    cycle: str,
    origin: Optional[str],
    *,
    request_salt: str = "",
) -> tuple[str, str, str]:
    """Create PayPal plan + subscription outside any row lock."""
    paypal = PayPalBilling()
    resolved_origin = _resolve_paypal_origin(origin)
    plan = paypal.plan(db, tier, cycle, PLAN_CATALOG[tier][cycle]["usd_cents"])
    return_url = f"{resolved_origin.rstrip('/')}/src/main_page"
    request_id = hashlib.sha256(
        f"{uid}:{old_pp_id}:{old_rzp_id}:{plan}:{resolved_origin}:{request_salt}".encode()
    ).hexdigest()[:36]
    sub = paypal.request("POST", "/v1/billing/subscriptions", request_id=request_id, body={
        "plan_id": plan,
        "quantity": "1",
        "application_context": {
            "brand_name": "Tuff", "shipping_preference": "NO_SHIPPING",
            "user_action": "SUBSCRIBE_NOW",
            "return_url": f"{return_url}?paypal=returned",
            "cancel_url": f"{return_url}?paypal=cancelled",
        },
    })
    subscription_id = sub.get("id", "")
    if not re.fullmatch(r"I-[A-Za-z0-9]+", subscription_id):
        raise HTTPException(502, "PayPal did not return a subscription.")
    approval_url = paypal.approval_url(sub)
    return plan, subscription_id, approval_url


def _start_paypal_checkout(db, user, req, origin):
    uid = user.user_id
    old_pp_id = user.paypal_subscription_id
    old_rzp_id = user.razorpay_subscription_id
    db.commit()  # Release any open read tx before external HTTP.
    plan, subscription_id, approval_url = _create_paypal_remote(
        db, uid, old_pp_id, old_rzp_id, req.tier, req.plan, origin
    )
    locked = _lock_subscription(db, uid)
    locked.paypal_subscription_id = subscription_id
    locked.paypal_approval_url = approval_url
    locked.razorpay_subscription_id = None
    locked.billing_plan_id = plan
    locked.billing_tier = req.tier
    locked.billing_currency = "USD"
    locked.billing_cycle = req.plan
    locked.billing_status = "created"
    locked.paid_cycles = 0
    locked.cancel_requested = False
    db.commit()
    return {"provider": "paypal", "approval_url": approval_url}


def _billing_info(user):
    provider = (
        "paypal"
        if user.paypal_subscription_id
        else ("razorpay" if user.razorpay_subscription_id else None)
    )
    return {
        "status": user.billing_status,
        "cancel_requested": bool(user.cancel_requested),
        "paid_until": format_datetime(user.paid_until),
        "plan": user.billing_cycle,
        "has_access": bool(user.paid_until and user.paid_until > utcnow()),
        "currency": user.billing_currency,
        "tier": user.billing_tier,
        "effective_tier": normalize_tier(user.effective_tier),
        "provider": provider,
        "scheduled_tier": user.scheduled_tier,
        "scheduled_cycle": user.scheduled_cycle,
        "scheduled_currency": user.scheduled_currency,
        "scheduled_effective_at": format_datetime(user.scheduled_effective_at),
    }


@app.get("/api/subscriptions")
def subscription_status(current_user: dict = Depends(rate_limit(30, 60, "billing-status")),
                        db: Session = Depends(get_tenant_db)):
    user = db.get(UserSubscription, current_user["uid"])
    if not user or not user.billing_plan_id:
        return {"status": None}
    if user.billing_status not in _TERMINAL:
        uid = user.user_id
        provider, remote = _fetch_remote_subscription(user)
        user = _lock_subscription(db, uid)
        _apply_remote_subscription(user, provider, remote)
        db.commit()
    return _billing_info(user)


@app.post("/api/subscriptions")
def create_subscription(req: SubscriptionRequest, request: Request,
                        current_user: dict = Depends(rate_limit(10, 300, "buy")),
                        db: Session = Depends(get_tenant_db)):
    if req.currency == "INR" and not razorpay_client:
        raise HTTPException(503, "Configure Razorpay keys and the webhook secret before checkout.")
    uid = current_user["uid"]
    user = _ensure_user(db, uid)
    has_existing = bool(user.razorpay_subscription_id or user.paypal_subscription_id)
    old_pp_id = user.paypal_subscription_id
    old_rzp_id = user.razorpay_subscription_id

    if has_existing:
        if not user.billing_plan_id:
            raise HTTPException(409, "Contact support to review your existing subscription.")
        # Fetch remote subscription state outside row locks.
        provider, remote = _fetch_remote_subscription(user)
        user = _lock_subscription(db, uid)
        _apply_remote_subscription(user, provider, remote)
        if user.billing_status == "created":
            if (user.billing_tier, user.billing_cycle, user.billing_currency) == (req.tier, req.plan, req.currency):
                if user.paypal_subscription_id:
                    approval_url = user.paypal_approval_url
                    db.commit()
                    return {"provider": "paypal", "approval_url": approval_url}
                if req.currency == "INR":
                    sub_id = user.razorpay_subscription_id
                    db.commit()
                    return {"subscription_id": sub_id, "key": RAZORPAY_KEY_ID}
            db.commit()
            raise HTTPException(409, "Cancel your unfinished checkout before choosing another plan.")
        if user.billing_status not in _TERMINAL or (user.paid_until and user.paid_until > utcnow()):
            db.commit()
            raise HTTPException(409, "You already have a subscription. Check its status before subscribing again.")
        db.commit()

    # External HTTP plan/subscription creation happens outside any FOR UPDATE lock.
    if req.currency == "USD":
        plan, subscription_id, approval_url = _create_paypal_remote(
            db, uid, old_pp_id, old_rzp_id, req.tier, req.plan, request.headers.get("origin")
        )
        locked = _lock_subscription(db, uid)
        if locked.billing_status == "created" and locked.paypal_subscription_id == subscription_id:
            db.commit()
            return {"provider": "paypal", "approval_url": approval_url}
        if locked.billing_status == "created":
            db.commit()
            raise HTTPException(409, "Cancel your unfinished checkout before choosing another plan.")
        if locked.billing_status not in _TERMINAL and locked.billing_status is not None:
            db.commit()
            raise HTTPException(409, "You already have a subscription. Check its status before subscribing again.")
        locked.paypal_subscription_id = subscription_id
        locked.paypal_approval_url = approval_url
        locked.razorpay_subscription_id = None
        locked.billing_plan_id = plan
        locked.billing_tier = req.tier
        locked.billing_currency = "USD"
        locked.billing_cycle = req.plan
        locked.billing_status = "created"
        locked.paid_cycles = 0
        locked.cancel_requested = False
        db.commit()
        return {"provider": "paypal", "approval_url": approval_url}

    plan_id = _plan_id(db, req)
    db.commit()  # Commit cached BillingPlan row before external Razorpay call.
    sub = _gateway(razorpay_client.subscription.create, {
        "plan_id": plan_id, "quantity": 1, "customer_notify": True,
        "total_count": 120 if req.plan == "monthly" else 10,
        "expire_by": int(time.time()) + 1800,
    }, checkout_currency=req.currency)
    locked = _lock_subscription(db, uid)
    if locked.billing_status == "created" and (
        locked.billing_tier, locked.billing_cycle, locked.billing_currency
    ) == (req.tier, req.plan, req.currency) and locked.razorpay_subscription_id:
        existing_sub_id = locked.razorpay_subscription_id
        db.commit()
        return {"subscription_id": existing_sub_id, "key": RAZORPAY_KEY_ID}
    if locked.billing_status not in _TERMINAL and locked.billing_status is not None:
        db.commit()
        raise HTTPException(409, "You already have a subscription. Check its status before subscribing again.")
    locked.razorpay_subscription_id = sub["id"]
    locked.paypal_subscription_id = None
    locked.paypal_approval_url = None
    locked.billing_plan_id = plan_id
    locked.billing_tier = req.tier
    locked.billing_currency = req.currency
    locked.billing_cycle = req.plan
    locked.billing_status = "created"
    locked.paid_cycles = 0
    locked.cancel_requested = False
    db.commit()
    return {"subscription_id": sub["id"], "key": RAZORPAY_KEY_ID}


@app.post("/api/subscriptions/upgrade")
def upgrade_subscription(
    req: SubscriptionUpgradeRequest,
    request: Request,
    current_user: dict = Depends(rate_limit(10, 300, "upgrade")),
    db: Session = Depends(get_tenant_db),
):
    """Modify an active subscription: upgrade tier, switch billing cycle, or schedule a downgrade."""
    uid = current_user["uid"]
    user = _ensure_user(db, uid)
    current_tier = normalize_tier(user.effective_tier)
    current_rank = _TIER_RANK.get(current_tier, 0)
    target_rank = _TIER_RANK.get(req.tier, 0)
    current_cycle = (user.billing_cycle or "monthly").strip().lower()

    if target_rank == current_rank and req.plan == current_cycle:
        raise HTTPException(
            status_code=400,
            detail=f"You are already on the '{current_tier}' ({current_cycle}) plan.",
        )

    # Lower-tier downgrade: schedule at end of current paid period without revoking access early.
    if target_rank < current_rank:
        locked = _lock_subscription(db, uid)
        locked.scheduled_tier = req.tier
        locked.scheduled_cycle = req.plan
        locked.scheduled_currency = req.currency
        locked.scheduled_effective_at = locked.paid_until
        locked.updated_at = utcnow()
        db.commit()
        return {
            "status": "scheduled",
            "change_type": "downgrade",
            "current_tier": current_tier,
            "target_tier": req.tier,
            "plan": req.plan,
            "currency": req.currency,
            "effective_at": format_datetime(locked.scheduled_effective_at),
            "requires_confirmation": False,
            "message": (
                f"Downgrade to {req.tier.title()} ({req.plan}) scheduled for the end of your "
                "current billing period. Your current plan access continues until then."
            ),
            "billing": _billing_info(locked),
        }

    # Upgrades and same-tier cycle switches (e.g. monthly -> yearly) require provider checkout.
    if req.currency == "INR" and not razorpay_client:
        raise HTTPException(503, "Configure Razorpay keys and the webhook secret before changing plans.")

    change_type = "upgrade" if target_rank > current_rank else "cycle_switch"
    old_pp_id = user.paypal_subscription_id
    old_rzp_id = user.razorpay_subscription_id
    salt = f"{change_type}:{req.tier}:{req.plan}:{uuid.uuid4().hex[:8]}"

    if req.currency == "USD":
        plan_id, subscription_id, approval_url = _create_paypal_remote(
            db, uid, old_pp_id, old_rzp_id, req.tier, req.plan, request.headers.get("origin"),
            request_salt=salt,
        )
        locked = _lock_subscription(db, uid)
        # Preserve subscription_tier and paid_until until payment completes.
        locked.paypal_subscription_id = subscription_id
        locked.paypal_approval_url = approval_url
        locked.razorpay_subscription_id = None
        locked.billing_plan_id = plan_id
        locked.billing_tier = req.tier
        locked.billing_currency = "USD"
        locked.billing_cycle = req.plan
        locked.billing_status = "created"
        locked.cancel_requested = False
        _clear_scheduled_change(locked)
        db.commit()
        return {
            "status": "pending_approval",
            "change_type": change_type,
            "provider": "paypal",
            "approval_url": approval_url,
            "subscription_id": subscription_id,
            "target_tier": req.tier,
            "plan": req.plan,
            "requires_confirmation": True,
        }

    plan_id = _plan_id(db, req)
    db.commit()
    sub = _gateway(razorpay_client.subscription.create, {
        "plan_id": plan_id, "quantity": 1, "customer_notify": True,
        "total_count": 120 if req.plan == "monthly" else 10,
        "expire_by": int(time.time()) + 1800,
    }, checkout_currency=req.currency)
    locked = _lock_subscription(db, uid)
    # Preserve subscription_tier and paid_until until payment completes.
    locked.razorpay_subscription_id = sub["id"]
    locked.paypal_subscription_id = None
    locked.paypal_approval_url = None
    locked.billing_plan_id = plan_id
    locked.billing_tier = req.tier
    locked.billing_currency = req.currency
    locked.billing_cycle = req.plan
    locked.billing_status = "created"
    locked.cancel_requested = False
    _clear_scheduled_change(locked)
    db.commit()
    return {
        "status": "pending_confirmation",
        "change_type": change_type,
        "provider": "razorpay",
        "subscription_id": sub["id"],
        "key": RAZORPAY_KEY_ID,
        "target_tier": req.tier,
        "plan": req.plan,
        "requires_confirmation": True,
    }


@app.delete("/api/subscriptions/scheduled-change")
def cancel_scheduled_change(
    current_user: dict = Depends(rate_limit(20, 300, "scheduled-change")),
    db: Session = Depends(get_tenant_db),
):
    """Cancel a pending end-of-cycle downgrade."""
    uid = current_user["uid"]
    _ensure_user(db, uid)
    locked = _lock_subscription(db, uid)
    _clear_scheduled_change(locked)
    locked.updated_at = utcnow()
    db.commit()
    return _billing_info(locked)


def _serialize_billing_profile(profile: Optional[BillingProfile]) -> dict:
    if profile is None:
        return {
            "billing_name": "",
            "billing_email": "",
            "address_line1": "",
            "address_line2": "",
            "city": "",
            "state": "",
            "postal_code": "",
            "country": "",
            "tax_id": "",
            "updated_at": None,
        }
    return {
        "billing_name": profile.billing_name or "",
        "billing_email": profile.billing_email or "",
        "address_line1": profile.address_line1 or "",
        "address_line2": profile.address_line2 or "",
        "city": profile.city or "",
        "state": profile.state or "",
        "postal_code": profile.postal_code or "",
        "country": profile.country or "",
        "tax_id": profile.tax_id or "",
        "updated_at": format_datetime(profile.updated_at),
    }


def _serialize_billing_invoice(inv: BillingInvoice) -> dict:
    return {
        "id": inv.id,
        "invoice_number": inv.invoice_number,
        "provider": inv.provider,
        "provider_payment_id": inv.provider_payment_id,
        "subscription_id": inv.subscription_id,
        "tier": inv.tier,
        "billing_cycle": inv.billing_cycle,
        "amount_minor": inv.amount_minor,
        "amount_formatted": format_minor_amount(inv.amount_minor, inv.currency),
        "currency": inv.currency,
        "status": inv.status,
        "period_start": format_datetime(inv.period_start),
        "period_end": format_datetime(inv.period_end),
        "issued_at": format_datetime(inv.issued_at),
    }


def _backfill_tenant_invoices(db: Session, user: UserSubscription) -> None:
    """Ensure recorded PayPal sales and paid Razorpay orders appear in billing_invoices."""
    uid = user.user_id
    changed = False

    if user.paypal_subscription_id:
        sales = (
            db.query(PayPalSale)
            .filter(PayPalSale.subscription_id == user.paypal_subscription_id)
            .all()
        )
        tier = normalize_tier(user.billing_tier or user.subscription_tier or "indie")
        if tier == "free":
            tier = "indie"
        cycle = user.billing_cycle if user.billing_cycle in PURCHASABLE_CYCLES else "monthly"
        amount_minor = PLAN_CATALOG[tier][cycle]["usd_cents"]
        for sale in sales:
            existing = (
                db.query(BillingInvoice)
                .filter(
                    BillingInvoice.user_id == uid,
                    BillingInvoice.provider == "paypal",
                    BillingInvoice.provider_payment_id == sale.sale_id,
                )
                .first()
            )
            if existing is None:
                _record_billing_invoice(
                    db,
                    user_id=uid,
                    provider="paypal",
                    provider_payment_id=sale.sale_id,
                    subscription_id=sale.subscription_id,
                    tier=tier,
                    billing_cycle=cycle,
                    amount_minor=amount_minor,
                    currency="USD",
                    status="paid",
                    period_start=None,
                    period_end=sale.paid_until,
                    issued_at=sale.paid_until,
                )
                changed = True

    paid_orders = (
        db.query(PaymentOrder)
        .filter(PaymentOrder.user_id == uid, PaymentOrder.status == "paid")
        .all()
    )
    for order in paid_orders:
        ref = order.payment_id or order.order_id
        existing = (
            db.query(BillingInvoice)
            .filter(
                BillingInvoice.user_id == uid,
                BillingInvoice.provider == "razorpay",
                BillingInvoice.provider_payment_id == ref,
            )
            .first()
        )
        if existing is None:
            try:
                tier, cycle = _parse_order_plan(order.plan)
            except ValueError:
                tier, cycle = "indie", "monthly"
            _record_billing_invoice(
                db,
                user_id=uid,
                provider="razorpay",
                provider_payment_id=ref,
                subscription_id=order.order_id,
                tier=tier,
                billing_cycle=cycle,
                amount_minor=int(order.amount or 0),
                currency=(order.currency or "INR").upper(),
                status="paid",
                period_start=order.created_at,
                period_end=None,
                issued_at=order.updated_at or order.created_at or utcnow(),
            )
            changed = True

    if changed:
        db.commit()


@app.get("/api/billing/profile")
def get_billing_profile(
    current_user: dict = Depends(rate_limit(30, 60, "billing-profile")),
    db: Session = Depends(get_tenant_db),
):
    """Fetch the authenticated tenant's billing profile and tax/VAT/GST ID."""
    uid = current_user["uid"]
    profile = db.query(BillingProfile).filter(BillingProfile.user_id == uid).first()
    return _serialize_billing_profile(profile)


@app.put("/api/billing/profile")
def update_billing_profile(
    req: BillingProfileRequest,
    current_user: dict = Depends(rate_limit(20, 300, "billing-profile-write")),
    db: Session = Depends(get_tenant_db),
):
    """Create or update the authenticated tenant's billing profile and tax ID."""
    uid = current_user["uid"]
    profile = db.query(BillingProfile).filter(BillingProfile.user_id == uid).first()
    if profile is None:
        profile = BillingProfile(user_id=uid)
        db.add(profile)

    def _clean(val: Optional[str]) -> Optional[str]:
        if val is None:
            return None
        stripped = val.strip()
        return stripped or None

    profile.billing_name = _clean(req.billing_name)
    profile.billing_email = _clean(req.billing_email)
    profile.address_line1 = _clean(req.address_line1)
    profile.address_line2 = _clean(req.address_line2)
    profile.city = _clean(req.city)
    profile.state = _clean(req.state)
    profile.postal_code = _clean(req.postal_code)
    profile.country = _clean(req.country)
    profile.tax_id = _clean(req.tax_id)
    profile.updated_at = utcnow()
    db.commit()
    db.refresh(profile)
    return _serialize_billing_profile(profile)


@app.get("/api/billing/invoices")
def list_billing_invoices(
    current_user: dict = Depends(rate_limit(30, 60, "billing-invoices")),
    db: Session = Depends(get_tenant_db),
):
    """List recorded invoices and receipts for the authenticated tenant."""
    uid = current_user["uid"]
    user = _ensure_user(db, uid)
    _backfill_tenant_invoices(db, user)
    invoices = (
        db.query(BillingInvoice)
        .filter(BillingInvoice.user_id == uid)
        .order_by(BillingInvoice.issued_at.desc(), BillingInvoice.created_at.desc())
        .limit(100)
        .all()
    )
    return {"invoices": [_serialize_billing_invoice(inv) for inv in invoices]}


@app.get("/api/billing/invoices/{invoice_id}/pdf")
def download_billing_invoice_pdf(
    invoice_id: str,
    current_user: dict = Depends(rate_limit(30, 60, "billing-invoice-pdf")),
    db: Session = Depends(get_tenant_db),
):
    """Generate and download a PDF tax receipt for a tenant-owned invoice."""
    uid = current_user["uid"]
    invoice = (
        db.query(BillingInvoice)
        .filter(BillingInvoice.id == invoice_id, BillingInvoice.user_id == uid)
        .first()
    )
    if invoice is None:
        raise HTTPException(status_code=404, detail="Invoice not found.")

    profile = db.query(BillingProfile).filter(BillingProfile.user_id == uid).first()
    address_lines: list[str] = []
    if profile:
        if profile.address_line1:
            address_lines.append(profile.address_line1)
        if profile.address_line2:
            address_lines.append(profile.address_line2)
        locality = ", ".join(
            part for part in (profile.city, profile.state, profile.postal_code) if part
        )
        if locality:
            address_lines.append(locality)
        if profile.country:
            address_lines.append(profile.country)

    pdf_bytes = render_invoice_pdf(
        invoice_number=invoice.invoice_number,
        issued_at=invoice.issued_at,
        status=invoice.status,
        provider=invoice.provider,
        provider_payment_id=invoice.provider_payment_id,
        tier=invoice.tier,
        billing_cycle=invoice.billing_cycle,
        amount_minor=invoice.amount_minor,
        currency=invoice.currency,
        period_start=invoice.period_start,
        period_end=invoice.period_end,
        billing_name=(profile.billing_name if profile else None) or current_user.get("email"),
        billing_email=(profile.billing_email if profile else None) or current_user.get("email"),
        address_lines=address_lines,
        tax_id=profile.tax_id if profile else None,
    )
    safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", invoice.invoice_number)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}.pdf"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


def _is_safe_payment_portal_url(url: Optional[str], provider: str) -> bool:
    if not url:
        return False
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        return False
    host = parsed.netloc.lower()
    if provider == "paypal":
        return host in {"www.paypal.com", "www.sandbox.paypal.com"}
    if provider == "razorpay":
        return host in {"rzp.io", "api.razorpay.com", "subscriptions.razorpay.com"}
    return False


@app.post("/api/billing/payment-method")
def manage_payment_method(
    current_user: dict = Depends(rate_limit(15, 300, "billing-payment-method")),
    db: Session = Depends(get_tenant_db),
):
    """Return a hosted payment method update link or safe re-authorization instructions."""
    uid = current_user["uid"]
    user = db.query(UserSubscription).filter(UserSubscription.user_id == uid).first()
    if not user or not (user.paypal_subscription_id or user.razorpay_subscription_id):
        raise HTTPException(status_code=404, detail="No active billing subscription found.")

    if user.paypal_subscription_id:
        mode = os.getenv("PAYPAL_MODE", "sandbox").strip().lower()
        host = "www.paypal.com" if mode == "live" else "www.sandbox.paypal.com"
        manage_url = f"https://{host}/myaccount/autopay/"
        return {
            "provider": "paypal",
            "mode": "hosted_portal",
            "manage_url": manage_url,
            "instructions": (
                "Update your funding source directly in PayPal Automatic Payments. "
                "Your existing Tuff subscription continues seamlessly with no double charge."
            ),
        }

    # Razorpay subscription: attempt to retrieve hosted short_url for card/mandate update.
    manage_url: Optional[str] = None
    if razorpay_client and user.razorpay_subscription_id:
        try:
            remote = _fetch_razorpay_sub(user.razorpay_subscription_id)
            candidate = remote.get("short_url")
            if _is_safe_payment_portal_url(candidate, "razorpay"):
                manage_url = candidate
        except HTTPException:
            manage_url = None

    if manage_url:
        return {
            "provider": "razorpay",
            "mode": "hosted_portal",
            "manage_url": manage_url,
            "instructions": (
                "Open the Razorpay hosted subscription page to update your saved card or mandate. "
                "Your current paid period remains active without double charging."
            ),
        }

    paid_until_str = format_datetime(user.paid_until)
    return {
        "provider": "razorpay",
        "mode": "guided_reauth",
        "manage_url": None,
        "paid_until": paid_until_str,
        "instructions": (
            "To switch payment methods on Razorpay without double charging, cancel automatic "
            "renewal now (your access stays active through the end of your paid period) and "
            "re-subscribe with your new card or UPI mandate once the current period ends."
        ),
    }


def _verify_legacy_order(req: LegacyOrderVerifyRequest, current_user: dict, db: Session):
    """Complete an outstanding order issued before subscription checkout."""
    if not PAYMENTS_ENABLED:
        raise HTTPException(status_code=503, detail="Payments are not configured on this deployment.")

    user_id = current_user["uid"]
    order = db.query(PaymentOrder).filter(PaymentOrder.order_id == req.razorpay_order_id).first()
    if order is None:
        raise HTTPException(status_code=404, detail="Unknown payment order.")
    if order.user_id != user_id:
        logger.warning("User %s attempted to redeem order owned by %s", user_id, order.user_id)
        raise HTTPException(status_code=404, detail="Unknown payment order.")
    if order.status == "paid":
        user_record = _ensure_user(db, user_id)
        return {"status": "success", "tier": user_record.effective_tier, "credits": user_record.credits}

    expected_amount = order.amount
    expected_currency = str(order.currency or "INR").upper()
    expected_order_id = order.order_id
    raw_order_plan = order.plan

    try:
        razorpay_client.utility.verify_payment_signature({
            "razorpay_order_id": req.razorpay_order_id,
            "razorpay_payment_id": req.razorpay_payment_id,
            "razorpay_signature": req.razorpay_signature,
        })
    except razorpay.errors.SignatureVerificationError:
        # Never mutate order.status on a bad signature (prevents attacker DoS locking out a real order).
        raise HTTPException(status_code=400, detail="Invalid payment signature.")
    except Exception:
        logger.exception("Payment signature verification errored for order %s", req.razorpay_order_id)
        raise HTTPException(status_code=502, detail="Could not verify the payment. Please contact support.")

    try:
        # Fetch payment details outside any DB row lock.
        payment = _gateway(razorpay_client.payment.fetch, req.razorpay_payment_id)
        paid_amount = int(payment.get("amount", 0))
        paid_currency = str(payment.get("currency") or "").strip().upper()
        paid_status = str(payment.get("status") or "").strip().lower()
        if (
            paid_amount < expected_amount
            or payment.get("order_id") != expected_order_id
            or paid_currency != expected_currency
            or paid_status != "captured"
        ):
            logger.warning(
                "Payment %s rejected for order %s (status=%s, currency=%s)",
                req.razorpay_payment_id,
                expected_order_id,
                paid_status or "unknown",
                paid_currency or "unknown",
            )
            raise HTTPException(status_code=400, detail="Payment does not match the order.")
    except HTTPException:
        raise
    except (ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(502, "Could not confirm payment details. Please retry.") from exc

    try:
        tier, cycle = _parse_order_plan(raw_order_plan)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        locked_order = (
            db.query(PaymentOrder)
            .filter(PaymentOrder.order_id == expected_order_id)
            .with_for_update()
            .first()
        )
        if locked_order is None or locked_order.user_id != user_id:
            raise HTTPException(status_code=404, detail="Unknown payment order.")
        if locked_order.status == "paid":
            user_record = _ensure_user(db, user_id)
            return {"status": "success", "tier": user_record.effective_tier, "credits": user_record.credits}

        credits_to_grant = PLAN_CATALOG[tier][cycle]["credits"]
        user_record = _ensure_user(db, user_id)
        user_record = _lock_subscription(db, user_id)
        user_record.subscription_tier = tier
        # Clear any stale expiration so the newly settled legacy order takes effect.
        user_record.paid_until = None
        user_record.credits += credits_to_grant
        user_record.razorpay_customer_id = user_record.razorpay_customer_id or user_id
        user_record.updated_at = utcnow()

        locked_order.status = "paid"
        locked_order.payment_id = req.razorpay_payment_id
        locked_order.updated_at = utcnow()
        _record_billing_invoice(
            db,
            user_id=user_id,
            provider="razorpay",
            provider_payment_id=req.razorpay_payment_id or expected_order_id,
            subscription_id=expected_order_id,
            tier=tier,
            billing_cycle=cycle,
            amount_minor=expected_amount,
            currency=expected_currency,
            status="paid",
            period_start=locked_order.created_at,
            period_end=None,
            issued_at=locked_order.updated_at,
        )
        db.commit()
    except HTTPException:
        _safe_rollback(db)
        raise
    except Exception:
        logger.exception("Failed to apply upgrade for order %s", expected_order_id)
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Payment captured but the upgrade failed. Please contact support.")

    logger.info("User %s upgraded to %s via order %s", user_id, tier, expected_order_id)
    return {"status": "success", "tier": tier, "credits": user_record.credits}


@app.post("/api/user/verify-payment")
def verify_payment(req: PaymentVerifyRequest | LegacyOrderVerifyRequest,
                   current_user: dict = Depends(rate_limit(15, 300, "verify")),
                   db: Session = Depends(get_tenant_db)):
    if isinstance(req, LegacyOrderVerifyRequest):
        return _verify_legacy_order(req, current_user, db)
    if not razorpay_client:
        raise HTTPException(503, "Payments are not configured.")
    uid = current_user["uid"]
    user = db.query(UserSubscription).filter_by(user_id=uid).first()
    if not user or not user.billing_plan_id or user.razorpay_subscription_id != req.razorpay_subscription_id:
        raise HTTPException(404, "Subscription not found.")
    try:
        razorpay_client.utility.verify_subscription_payment_signature({
            "razorpay_subscription_id": user.razorpay_subscription_id,
            "razorpay_payment_id": req.razorpay_payment_id,
            "razorpay_signature": req.razorpay_signature,
        })
    except razorpay.errors.SignatureVerificationError:
        raise HTTPException(400, "Invalid subscription signature.")
    # Fetch remote subscription state outside row locks.
    remote = _fetch_razorpay_sub(user.razorpay_subscription_id)
    locked = _lock_subscription(db, uid)
    _apply_razorpay_sub(locked, remote)
    db.commit()
    if not locked.paid_cycles or locked.effective_tier == "free":
        return JSONResponse(status_code=202, content={"status": "pending"})
    return {"status": "success", "tier": locked.effective_tier, "credits": locked.credits}


@app.post("/api/subscriptions/cancel")
def cancel_subscription(current_user: dict = Depends(rate_limit(10, 300, "cancel")),
                        db: Session = Depends(get_tenant_db)):
    uid = current_user["uid"]
    user = db.query(UserSubscription).filter_by(user_id=uid).first()
    if not user or not user.billing_plan_id:
        raise HTTPException(404, "Subscription not found.")
    if user.paypal_subscription_id:
        paypal = PayPalBilling()
        pp_sub_id = user.paypal_subscription_id
        remote = _fetch_paypal_sub(pp_sub_id, paypal)
        status = _PAYPAL_STATE_MAP.get(remote.get("status"))
        if not status:
            raise HTTPException(502, "PayPal returned an unknown subscription status.")
        cancelled_now = False
        if status not in _TERMINAL:
            paypal.request("POST", f"/v1/billing/subscriptions/{pp_sub_id}/cancel",
                           body={"reason": "Cancelled by the customer in Tuff"})
            status = "cancelled"
            cancelled_now = True
        locked = _lock_subscription(db, uid)
        if remote.get("id") != locked.paypal_subscription_id or remote.get("plan_id") != locked.billing_plan_id:
            db.commit()
            raise HTTPException(502, "PayPal subscription does not match the original checkout.")
        locked.billing_status = status
        if cancelled_now:
            locked.cancel_requested = True
        db.commit()
        return _billing_info(locked)

    rzp_sub_id = user.razorpay_subscription_id
    remote = _fetch_razorpay_sub(rzp_sub_id)
    remote_status = remote.get("status")
    cancel_result = None
    if remote_status not in _TERMINAL and not user.cancel_requested:
        cancel_result = _gateway(
            razorpay_client.subscription.cancel,
            rzp_sub_id,
            {"cancel_at_cycle_end": remote_status == "active"},
        )
    locked = _lock_subscription(db, uid)
    _apply_razorpay_sub(locked, remote)
    if cancel_result is not None:
        locked.billing_status = cancel_result["status"]
        locked.cancel_requested = True
    db.commit()
    return _billing_info(locked)


@app.get("/api/admin/billing/health")
def admin_billing_health(
    _: None = Depends(_verify_admin_secret),
    __: None = Depends(_ip_rate_limit(30, 60, "admin-billing-health")),
):
    """Admin-only billing configuration readiness probe."""
    pp_id = os.getenv("PAYPAL_CLIENT_ID", "").strip()
    pp_secret = os.getenv("PAYPAL_CLIENT_SECRET", "").strip()
    pp_wh = os.getenv("PAYPAL_WEBHOOK_ID", "").strip()
    rzp_wh = os.getenv("RAZORPAY_WEBHOOK_SECRET", "").strip()
    return {
        "status": "ok",
        "razorpay_enabled": PAYMENTS_ENABLED,
        "razorpay_webhook_configured": bool(rzp_wh and not _is_placeholder_value(rzp_wh)),
        "paypal_enabled": bool(pp_id and pp_secret and pp_wh),
        "paypal_mode": os.getenv("PAYPAL_MODE", "sandbox").strip().lower(),
    }


async def _webhook_body(request: Request):
    return await _read_body_capped(request, MAX_WEBHOOK_BODY_BYTES)


_PAYPAL_SUBSCRIPTION_EVENTS = {
    "BILLING.SUBSCRIPTION.ACTIVATED", "BILLING.SUBSCRIPTION.UPDATED",
    "BILLING.SUBSCRIPTION.CANCELLED", "BILLING.SUBSCRIPTION.EXPIRED",
    "BILLING.SUBSCRIPTION.SUSPENDED", "BILLING.SUBSCRIPTION.PAYMENT.FAILED",
}


def _grant_paypal_payment(db, user, sale):
    sale_id = sale.get("id")
    price = PLAN_CATALOG[user.billing_tier][user.billing_cycle]
    amount = sale.get("amount", {})
    if (
        not isinstance(sale_id, str) or not sale_id
        or amount.get("currency") != "USD"
        or decimal_amount(amount.get("total")) != decimal_amount(price["usd_cents"]) / 100
    ):
        raise HTTPException(422, "PayPal payment does not match the subscription price.")
    if db.get(PayPalSale, sale_id):
        return
    try:
        paid_at = datetime.fromisoformat(sale["create_time"].replace("Z", "+00:00"))
        if not paid_at.tzinfo:
            raise ValueError("Missing offset")
        paid_at = paid_at.astimezone(timezone.utc).replace(tzinfo=None)
    except (KeyError, AttributeError, ValueError) as exc:
        raise HTTPException(422, "PayPal payment timestamp is invalid.") from exc
    offset = 12 if user.billing_cycle == "yearly" else 1
    year, month = divmod(paid_at.year * 12 + paid_at.month - 1 + offset, 12)
    month += 1
    end = paid_at.replace(year=year, month=month, day=min(paid_at.day, monthrange(year, month)[1]))
    db.add(PayPalSale(sale_id=sale_id, subscription_id=user.paypal_subscription_id, paid_until=end))
    user.paid_until = max(user.paid_until or end, end)
    user.paid_cycles = (user.paid_cycles or 0) + 1
    user.subscription_tier = user.billing_tier
    _clear_scheduled_change(user)
    user.credits += price["credits"]
    _record_billing_invoice(
        db,
        user_id=user.user_id,
        provider="paypal",
        provider_payment_id=sale_id,
        subscription_id=user.paypal_subscription_id,
        tier=user.billing_tier,
        billing_cycle=user.billing_cycle or "monthly",
        amount_minor=price["usd_cents"],
        currency="USD",
        status="paid",
        period_start=paid_at,
        period_end=end,
        issued_at=paid_at,
    )


@app.post("/api/webhooks/paypal")
def paypal_webhook(
    request: Request,
    _: None = Depends(_ip_rate_limit(120, 60, "webhook-paypal")),
    db: Session = Depends(get_db),
    raw_body: bytes = Depends(_webhook_body),
):
    try:
        event = json.loads(raw_body)
    except (UnicodeError, ValueError) as exc:
        raise HTTPException(400, "Invalid PayPal webhook body.") from exc
    if not isinstance(event, dict) or not isinstance(event.get("resource"), dict):
        raise HTTPException(400, "Invalid PayPal webhook body.")
    paypal = PayPalBilling()
    if not paypal.verify_event(request.headers, event):
        raise HTTPException(401, "Invalid PayPal webhook signature.")
    kind = event.get("event_type")
    sale = kind == "PAYMENT.SALE.COMPLETED"
    if not sale and kind not in _PAYPAL_SUBSCRIPTION_EVENTS:
        return {"status": "ignored"}
    resource = event["resource"]
    sub_id = resource.get("billing_agreement_id" if sale else "id")
    if not isinstance(sub_id, str) or not re.fullmatch(r"I-[A-Za-z0-9]+", sub_id):
        return {"status": "ignored"}
    owner_uid = _lookup_paypal_subscription_owner(db, sub_id)
    if not owner_uid:
        return {"status": "ignored"}
    bind_rls_user(db, owner_uid)

    if sale:
        user = db.query(UserSubscription).filter_by(paypal_subscription_id=sub_id).with_for_update().first()
        if not user:
            return {"status": "ignored"}
        _grant_paypal_payment(db, user, resource)
        db.commit()
        return {"status": "processed"}

    # Fetch remote subscription state outside the row lock.
    remote = _fetch_paypal_sub(sub_id, paypal)
    user = db.query(UserSubscription).filter_by(paypal_subscription_id=sub_id).with_for_update().first()
    if not user:
        return {"status": "ignored"}
    _apply_paypal_sub(user, remote)
    db.commit()
    return {"status": "processed"}


@app.post("/api/webhooks/razorpay")
def razorpay_webhook(
    request: Request,
    _: None = Depends(_ip_rate_limit(120, 60, "webhook-razorpay")),
    db: Session = Depends(get_db),
    raw_body: bytes = Depends(_webhook_body),
):
    """Handle Razorpay server-to-server webhooks with HMAC-SHA256 verification."""
    secret = os.getenv("RAZORPAY_WEBHOOK_SECRET", "").strip()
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
    payment_entity = (payload_obj.get("payment") or {}).get("entity") or {}
    order_entity = (payload_obj.get("order") or {}).get("entity") or {}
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

    # Resolve tenant ownership via SECURITY DEFINER lookup on PG (ORM on SQLite)
    # and perform any external Razorpay fetch BEFORE acquiring a row lock.
    remote_sub = None
    sub_id = None
    owner_uid = None
    if event_type.startswith("subscription."):
        sub_id = ((payload_obj.get("subscription") or {}).get("entity") or {}).get("id")
        if not sub_id:
            raise HTTPException(400, "Missing subscription ID.")
        owner_uid = _lookup_subscription_owner(db, sub_id)
        if owner_uid:
            bind_rls_user(db, owner_uid)
            remote_sub = _fetch_razorpay_sub(sub_id)
    elif event_type in {"payment.captured", "order.paid"} and order_id:
        owner_uid = _lookup_order_owner(db, order_id)
        if owner_uid:
            bind_rls_user(db, owner_uid)
    elif event_user_id:
        bind_rls_user(db, event_user_id)

    try:
        webhook_event = PaymentWebhookEvent(
            provider="razorpay",
            provider_event_id=provider_event_id,
            event_type=event_type,
            user_id=owner_uid or event_user_id,
            payload_hash=hashlib.sha256(raw_body).hexdigest(),
        )
        db.add(webhook_event)

        if event_type.startswith("subscription.") and remote_sub is not None and sub_id:
            user = db.query(UserSubscription).filter_by(razorpay_subscription_id=sub_id).with_for_update().one_or_none()
            if user and user.billing_plan_id:
                webhook_event.user_id = user.user_id
                _apply_razorpay_sub(user, remote_sub)

        elif event_type in {"payment.captured", "order.paid"} and order_id and owner_uid:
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

                try:
                    tier, cycle = _parse_order_plan(order.plan, fallback_tier=notes.get("tier"))
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc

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
                        paid_until=None,
                        credits=1000 + credits_to_grant,
                        razorpay_customer_id=order.user_id,
                    )
                    db.add(user_record)
                else:
                    user_record.subscription_tier = tier
                    # Clear any stale expiration so the newly settled legacy order takes effect.
                    user_record.paid_until = None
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
# Webhooks (Per-Tenant Authenticated AWS SNS/EventBridge)
# ---------------------------------------------------------------------------


@app.post("/api/webhooks/aws")
def aws_eventbridge_webhook(
    request: Request,
    _: None = Depends(_ip_rate_limit(120, 60, "webhook-aws")),
    raw_body: bytes = Depends(_webhook_body),
    db: Session = Depends(get_db),
):
    """Receive signed SNS/EventBridge deletion events authenticated via per-tenant token."""
    raw_token = request.headers.get("x-tuff-webhook-token", "").strip()
    if not raw_token:
        raise HTTPException(status_code=401, detail="Missing X-Tuff-Webhook-Token header.")

    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    lookup = _lookup_webhook_token(db, token_hash)
    if lookup is None:
        raise HTTPException(status_code=401, detail="Invalid webhook token.")

    owner_uid, connection_id, pinned_topic_arn = lookup
    bind_rls_user(db, owner_uid)

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Request body must be JSON.")

    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object.")

    if not verify_sns_message(payload):
        raise HTTPException(status_code=401, detail="Invalid SNS message signature.")

    topic_arn = payload.get("TopicArn")
    if not isinstance(topic_arn, str) or not topic_arn.strip():
        raise HTTPException(status_code=400, detail="Missing SNS TopicArn.")
    topic_arn = topic_arn.strip()

    if pinned_topic_arn and pinned_topic_arn != topic_arn:
        raise HTTPException(status_code=403, detail="SNS TopicArn does not match this connection.")

    conn = (
        db.query(AwsConnection)
        .filter(AwsConnection.id == connection_id, AwsConnection.user_id == owner_uid)
        .first()
    )
    if conn is None:
        raise HTTPException(status_code=401, detail="Invalid webhook token.")

    try:
        if payload.get("Type") == "SubscriptionConfirmation":
            subscribe_url = payload.get("SubscribeURL")
            if not subscribe_url or not (is_strict_sns_url(subscribe_url) or is_trusted_sns_url(subscribe_url)):
                logger.warning("Refusing SNS confirmation for untrusted URL")
                raise HTTPException(status_code=400, detail="Untrusted SNS confirmation URL.")

            with httpx.Client(timeout=10.0, follow_redirects=False) as client:
                confirm_resp = client.get(subscribe_url)
                confirm_resp.raise_for_status()

            if not conn.webhook_topic_arn:
                conn.webhook_topic_arn = topic_arn
                db.commit()
            logger.info("Confirmed SNS subscription for user %s connection %s", owner_uid, connection_id)
            return {"status": "confirmed", "topic_arn": topic_arn}

        message_id = payload.get("MessageId")
        if not isinstance(message_id, str) or not message_id.strip():
            raise HTTPException(status_code=400, detail="Missing SNS MessageId.")
        message_id = message_id.strip()

        existing_evt = db.get(AwsWebhookEvent, message_id)
        if existing_evt is not None:
            return {"status": "duplicate", "message_id": message_id}

        if not conn.webhook_topic_arn:
            conn.webhook_topic_arn = topic_arn

        db.add(AwsWebhookEvent(message_id=message_id, user_id=owner_uid))

        message = payload.get("Message")
        event = payload
        if isinstance(message, str):
            try:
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
        elif event_name == "DeleteNatGateway":
            deleted_resource_ids.append(request_parameters.get("natGatewayId"))
        elif event_name == "ReleaseAddress":
            deleted_resource_ids.append(request_parameters.get("allocationId"))

        deleted_resource_ids = [r for r in deleted_resource_ids if isinstance(r, str) and r]
        if not deleted_resource_ids:
            db.commit()
            return {"status": "ignored", "reason": "Not a recognized deletion event"}

        logger.info("Resources %s deleted in AWS; pruning findings for %s", deleted_resource_ids, owner_uid)

        log_query = db.query(InfrastructureLog).filter(InfrastructureLog.user_id == owner_uid)
        if conn.role_arn:
            log_query = log_query.filter(InfrastructureLog.role_arn == conn.role_arn)
        recent_logs = log_query.order_by(desc(InfrastructureLog.timestamp)).limit(50).all()

        deleted = set(deleted_resource_ids)
        updated_count = 0
        for log in recent_logs:
            original_findings = log.findings or []
            new_findings = [f for f in original_findings if f.get("id") not in deleted]
            if len(new_findings) != len(original_findings):
                log.findings = new_findings
                log.findings_count = len(new_findings)
                updated_count += 1

        db.commit()
        if updated_count:
            logger.info("Updated %s infrastructure logs from AWS events", updated_count)
        return {"status": "success", "updated_logs": updated_count, "message_id": message_id}

    except IntegrityError:
        _safe_rollback(db)
        return {"status": "duplicate", "message_id": payload.get("MessageId")}
    except HTTPException:
        _safe_rollback(db)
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
    current_user: dict = Depends(rate_limit(30, 60, "aws-onboarding")),
    db: Session = Depends(get_tenant_db),
):
    """Return the user's server-generated ExternalId, CloudFormation & Terraform templates, Quick-Create URL, and saved IAM connections."""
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
        terraform_module = (
            build_terraform_onboarding_module(external_id, tuff_account_id)
            if tuff_account_id
            else ""
        )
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
            "terraform_module": terraform_module,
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
    current_user: dict = Depends(rate_limit(20, 300, "aws-connection")),
    db: Session = Depends(get_tenant_db),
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
    db: Session = Depends(get_tenant_db),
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
    db: Session = Depends(get_tenant_db),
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


@app.post("/api/aws/connection/{connection_id}/webhook-token")
def rotate_aws_webhook_token(
    connection_id: int,
    current_user: dict = Depends(rate_limit(10, 300, "aws-webhook-token")),
    db: Session = Depends(get_tenant_db),
):
    """Generate (or rotate) a per-connection SNS webhook token; returns the raw token once."""
    uid = current_user["uid"]
    try:
        conn = (
            db.query(AwsConnection)
            .filter(AwsConnection.id == connection_id, AwsConnection.user_id == uid)
            .first()
        )
        if conn is None:
            raise HTTPException(status_code=404, detail="AWS connection not found.")
        raw_token = secrets.token_urlsafe(32)
        conn.webhook_token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        conn.webhook_topic_arn = None
        conn.webhook_created_at = utcnow()
        db.commit()
        db.refresh(conn)
        return JSONResponse(content={
            "status": "success",
            "connection_id": conn.id,
            "webhook_token": raw_token,
            "header": "X-Tuff-Webhook-Token",
            "created_at": format_datetime(conn.webhook_created_at),
        })
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to rotate AWS webhook token for connection %s", connection_id)
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not generate webhook token.")


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def _scan_region(creds: dict, region: str) -> list:
    engine = _build_aws_engine(creds, region)
    return engine.execute_full_scan(include_global=False)


def _scan_global_resources(creds: dict) -> list:
    """Account-scoped checks that must run once per analyze, not per region."""
    engine = _build_aws_engine(creds, "us-east-1")
    findings: list = []
    for method_name, label in (
        ("scan_public_s3", "S3 exposure"),
        ("scan_s3_hardening", "S3 hardening"),
    ):
        scanner = getattr(engine, method_name, None)
        if not callable(scanner):
            continue
        try:
            findings.extend(scanner() or [])
        except Exception as e:
            logger.warning("Global %s scan failed: %s", label, _redact_secrets_in_text(str(e)))
    return findings


def _list_enabled_regions(creds: dict) -> list:
    from scan_runner import list_enabled_regions

    return list_enabled_regions(creds, engine_builder=lambda c, r, db=None: _build_aws_engine(c, r))


def _notify_critical_security_drift(db: Session, uid: str, role_arn: Optional[str]) -> None:
    """Best-effort dispatch to enabled channels when critical security drift appears."""
    try:
        logs = (
            db.query(InfrastructureLog)
            .filter(
                InfrastructureLog.user_id == uid,
                InfrastructureLog.role_arn == role_arn,
                InfrastructureLog.status.in_(["completed", "partial"]),
            )
            .order_by(InfrastructureLog.timestamp.desc(), InfrastructureLog.id.desc())
            .limit(2)
            .all()
        )
        if len(logs) < 2:
            return
        drift = _compute_scan_drift(logs)
        critical_drifts = [
            f
            for f in drift.get("new_findings", [])
            if _is_security_drift_finding(f)
            and str(f.get("severity") or "").strip().lower() == "critical"
        ]
        if not critical_drifts:
            return
        channels = (
            db.query(NotificationChannel)
            .filter(NotificationChannel.user_id == uid, NotificationChannel.enabled == True)  # noqa: E712
            .all()
        )
        if not channels:
            return
        summary = (
            f"Critical security drift detected ({len(critical_drifts)} new finding(s)) "
            f"in scan {logs[0].scan_id}."
        )
        lines = [
            f"- {f.get('res_type', 'Resource')} `{f.get('id', '?')}`: {f.get('issue', 'Critical Drift')}"
            for f in critical_drifts[:5]
        ]
        slack_payload = {"text": summary + "\n" + "\n".join(lines)}
        discord_payload = {"content": summary + "\n" + "\n".join(lines)}
        html_body = (
            f"<h3>{html.escape(summary)}</h3><ul>"
            + "".join(
                f"<li><strong>{html.escape(str(f.get('res_type', 'Resource')))}</strong> "
                f"<code>{html.escape(str(f.get('id', '?')))}</code>: "
                f"{html.escape(str(f.get('issue', 'Critical Drift')))}</li>"
                for f in critical_drifts[:5]
            )
            + "</ul>"
        )
        text_body = summary + "\n" + "\n".join(lines)
        for ch in channels:
            _deliver_channel_message(
                ch,
                subject="Tuff Critical Security Drift Alert",
                slack_payload=slack_payload,
                discord_payload=discord_payload,
                html_body=html_body,
                text_body=text_body,
            )
    except Exception:
        logger.warning("Critical security drift notification dispatch failed for %s", uid)


@app.post("/api/analyze")
def analyze_infrastructure(
    request: ScanRequest,
    current_user: dict = Depends(rate_limit(6, 300, "analyze")),
    db: Session = Depends(get_tenant_db),
):
    user_id = current_user["uid"]
    creds = _resolve_aws_credentials(db, user_id, request)

    def _app_engine_builder(c: dict, reg: str, db: Optional[Session] = None) -> AWSEngine:
        if c.get("role_arn"):
            return AWSEngine(
                region=reg,
                role_arn=c["role_arn"],
                external_id=c.get("external_id", ""),
                db=db,
            )
        return AWSEngine(
            aws_access_key=c.get("aws_access_key", ""),
            aws_secret_key=c.get("aws_secret_key", ""),
            region_name=reg,
            db=db,
        )

    use_region_override = _scan_region if _scan_region is not _DEFAULT_SCAN_REGION_REF else None
    use_global_override = _scan_global_resources if _scan_global_resources is not _DEFAULT_SCAN_GLOBAL_REF else None

    try:
        result = execute_scan(
            db,
            user_id,
            None,
            request.region,
            use_ai=request.use_ai,
            services=request.services,
            creds=creds,
            region_scanner=use_region_override,
            global_scanner=use_global_override,
            engine_builder=_app_engine_builder,
            ai_is_configured=ai_configured,
            ai_explainer=explain_finding,
        )
        _notify_critical_security_drift(db, user_id, result.get("role_arn"))
        response_payload = {
            k: v
            for k, v in result.items()
            if k not in {"stored_findings", "role_arn"}
        }
        return JSONResponse(content=response_payload)
    except QuotaExhaustedError as exc:
        raise HTTPException(status_code=402, detail={
            "code": "TUFF_CREDITS_EXHAUSTED",
            "message": str(exc),
        })
    except AiUnavailableError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    except AllRegionsFailedError as exc:
        friendly = (
            _humanize_aws_error(exc.first_error, action="scan")
            if exc.first_error is not None
            else str(exc)
        )
        raise HTTPException(status_code=400, detail=friendly)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Core infrastructure analysis failed for user %s", user_id)
        if _is_fatal_aws_auth_error(exc):
            raise HTTPException(status_code=400, detail=_humanize_aws_error(exc, action="scan"))
        raise HTTPException(
            status_code=500,
            detail="We couldn't finish scanning your AWS account right now. Please try again in a moment.",
        )


_DEFAULT_SCAN_REGION_REF = _scan_region
_DEFAULT_SCAN_GLOBAL_REF = _scan_global_resources


def _build_finding_payload(finding: dict, analysis: dict, requested_region: str) -> dict:
    from scan_runner import build_finding_payload

    return build_finding_payload(finding, analysis, requested_region)


def _build_minimal_finding(finding: dict, analysis: dict) -> dict:
    from scan_runner import build_stored_finding

    return build_stored_finding(finding, analysis)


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


def _run_preflight_check(aws_engine: AWSEngine, action_type: str, resource_id: str) -> None:
    if action_type in {"stop_instance", "scale_instance"}:
        aws_engine.assert_instance_stoppable(resource_id)
    elif action_type == "delete_instance":
        aws_engine.assert_instance_terminable(resource_id)
    elif action_type == "delete_volume":
        aws_engine.assert_volume_deletable(resource_id)
    elif action_type == "stop_rds":
        aws_engine.assert_rds_stoppable(resource_id)


@app.post("/api/execute/confirm")
def confirm_remediation(
    request: ExecuteConfirmRequest,
    current_user: dict = Depends(rate_limit(30, 300, "execute-confirm")),
    db: Session = Depends(get_tenant_db),
):
    """Run read-only preflight checks and issue a single-use 5-minute confirmation token."""
    user_id = current_user["uid"]
    artifacts = generate_remediation_artifacts(_finding_for_execute_request(request))

    if is_destructive(request.action_type):
        _require_feature(db, user_id, "destructive_remediation")
        if not _is_live_destructive_allowed():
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

    creds = _resolve_aws_credentials(db, user_id, request)
    try:
        aws_engine = _build_aws_engine(creds, request.region)
        _run_preflight_check(aws_engine, request.action_type, request.resource_id)
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("Preflight check failed for %s on %s", request.action_type, request.resource_id)
        raise HTTPException(status_code=502, detail=_humanize_aws_error(exc, action="execute"))

    issued = issue_confirmation(
        db,
        user_id=user_id,
        resource_id=request.resource_id,
        region=request.region,
        action_type=request.action_type,
        target_type=request.target_type,
        connection_id=creds.get("connection_id"),
        scan_id=request.scan_id,
    )
    return JSONResponse(content={
        "status": "confirmed",
        **issued,
        "artifacts": artifacts,
    })


@app.post("/api/execute")
def execute_remediation(
    request: ExecuteRequest,
    current_user: dict = Depends(rate_limit(30, 300, "execute")),
    db: Session = Depends(get_tenant_db),
):
    user_id = current_user["uid"]
    creds = _resolve_aws_credentials(db, user_id, request)
    artifacts = generate_remediation_artifacts(_finding_for_execute_request(request))

    if is_destructive(request.action_type):
        logger.warning(
            "Destructive action requested: user=%s action=%s resource=%s region=%s dry_run=%s",
            user_id, request.action_type, request.resource_id, request.region, request.dry_run,
        )
        if not request.dry_run:
            _require_feature(db, user_id, "destructive_remediation")
            if not _is_live_destructive_allowed():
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

    if not request.dry_run:
        if is_destructive(request.action_type) and request.confirm_resource_id != request.resource_id:
            raise HTTPException(
                status_code=400,
                detail="For destructive actions, confirm_resource_id must exactly match resource_id.",
            )
        if not request.confirmation_token:
            raise HTTPException(
                status_code=400,
                detail="A single-use confirmation_token from /api/execute/confirm is required.",
            )
        try:
            consume_confirmation(
                db,
                token=request.confirmation_token,
                user_id=user_id,
                resource_id=request.resource_id,
                region=request.region,
                action_type=request.action_type,
                target_type=request.target_type,
                connection_id=creds.get("connection_id"),
            )
        except ConfirmationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        logger.info(
            "Execution command %s for %s (user %s dry_run=%s)",
            request.action_type, request.resource_id, user_id, request.dry_run,
        )
        aws_engine = _build_aws_engine(creds, request.region)
        resource_id = request.resource_id

        if request.dry_run:
            _run_preflight_check(aws_engine, request.action_type, resource_id)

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
            target_type = request.target_type or "t3.micro"
            logger.info("Stopping %s for async rightsizing to %s", resource_id, target_type)
            ec2.stop_instances(InstanceIds=[resource_id])
            job_id = str(uuid.uuid4())
            msg = f"Stopping {resource_id} before resizing to {target_type}."
            job = RemediationJob(
                id=job_id,
                user_id=user_id,
                connection_id=creds.get("connection_id"),
                resource_id=resource_id,
                region=request.region,
                action_type="scale_instance",
                target_type=target_type,
                status="stopping",
                message=msg,
            )
            db.add(job)
            db.commit()
            db.refresh(job)
            return JSONResponse(
                status_code=202,
                content={
                    "status": "stopping",
                    "job_id": job.id,
                    "resource_id": resource_id,
                    "region": request.region,
                    "action_type": "scale_instance",
                    "target_type": target_type,
                    "message": msg,
                    "artifacts": artifacts,
                    "timestamp": format_datetime(job.created_at),
                },
            )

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
            connection_id=creds.get("connection_id"),
            role_arn=creds.get("role_arn") or None,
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
        raise
    except Exception as e:
        logger.exception("Execution failed on resource %s", request.resource_id)
        _safe_rollback(db)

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
                    connection_id=creds.get("connection_id"),
                    role_arn=creds.get("role_arn") or None,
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


@app.get("/api/execute/jobs/{job_id}")
def get_remediation_job(
    job_id: str,
    current_user: dict = Depends(rate_limit(60, 60, "execute-job")),
    db: Session = Depends(get_tenant_db),
):
    """Poll and advance an asynchronous remediation job (e.g. EC2 resize)."""
    uid = current_user["uid"]
    job = (
        db.query(RemediationJob)
        .filter(RemediationJob.id == job_id, RemediationJob.user_id == uid)
        .first()
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Remediation job not found.")

    if job.status not in {"completed", "failed"} and job.action_type == "scale_instance":
        conn = None
        if job.connection_id is not None:
            conn = (
                db.query(AwsConnection)
                .filter(AwsConnection.id == job.connection_id, AwsConnection.user_id == uid)
                .first()
            )
        if conn is None:
            conn = _active_connection(db, uid)
        if conn is not None and conn.role_arn:
            creds = {
                "role_arn": conn.role_arn,
                "external_id": conn.external_id or "",
                "aws_access_key": "",
                "aws_secret_key": "",
            }
            try:
                aws_engine = _build_aws_engine(creds, job.region)
                ec2 = aws_engine.client("ec2")
                resp = ec2.describe_instances(InstanceIds=[job.resource_id])
                reservations = resp.get("Reservations") or []
                instances = reservations[0].get("Instances") or [] if reservations else []
                state = (instances[0].get("State") or {}).get("Name") if instances else "terminated"
                target_type = job.target_type or "t3.micro"

                if job.status == "stopping":
                    if state == "stopped":
                        ec2.modify_instance_attribute(
                            InstanceId=job.resource_id,
                            InstanceType={"Value": target_type},
                        )
                        ec2.start_instances(InstanceIds=[job.resource_id])
                        job.status = "starting"
                        job.message = f"Resized {job.resource_id} to {target_type}; starting instance."
                        job.updated_at = utcnow()
                        db.commit()
                    elif state in {"terminated", "shutting-down"}:
                        job.status = "failed"
                        job.message = f"Instance {job.resource_id} entered unexpected state '{state}'."
                        job.updated_at = utcnow()
                        db.commit()
                elif job.status == "starting":
                    if state == "running":
                        job.status = "completed"
                        job.message = f"Resized instance {job.resource_id} to {target_type} and restarted it."
                        job.updated_at = utcnow()
                        db.add(
                            ExecutionLog(
                                user_id=uid,
                                connection_id=conn.id,
                                role_arn=conn.role_arn,
                                resource_id=job.resource_id,
                                action_type="scale_instance",
                                result={
                                    "status": "success",
                                    "message": job.message,
                                    "timestamp": format_datetime(utcnow()),
                                },
                                execution_status="success",
                            )
                        )
                        db.commit()
                    elif state in {"terminated", "shutting-down"}:
                        job.status = "failed"
                        job.message = f"Instance {job.resource_id} entered unexpected state '{state}'."
                        job.updated_at = utcnow()
                        db.commit()
            except Exception as exc:
                logger.warning("Failed advancing remediation job %s: %s", job.id, _redact_secrets_in_text(str(exc)))
                _safe_rollback(db)

    return {
        "job_id": job.id,
        "status": job.status,
        "resource_id": job.resource_id,
        "region": job.region,
        "action_type": job.action_type,
        "target_type": job.target_type,
        "message": job.message,
        "created_at": format_datetime(job.created_at),
        "updated_at": format_datetime(job.updated_at),
    }


@app.post("/api/iam/least-privilege")
def generate_least_privilege_iam_policy(
    request: LeastPrivilegeRequest,
    current_user: dict = Depends(rate_limit(10, 300, "iam")),
    db: Session = Depends(get_tenant_db),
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
    db: Session = Depends(get_tenant_db),
):
    try:
        logs = (
            db.query(
                InfrastructureLog.scan_id,
                InfrastructureLog.region,
                InfrastructureLog.findings_count,
                InfrastructureLog.status,
                InfrastructureLog.timestamp,
                InfrastructureLog.error_message,
            )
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
    db: Session = Depends(get_tenant_db),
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
    db: Session = Depends(get_tenant_db),
):
    """Compare the caller's two most recent completed/partial scans for drift and waste delta."""
    uid = current_user["uid"]
    _require_feature(db, uid, "drift_history")
    try:
        logs = _workspace_scans(db, uid, _active_connection(db, uid)).limit(2).all()
        drift = _compute_scan_drift(logs)
        return JSONResponse(content={"status": "success", **drift})
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to compute scan drift for %s", uid)
        raise HTTPException(status_code=500, detail="Could not compute scan drift.")


_POSTGRES_PORTFOLIO_ROLLUP_SQL = text(
    """
    WITH ranked AS (
        SELECT
            id,
            ROW_NUMBER() OVER (
                PARTITION BY role_arn
                ORDER BY timestamp DESC, id DESC
            ) AS rn
        FROM infrastructure_logs
        WHERE user_id = :uid
          AND role_arn IN :role_arns
          AND status IN ('completed', 'partial')
    ),
    latest AS (
        SELECT
            il.role_arn,
            il.scan_id,
            il.timestamp,
            il.status,
            il.findings
        FROM ranked r
        JOIN infrastructure_logs il ON il.id = r.id
        WHERE r.rn = 1
    )
    SELECT
        l.role_arn,
        l.scan_id,
        l.timestamp,
        l.status,
        COALESCE(
            COUNT(*) FILTER (WHERE json_typeof(elem.value) = 'object'),
            0
        ) AS findings_count,
        COALESCE(
            SUM(
                CASE
                    WHEN json_typeof(elem.value) = 'object'
                         AND json_typeof(elem.value->'cost') = 'number'
                    THEN (elem.value->>'cost')::double precision
                    WHEN json_typeof(elem.value) = 'object'
                         AND json_typeof(elem.value->'cost') = 'string'
                         AND (elem.value->>'cost') ~ '^\\s*[+-]?(\\d+(\\.\\d*)?|\\.\\d+)([eE][+-]?\\d+)?\\s*$'
                    THEN (elem.value->>'cost')::double precision
                    ELSE 0.0
                END
            ),
            0.0
        ) AS monthly_cost,
        COALESCE(
            SUM(
                CASE
                    WHEN json_typeof(elem.value) = 'object'
                         AND json_typeof(elem.value->'save') = 'number'
                    THEN (elem.value->>'save')::double precision
                    WHEN json_typeof(elem.value) = 'object'
                         AND json_typeof(elem.value->'save') = 'string'
                         AND (elem.value->>'save') ~ '^\\s*[+-]?(\\d+(\\.\\d*)?|\\.\\d+)([eE][+-]?\\d+)?\\s*$'
                    THEN (elem.value->>'save')::double precision
                    ELSE 0.0
                END
            ),
            0.0
        ) AS monthly_savings,
        COALESCE(
            COUNT(*) FILTER (
                WHERE json_typeof(elem.value) = 'object'
                  AND LOWER(BTRIM(COALESCE(elem.value->>'severity', ''))) = 'critical'
            ),
            0
        ) AS critical_count
    FROM latest l
    LEFT JOIN LATERAL json_array_elements(
        CASE
            WHEN l.findings IS NOT NULL AND json_typeof(l.findings::json) = 'array'
            THEN l.findings::json
            ELSE '[]'::json
        END
    ) AS elem(value) ON TRUE
    GROUP BY l.role_arn, l.scan_id, l.timestamp, l.status
    """
).bindparams(bindparam("role_arns", expanding=True))


def _safe_finding_float(value) -> float:
    if value is None or value == "":
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _latest_portfolio_rollups(db: Session, uid: str, role_arns: list[str]) -> dict[str, dict]:
    """Return latest completed/partial scan metadata and rollup totals keyed by role_arn."""
    unique_roles = list(dict.fromkeys(r for r in role_arns if r))
    if not unique_roles:
        return {}

    bind = db.get_bind()
    dialect_name = bind.dialect.name if bind is not None else ""

    if dialect_name == "postgresql":
        rows = db.execute(
            _POSTGRES_PORTFOLIO_ROLLUP_SQL,
            {"uid": uid, "role_arns": unique_roles},
        ).all()
        return {
            row.role_arn: {
                "scan_id": row.scan_id,
                "timestamp": row.timestamp,
                "status": row.status,
                "findings_count": int(row.findings_count or 0),
                "monthly_cost": round(float(row.monthly_cost or 0.0), 2),
                "monthly_savings": round(float(row.monthly_savings or 0.0), 2),
                "critical_count": int(row.critical_count or 0),
            }
            for row in rows
        }

    ranked = (
        db.query(
            InfrastructureLog.id.label("id"),
            func.row_number()
            .over(
                partition_by=InfrastructureLog.role_arn,
                order_by=(InfrastructureLog.timestamp.desc(), InfrastructureLog.id.desc()),
            )
            .label("rn"),
        )
        .filter(
            InfrastructureLog.user_id == uid,
            InfrastructureLog.role_arn.in_(unique_roles),
            InfrastructureLog.status.in_(["completed", "partial"]),
        )
        .subquery()
    )
    rows = (
        db.query(
            InfrastructureLog.role_arn,
            InfrastructureLog.scan_id,
            InfrastructureLog.timestamp,
            InfrastructureLog.status,
            InfrastructureLog.findings,
        )
        .join(ranked, InfrastructureLog.id == ranked.c.id)
        .filter(ranked.c.rn == 1)
        .all()
    )

    rollups: dict[str, dict] = {}
    for row in rows:
        raw_findings = row.findings if isinstance(row.findings, list) else []
        findings = [f for f in raw_findings if isinstance(f, dict)]
        rollups[row.role_arn] = {
            "scan_id": row.scan_id,
            "timestamp": row.timestamp,
            "status": row.status,
            "findings_count": len(findings),
            "monthly_cost": round(sum(_safe_finding_float(f.get("cost")) for f in findings), 2),
            "monthly_savings": round(sum(_safe_finding_float(f.get("save")) for f in findings), 2),
            "critical_count": sum(
                1 for f in findings if str(f.get("severity") or "").strip().lower() == "critical"
            ),
        }
    return rollups


@app.get("/api/portfolio/summary")
def get_portfolio_summary(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    """Aggregate latest findings and savings across every connected AWS account (Agency)."""
    uid = current_user["uid"]
    _require_feature(db, uid, "portfolio_rollup")
    connections = (
        db.query(AwsConnection)
        .filter(
            AwsConnection.user_id == uid,
            AwsConnection.role_arn.isnot(None),
            AwsConnection.role_arn != "",
        )
        .order_by(AwsConnection.is_default.desc(), AwsConnection.created_at.asc())
        .all()
    )
    rollups_by_role = (
        _latest_portfolio_rollups(db, uid, [conn.role_arn for conn in connections])
        if connections
        else {}
    )
    accounts = []
    total_findings = 0
    total_monthly_cost = 0.0
    total_monthly_savings = 0.0
    total_critical = 0

    for conn in connections:
        latest = rollups_by_role.get(conn.role_arn)
        acct_findings = latest["findings_count"] if latest else 0
        acct_cost = latest["monthly_cost"] if latest else 0.0
        acct_save = latest["monthly_savings"] if latest else 0.0
        acct_crit = latest["critical_count"] if latest else 0
        total_findings += acct_findings
        total_monthly_cost += acct_cost
        total_monthly_savings += acct_save
        total_critical += acct_crit
        accounts.append({
            "connection_id": conn.id,
            "account_alias": conn.account_alias,
            "role_arn": conn.role_arn,
            "region": conn.region,
            "is_default": bool(conn.is_default),
            "latest_scan_id": latest["scan_id"] if latest else None,
            "latest_scan_at": format_datetime(latest["timestamp"]) if latest else None,
            "latest_status": latest["status"] if latest else None,
            "findings_count": acct_findings,
            "monthly_cost": acct_cost,
            "monthly_savings": acct_save,
            "critical_count": acct_crit,
        })

    return {
        "status": "success",
        "total_accounts": len(accounts),
        "total_findings": total_findings,
        "total_monthly_cost": round(total_monthly_cost, 2),
        "total_monthly_savings": round(total_monthly_savings, 2),
        "critical_findings": total_critical,
        "accounts": accounts,
    }


def _serialize_schedule(schedule: ScanSchedule) -> dict:
    return {
        "id": schedule.id,
        "connection_id": schedule.connection_id,
        "cadence": schedule.cadence,
        "regions": schedule.regions or ["us-east-1"],
        "use_ai": bool(schedule.use_ai),
        "send_digest": bool(schedule.send_digest),
        "enabled": bool(schedule.enabled),
        "last_run_at": format_datetime(schedule.last_run_at),
        "next_run_at": format_datetime(schedule.next_run_at),
        "last_status": schedule.last_status,
        "last_error": schedule.last_error,
        "created_at": format_datetime(schedule.created_at),
    }


@app.get("/api/schedules")
def list_scan_schedules(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    uid = current_user["uid"]
    _require_feature(db, uid, "scheduled_scans")
    rows = (
        db.query(ScanSchedule)
        .filter(ScanSchedule.user_id == uid)
        .order_by(ScanSchedule.created_at.desc())
        .all()
    )
    return {"status": "success", "schedules": [_serialize_schedule(r) for r in rows]}


@app.post("/api/schedules")
def create_scan_schedule(
    request: ScanScheduleRequest,
    current_user: dict = Depends(rate_limit(20, 300, "schedules")),
    db: Session = Depends(get_tenant_db),
):
    uid = current_user["uid"]
    _require_feature(db, uid, "scheduled_scans")
    conn = _resolve_owned_connection(db, uid, request.connection_id)
    if not conn or not (conn.role_arn or "").strip():
        raise HTTPException(status_code=400, detail="A connected AWS IAM role is required for scheduled scans.")

    count = db.query(ScanSchedule).filter(ScanSchedule.user_id == uid).count()
    if count >= 25:
        raise HTTPException(status_code=400, detail="You have reached the limit of 25 scan schedules.")

    now = utcnow()
    next_run = now + timedelta(days=1 if request.cadence == "daily" else 7)
    schedule = ScanSchedule(
        id=str(uuid.uuid4()),
        user_id=uid,
        connection_id=conn.id,
        cadence=request.cadence,
        regions=request.regions,
        use_ai=request.use_ai,
        send_digest=request.send_digest,
        enabled=request.enabled,
        next_run_at=next_run,
    )
    db.add(schedule)
    db.commit()
    db.refresh(schedule)
    return {"status": "success", "schedule": _serialize_schedule(schedule)}


@app.delete("/api/schedules/{schedule_id}")
def delete_scan_schedule(
    schedule_id: str,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    uid = current_user["uid"]
    _require_feature(db, uid, "scheduled_scans")
    schedule = (
        db.query(ScanSchedule)
        .filter(ScanSchedule.id == schedule_id, ScanSchedule.user_id == uid)
        .first()
    )
    if schedule is None:
        raise HTTPException(status_code=404, detail="Schedule not found.")
    db.delete(schedule)
    db.commit()
    return {"status": "success", "message": "Schedule deleted."}


@app.post("/api/internal/scheduled-scans/run")
def run_internal_scheduled_scans(
    _: None = Depends(_verify_admin_secret),
    __: None = Depends(_ip_rate_limit(10, 60, "internal-scheduled-scans")),
):
    """Trigger batch execution of all due scheduled scans (admin/cron secret required)."""
    from scheduled_scan import run_all_eligible_scans

    return run_all_eligible_scans()


@app.get("/api/logs/execution")
def get_execution_logs(
    limit: int = Query(50, ge=1, le=200),
    connection_id: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    try:
        query = db.query(ExecutionLog).filter(ExecutionLog.user_id == current_user["uid"])
        if connection_id is not None:
            query = query.filter(ExecutionLog.connection_id == connection_id)
        logs = query.order_by(ExecutionLog.timestamp.desc()).limit(limit).all()
        return JSONResponse(content={
            "status": "success",
            "logs": [
                {
                    "id": log.id,
                    "resource_id": log.resource_id,
                    "action_type": log.action_type,
                    "status": log.execution_status,
                    "connection_id": log.connection_id,
                    "role_arn": log.role_arn,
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
                    "cloudwatch:GetMetricData",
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
    db: Session = Depends(get_tenant_db),
):
    user_id = current_user["uid"]
    _require_feature(db, user_id, "alerts")
    conn = _resolve_owned_connection(db, user_id, request.connection_id)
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
            connection_id=conn.id if conn else None,
            role_arn=conn.role_arn if conn else None,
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
                "connection_id": alert_config.connection_id,
                "role_arn": alert_config.role_arn,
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
    connection_id: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    uid = current_user["uid"]
    _require_feature(db, uid, "alerts")
    try:
        query = db.query(AlertConfig).filter(
            AlertConfig.active == True, AlertConfig.user_id == uid  # noqa: E712
        )
        if connection_id is not None:
            query = query.filter(AlertConfig.connection_id == connection_id)
        configs = query.order_by(AlertConfig.created_at.desc()).all()
        return JSONResponse(content={
            "status": "success",
            "configs": [
                {
                    "id": c.id,
                    "resourceType": c.resource_type,
                    "metric": c.metric,
                    "threshold": c.threshold,
                    "thresholdType": c.threshold_type,
                    "connection_id": c.connection_id,
                    "role_arn": c.role_arn,
                    "created_at": format_datetime(c.created_at),
                }
                for c in configs
            ],
        })
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to retrieve alert configs")
        raise HTTPException(status_code=500, detail="Could not load your alerts.")


@app.delete("/api/alerts/config/{config_id}")
def delete_alert_config(
    config_id: str,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    uid = current_user["uid"]
    _require_feature(db, uid, "alerts")
    try:
        config = (
            db.query(AlertConfig)
            .filter(AlertConfig.id == config_id, AlertConfig.user_id == uid)
            .first()
        )
        if not config:
            raise HTTPException(status_code=404, detail="Alert not found.")

        config.active = False
        db.commit()
        logger.info("Alert config deactivated: %s", config_id)
        return JSONResponse(content={"status": "success", "message": "Alert removed."})
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to delete alert config")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not remove the alert.")


def _notify_alert_breaches(db: Session, uid: str, triggered: list[TriggeredAlert]) -> None:
    if not triggered:
        return
    try:
        channels = (
            db.query(NotificationChannel)
            .filter(NotificationChannel.user_id == uid, NotificationChannel.enabled == True)  # noqa: E712
            .all()
        )
        if not channels:
            return
        summary = f"Tuff Alert: {len(triggered)} threshold breach(es) triggered."
        lines = [
            f"- `{a.resource_id}` ({a.resource_type}): {a.metric}={a.value} ({a.condition} {a.threshold})"
            for a in triggered[:10]
        ]
        text_body = summary + "\n" + "\n".join(lines)
        slack_payload = {"text": text_body}
        discord_payload = {"content": text_body}
        html_body = (
            f"<h3>{html.escape(summary)}</h3><ul>"
            + "".join(
                f"<li><code>{html.escape(a.resource_id)}</code> "
                f"({html.escape(a.resource_type)}): {html.escape(a.metric)}={a.value} "
                f"({html.escape(a.condition)} {a.threshold})</li>"
                for a in triggered[:10]
            )
            + "</ul>"
        )
        for ch in channels:
            _deliver_channel_message(
                ch,
                subject=summary,
                slack_payload=slack_payload,
                discord_payload=discord_payload,
                html_body=html_body,
                text_body=text_body,
            )
    except Exception:
        logger.warning("Alert breach notification dispatch failed for %s", uid)


@app.post("/api/alerts/evaluate")
def evaluate_alerts(
    request: AlertEvaluateRequest,
    current_user: dict = Depends(rate_limit(30, 300, "alerts-evaluate")),
    db: Session = Depends(get_tenant_db),
):
    user_id = current_user["uid"]
    _require_feature(db, user_id, "alerts")
    conn = _resolve_owned_connection(db, user_id, request.connection_id)
    try:
        query = db.query(AlertConfig).filter(
            AlertConfig.user_id == user_id, AlertConfig.active == True  # noqa: E712
        )
        if conn is not None:
            query = query.filter(AlertConfig.connection_id == conn.id)
        configs = query.all()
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
            for item in request.findings:
                resource_id = item.id
                finding_type = item.type or ""
                if not resource_id or config.resource_type not in finding_type:
                    continue

                raw_val = getattr(item, config.metric, None)
                metric_value = _parse_metric(raw_val)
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
                    continue
                recent_keys.add(key)

                record = TriggeredAlert(
                    user_id=user_id,
                    connection_id=config.connection_id or (conn.id if conn else None),
                    role_arn=config.role_arn or (conn.role_arn if conn else None),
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
        if triggered_alerts:
            _notify_alert_breaches(db, user_id, triggered_alerts)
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
                    "connection_id": record.connection_id,
                    "timestamp": format_datetime(record.timestamp),
                }
                for record in triggered_alerts
            ],
        })
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to evaluate alerts")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not evaluate your alerts.")


@app.get("/api/alerts/triggered")
def get_triggered_alerts(
    limit: int = Query(100, ge=1, le=500),
    connection_id: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    uid = current_user["uid"]
    _require_feature(db, uid, "alerts")
    try:
        query = db.query(TriggeredAlert).filter(TriggeredAlert.user_id == uid)
        if connection_id is not None:
            query = query.filter(TriggeredAlert.connection_id == connection_id)
        alerts = query.order_by(TriggeredAlert.timestamp.desc()).limit(limit).all()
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
                    "connection_id": alert.connection_id,
                    "timestamp": format_datetime(alert.timestamp),
                }
                for alert in alerts
            ],
        })
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to retrieve triggered alerts")
        raise HTTPException(status_code=500, detail="Could not load alert history.")


# ---------------------------------------------------------------------------
# AI helpers & action log
# ---------------------------------------------------------------------------


def _deterministic_humanize(explanation: str, business_impact: str, recommended_action: str) -> str:
    parts = [p.strip() for p in (explanation, business_impact, recommended_action) if (p or "").strip()]
    return " ".join(parts) if parts else "Review this finding and apply the recommended remediation."


@app.post("/api/humanize")
def humanize(
    request: HumanizeRequest,
    current_user: dict = Depends(rate_limit(30, 300, "humanize")),
    db: Session = Depends(get_tenant_db),
):
    uid = current_user["uid"]
    _ensure_user(db, uid)
    if not ai_configured():
        return JSONResponse(content={
            "status": "success",
            "humanized_text": _deterministic_humanize(
                request.explanation, request.business_impact, request.recommended_action
            ),
            "fallback": True,
            "reason": "ai_unconfigured",
        })

    reserved, month = reserve_ai_quota(db, uid, 1)
    if reserved <= 0:
        return JSONResponse(content={
            "status": "success",
            "humanized_text": _deterministic_humanize(
                request.explanation, request.business_impact, request.recommended_action
            ),
            "fallback": True,
            "reason": "quota_exhausted",
        })

    try:
        humanized_text = humanize_insight(
            request.explanation, request.business_impact, request.recommended_action
        )
        return JSONResponse(content={"status": "success", "humanized_text": humanized_text})
    except Exception:
        refund_ai_quota(db, uid, reserved, month)
        logger.exception("Failed to humanize insight for %s", uid)
        return JSONResponse(content={
            "status": "success",
            "humanized_text": _deterministic_humanize(
                request.explanation, request.business_impact, request.recommended_action
            ),
            "fallback": True,
            "reason": "provider_error",
        })


@app.post("/api/action-logs")
def save_action_log(
    request: ActionLogRequest,
    current_user: dict = Depends(rate_limit(60, 300, "action-logs")),
    db: Session = Depends(get_tenant_db),
):
    user_id = current_user["uid"]
    conn = _resolve_owned_connection(db, user_id, request.connection_id)
    try:
        existing_count = db.query(ActionLog).filter(ActionLog.user_id == user_id).count()
        if existing_count >= MAX_ACTION_LOGS_PER_USER:
            raise HTTPException(
                status_code=400,
                detail=f"You have reached the limit of {MAX_ACTION_LOGS_PER_USER} action log entries.",
            )
        log_id = str(uuid.uuid4())
        expires_at = request.expires_at
        if expires_at is not None and expires_at.tzinfo is not None:
            expires_at = expires_at.astimezone(timezone.utc).replace(tzinfo=None)
        db.add(
            ActionLog(
                id=log_id,
                user_id=user_id,
                connection_id=conn.id if conn else None,
                role_arn=conn.role_arn if conn else None,
                resource_id=request.resource_id,
                action=request.action,
                resource_type=request.resource_type,
                reason=request.reason.strip() if request.reason else None,
                expires_at=expires_at,
            )
        )
        db.commit()
        return JSONResponse(content={
            "status": "success",
            "log_id": log_id,
            "timestamp": format_datetime(utcnow()),
            "expires_at": format_datetime(expires_at),
        })
    except HTTPException:
        raise
    except Exception:
        logger.exception("Failed to save action log")
        _safe_rollback(db)
        raise HTTPException(status_code=500, detail="Could not record that action.")


@app.get("/api/action-logs")
def get_action_logs(
    limit: int = Query(100, ge=1, le=500),
    connection_id: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    try:
        query = db.query(ActionLog).filter(ActionLog.user_id == current_user["uid"])
        if connection_id is not None:
            query = query.filter(ActionLog.connection_id == connection_id)
        logs = query.order_by(ActionLog.timestamp.desc()).limit(limit).all()
        return JSONResponse(content={
            "status": "success",
            "logs": [
                {
                    "id": log.id,
                    "resource_id": log.resource_id,
                    "action": log.action,
                    "type": log.resource_type,
                    "connection_id": log.connection_id,
                    "role_arn": log.role_arn,
                    "reason": log.reason,
                    "expires_at": format_datetime(log.expires_at),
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


def _decrypt_channel_target(channel: NotificationChannel) -> str:
    if channel.webhook_url_encrypted:
        return decrypt_secret(channel.webhook_url_encrypted)
    return (channel.webhook_url or "").strip()


def _channel_preview(channel: NotificationChannel) -> str:
    if channel.webhook_url_preview:
        return channel.webhook_url_preview
    raw = ""
    try:
        raw = _decrypt_channel_target(channel)
    except CryptoError:
        return "***"
    if channel.channel_type == "email":
        return mask_email(raw)
    return mask_webhook_url(raw)


def _serialize_notification_channel(channel: NotificationChannel) -> dict:
    return {
        "id": channel.id,
        "channel_type": channel.channel_type,
        "webhook_url_preview": _channel_preview(channel),
        "enabled": bool(channel.enabled),
        "connection_id": channel.connection_id,
        "role_arn": channel.role_arn,
        "created_at": format_datetime(channel.created_at),
    }


def _deliver_channel_message(
    channel: NotificationChannel,
    *,
    subject: str,
    slack_payload: dict,
    discord_payload: dict,
    html_body: str,
    text_body: str,
) -> bool:
    try:
        target = _decrypt_channel_target(channel)
        if not target:
            return False
        if channel.channel_type == "email":
            result = send_email(target, subject, html_body, text_body)
            return bool(result.get("sent"))
        payload = discord_payload if channel.channel_type == "discord" else slack_payload
        resp = safe_post_json(
            target, payload, timeout=10.0, channel_type=channel.channel_type
        )
        if resp.status_code < 400:
            return True
        logger.warning(
            "Webhook delivery failed for channel %s (status=%s)",
            channel.id, resp.status_code,
        )
        return False
    except Exception as exc:
        logger.warning(
            "Notification delivery errored for channel %s (%s)",
            channel.id, type(exc).__name__,
        )
        return False


def _build_digest_html_and_text(
    log: Optional[InfrastructureLog],
    drift: Optional[dict] = None,
) -> tuple[str, str, str]:
    findings = (log.findings or []) if log and isinstance(log.findings, list) else []
    total_savings = round(
        sum(float(f.get("save") or 0) for f in findings if isinstance(f, dict)), 2
    )
    region = log.region if log else "N/A"
    scan_id = log.scan_id if log else "none"
    subject = f"Tuff FinOps Digest — {len(findings)} finding(s), ${total_savings:.2f}/mo est. savings"
    lines = [
        f"Tuff Drift Digest | Scan: {scan_id} | Region: {region}",
        f"Findings: {len(findings)} | Est. Monthly Savings: ${total_savings:.2f}",
    ]
    if drift and drift.get("has_comparison"):
        lines.append(
            f"New findings: {drift['new_findings_count']} | "
            f"Security drift: {drift['new_security_drift_count']} | "
            f"Resolved: {drift['resolved_findings_count']} | "
            f"Monthly waste delta: ${float(drift.get('waste_delta') or 0):.2f}"
        )
    for f in findings[:5]:
        if isinstance(f, dict):
            lines.append(
                f"- {f.get('res_type', 'Resource')} {f.get('id', '?')} "
                f"({f.get('severity', 'medium')}): {f.get('issue', 'Finding')} "
                f"[save ${float(f.get('save') or 0):.2f}/mo]"
            )
    text_body = "\n".join(lines)
    items_html = "".join(
        f"<li><strong>{html.escape(str(f.get('res_type', 'Resource')))}</strong> "
        f"<code>{html.escape(str(f.get('id', '?')))}</code> "
        f"({html.escape(str(f.get('severity', 'medium')))}) — "
        f"{html.escape(str(f.get('issue', 'Finding')))} "
        f"(${float(f.get('save') or 0):.2f}/mo)</li>"
        for f in findings[:5]
        if isinstance(f, dict)
    )
    html_body = (
        f"<h2>Tuff FinOps Drift Digest</h2>"
        f"<p><strong>Scan:</strong> <code>{html.escape(scan_id)}</code> | "
        f"<strong>Region:</strong> {html.escape(region)} | "
        f"<strong>Findings:</strong> {len(findings)} | "
        f"<strong>Est. Monthly Savings:</strong> ${total_savings:.2f}/mo</p>"
        + (f"<ul>{items_html}</ul>" if items_html else "<p>No findings recorded.</p>")
    )
    return subject, html_body, text_body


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
    connection_id: Optional[int] = Query(None),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
):
    """List outbound Slack, Discord, and email notification channels configured by the user."""
    uid = current_user["uid"]
    _require_feature(db, uid, "notifications")
    query = db.query(NotificationChannel).filter(NotificationChannel.user_id == uid)
    if connection_id is not None:
        query = query.filter(NotificationChannel.connection_id == connection_id)
    channels = query.order_by(NotificationChannel.created_at.desc()).all()
    return JSONResponse(content={
        "status": "success",
        "channels": [_serialize_notification_channel(c) for c in channels],
    })


@app.post("/api/integrations/notifications")
def create_notification_channel(
    request: NotificationChannelRequest,
    current_user: dict = Depends(rate_limit(20, 300, "notifications")),
    db: Session = Depends(get_tenant_db),
):
    """Register a validated Slack, Discord, or email channel encrypted at rest."""
    uid = current_user["uid"]
    _require_feature(db, uid, "notifications")

    channel_type = (request.channel_type or "").strip().lower()
    if channel_type not in {"slack", "discord", "email"}:
        raise HTTPException(
            status_code=400,
            detail="channel_type must be one of: slack, discord, email.",
        )

    raw_target = (request.webhook_url or request.target or "").strip()
    if not raw_target:
        raise HTTPException(status_code=400, detail="webhook_url (or target) is required.")

    existing_count = db.query(NotificationChannel).filter(NotificationChannel.user_id == uid).count()
    if existing_count >= MAX_NOTIFICATION_CHANNELS:
        raise HTTPException(
            status_code=400,
            detail=f"You have reached the limit of {MAX_NOTIFICATION_CHANNELS} notification channels.",
        )

    conn = _resolve_owned_connection(db, uid, request.connection_id)

    if channel_type == "email":
        if not _EMAIL_PATTERN.fullmatch(raw_target):
            raise HTTPException(status_code=400, detail="Invalid email address.")
        validated_target = raw_target
        preview = mask_email(validated_target)
    else:
        validated_target = _validate_webhook_url(raw_target, channel_type=channel_type)
        preview = mask_webhook_url(validated_target)

    if crypto_configured():
        encrypted_value = encrypt_secret(validated_target)
        plaintext_value = None
    elif not IS_PRODUCTION:
        encrypted_value = None
        plaintext_value = validated_target
    else:
        raise HTTPException(
            status_code=503,
            detail="Secret encryption key is not configured for notification channels.",
        )

    try:
        channel = NotificationChannel(
            user_id=uid,
            connection_id=conn.id if conn else None,
            role_arn=conn.role_arn if conn else None,
            channel_type=channel_type,
            webhook_url=plaintext_value,
            webhook_url_encrypted=encrypted_value,
            webhook_url_preview=preview,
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
    db: Session = Depends(get_tenant_db),
):
    """Delete a notification channel owned by the authenticated user."""
    uid = current_user["uid"]
    _require_feature(db, uid, "notifications")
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
def send_notification_digest(
    current_user: dict = Depends(rate_limit(10, 300, "notifications-digest")),
    db: Session = Depends(get_tenant_db),
):
    uid = current_user["uid"]
    _require_feature(db, uid, "notifications")
    return JSONResponse(content=_dispatch_digest(db, uid))


def _dispatch_digest(db: Session, uid: str, expected_scan_id: Optional[str] = None) -> dict:
    """Deliver scan digest to enabled channels; returns plain dict (no JSONResponse)."""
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
        return {
            "status": "skipped",
            "sent": 0,
            "failed": 0,
            "scan_id": latest_log.scan_id if latest_log else None,
            "message": "No enabled notification channels configured.",
        }

    drift = _compute_scan_drift(logs)
    slack_payload = _build_digest_payload("slack", latest_log, drift=drift)
    discord_payload = _build_digest_payload("discord", latest_log, drift=drift)
    subject, html_body, text_body = _build_digest_html_and_text(latest_log, drift=drift)
    sent = 0
    failed = 0
    for channel in channels:
        if _deliver_channel_message(
            channel,
            subject=subject,
            slack_payload=slack_payload,
            discord_payload=discord_payload,
            html_body=html_body,
            text_body=text_body,
        ):
            sent += 1
        else:
            failed += 1

    return {
        "status": "success" if sent > 0 or failed == 0 else "partial",
        "sent": sent,
        "failed": failed,
        "scan_id": latest_log.scan_id if latest_log else None,
    }


def _safe_slug(raw: Optional[str]) -> str:
    cleaned = re.sub(r"[^a-z0-9-]+", "-", (raw or "").strip().lower()).strip("-")
    return (cleaned[:64] or "remediation")


def _markdown_fence(content: str) -> str:
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", content or "")), default=0)
    return "`" * max(3, longest + 1)


@app.post("/api/integrations/github/pr")
def create_github_remediation_pr(
    request: GitHubPRRequest,
    current_user: dict = Depends(rate_limit(10, 300, "github_pr")),
    db: Session = Depends(get_tenant_db),
):
    """Open a GitHub PR with a safe remediation proposal under ``.tuff/remediations/*.md``."""
    _require_feature(db, current_user["uid"], "github_pr")
    repo = (request.repo or "").strip()
    if not _GITHUB_REPO_PATTERN.match(repo):
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub repository format. Expected 'owner/repo'.",
        )
    owner_seg, repo_seg = repo.split("/", 1)
    if owner_seg in {".", ".."} or repo_seg in {".", ".."}:
        raise HTTPException(status_code=400, detail="Invalid GitHub repository segments.")

    raw_file_path = (request.file_path or "").strip()
    if (
        not raw_file_path
        or raw_file_path.startswith("/")
        or "\\" in raw_file_path
        or any(ch in raw_file_path for ch in ("%", "?", "#"))
        or any(ch.isspace() or ord(ch) < 32 for ch in raw_file_path)
    ):
        raise HTTPException(status_code=400, detail="Invalid repository file_path.")
    path_segments = raw_file_path.split("/")
    if any(seg in {"", ".", ".."} for seg in path_segments):
        raise HTTPException(status_code=400, detail="Invalid repository file_path segments.")
    if not raw_file_path.lower().endswith((".tf", ".hcl")):
        raise HTTPException(status_code=400, detail="file_path must end with .tf or .hcl.")
    encoded_file_path = "/".join(quote(seg, safe="") for seg in path_segments)

    base_branch = (request.base_branch or "main").strip()
    if not _GITHUB_BRANCH_PATTERN.match(base_branch) or ".." in base_branch:
        raise HTTPException(status_code=400, detail="Invalid base_branch name.")
    encoded_base_branch = "/".join(quote(seg, safe="") for seg in base_branch.split("/"))

    terraform_diff = (request.terraform_diff or "").strip()
    if not terraform_diff:
        raise HTTPException(status_code=400, detail="terraform_diff must not be empty.")

    github_token = (request.github_token or "").strip()
    if not github_token:
        raise HTTPException(status_code=400, detail="github_token is required.")

    branch = (request.branch_name or f"tuff/remediation-{uuid.uuid4().hex[:8]}").strip()
    if not _GITHUB_BRANCH_PATTERN.match(branch) or ".." in branch:
        raise HTTPException(status_code=400, detail="Invalid branch_name.")

    slug = _safe_slug(request.resource_id or path_segments[-1].rsplit(".", 1)[0])
    proposal_path = f".tuff/remediations/{slug}.md"
    encoded_proposal_path = "/".join(quote(seg, safe="") for seg in proposal_path.split("/"))
    fence = _markdown_fence(terraform_diff)
    proposal_content = (
        f"# Tuff FinOps Remediation Proposal\n\n"
        f"- **Target Terraform file:** `{raw_file_path}`\n"
        + (f"- **Resource ID:** `{request.resource_id}`\n" if request.resource_id else "")
        + f"\nReview and apply the proposed HCL change below to `{raw_file_path}`:\n\n"
        f"{fence}diff\n{terraform_diff}\n{fence}\n"
    )

    headers = {
        "Authorization": f"Bearer {github_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    api_base = "https://api.github.com"

    try:
        with httpx.Client(timeout=15.0, follow_redirects=False) as client:
            ref_resp = client.get(
                f"{api_base}/repos/{repo}/git/ref/heads/{encoded_base_branch}",
                headers=headers,
            )
            if ref_resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=_humanize_github_error(ref_resp.status_code, "find that repository or branch"),
                )
            base_sha = ref_resp.json()["object"]["sha"]

            create_ref_resp = client.post(
                f"{api_base}/repos/{repo}/git/refs",
                headers=headers,
                json={"ref": f"refs/heads/{branch}", "sha": base_sha},
            )
            if create_ref_resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=_humanize_github_error(create_ref_resp.status_code, "create a branch"),
                )

            # Verify target .tf/.hcl cleanly (never overwrite or wipe >1 MB files).
            target_resp = client.get(
                f"{api_base}/repos/{repo}/contents/{encoded_file_path}",
                headers=headers,
                params={"ref": branch},
            )
            if target_resp.status_code == 200:
                target_data = target_resp.json()
                size = int(target_data.get("size") or 0)
                if size > MAX_WEBHOOK_BODY_BYTES or not target_data.get("content"):
                    raise HTTPException(
                        status_code=400,
                        detail="Target Terraform file exceeds 1 MB or has empty content payload; refusing modification.",
                    )
            elif target_resp.status_code != 404:
                raise HTTPException(
                    status_code=502,
                    detail=_humanize_github_error(target_resp.status_code, "inspect the target file"),
                )

            existing_proposal = client.get(
                f"{api_base}/repos/{repo}/contents/{encoded_proposal_path}",
                headers=headers,
                params={"ref": branch},
            )
            existing_sha = None
            if existing_proposal.status_code == 200:
                existing_sha = existing_proposal.json().get("sha")

            commit_body: dict = {
                "message": request.title or f"chore(finops): propose Tuff remediation for {raw_file_path}",
                "content": base64.b64encode(proposal_content.encode("utf-8")).decode("ascii"),
                "branch": branch,
            }
            if existing_sha:
                commit_body["sha"] = existing_sha

            put_resp = client.put(
                f"{api_base}/repos/{repo}/contents/{encoded_proposal_path}",
                headers=headers,
                json=commit_body,
            )
            if put_resp.status_code >= 400:
                raise HTTPException(
                    status_code=502,
                    detail=_humanize_github_error(put_resp.status_code, "save the remediation proposal"),
                )

            pr_title = request.title or (
                f"Tuff FinOps Remediation: {request.resource_id}"
                if request.resource_id
                else f"Tuff FinOps Remediation ({raw_file_path})"
            )
            pr_body = (
                f"Automated remediation proposal for `{raw_file_path}` created at `{proposal_path}`.\n\n"
                f"{fence}diff\n{terraform_diff}\n{fence}"
            )
            pr_resp = client.post(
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
                "proposal_path": proposal_path,
            })
    except HTTPException:
        raise
    except Exception:
        logger.exception("GitHub PR creation failed for user %s repo %s", current_user["uid"], repo)
        raise HTTPException(status_code=502, detail="Could not create GitHub pull request.")


def _md_cell(val: object) -> str:
    return str(val or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|")


@app.get("/api/reports/audit")
def export_audit_report(
    format: str = Query("json"),
    brand_name: str = Query("Tuff FinOps", min_length=1, max_length=100),
    logo_url: Optional[str] = Query(None, max_length=512),
    account_alias: Optional[str] = Query(None, max_length=100),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_tenant_db),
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

    validated_logo_url: Optional[str] = None
    if brand_name != "Tuff FinOps" or (logo_url and logo_url.strip()):
        _require_feature(db, uid, "white_label_reports")
    if logo_url and logo_url.strip():
        cleaned_logo = logo_url.strip()
        parsed_logo = urlparse(cleaned_logo)
        if parsed_logo.scheme.lower() != "https" or not parsed_logo.hostname:
            raise HTTPException(status_code=400, detail="logo_url must be a valid https:// URL.")
        validated_logo_url = cleaned_logo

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
            "logo_url": validated_logo_url,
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
            f"# {_md_cell(brand_name)} — Cloud FinOps Audit Report",
            "",
            f"- **Generated:** {generated_at}",
        ]
        if resolved_account_alias:
            lines.append(f"- **Account:** `{_md_cell(resolved_account_alias)}`")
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
                    f"| `{_md_cell(f.get('id', ''))}` | {_md_cell(f.get('res_type', ''))} | {_md_cell(f.get('issue', ''))} "
                    f"| {_md_cell(f.get('severity', ''))} | ${float(f.get('cost') or 0):.2f} "
                    f"| ${float(f.get('save') or 0):.2f} |"
                )
        return PlainTextResponse(content="\n".join(lines), media_type="text/markdown")

    esc = lambda val: html.escape(str(val or ""), quote=True)
    account_header = (
        f" | <strong>Account:</strong> {esc(resolved_account_alias)}"
        if resolved_account_alias
        else ""
    )
    logo_html = (
        f'<img src="{esc(validated_logo_url)}" alt="{esc(brand_name)}" style="max-height:40px;margin-bottom:1rem;" />'
        if validated_logo_url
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
  {logo_html}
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
    return HTMLResponse(
        content=html_doc,
        headers={
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
            "Content-Disposition": 'attachment; filename="tuff-audit-report.html"',
        },
    )


@app.get("/api/health/live")
def health_live():
    """Liveness probe: zero database queries."""
    return {"status": "ok"}


@app.get("/api/health/ready")
def health_ready():
    """Readiness probe: verifies DB initialization and connectivity without triggering DDL."""
    if not db_module._db_initialized:
        return JSONResponse(status_code=503, content={"status": "degraded"})
    try:
        with db_module.SessionLocal() as db:
            db.execute(text("SELECT 1"))
    except Exception:
        logger.warning("Readiness probe failed database ping")
        return JSONResponse(status_code=503, content={"status": "degraded"})
    return {"status": "ok"}


@app.get("/api/health")
def health_check():
    """Public health summary without leaking internal configuration flags."""
    return {
        "status": "healthy",
        "service": "TUFF Backend",
        "version": "1.0.0",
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
