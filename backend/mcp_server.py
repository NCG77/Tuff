#!/usr/bin/env python3
"""Tuff Model Context Protocol (MCP) Server.

Exposes Tuff's Cloud Infrastructure Analysis Engine (cost optimization,
security auditing, AWS resource scanning, and gated remediation) to external
MCP-compliant AI clients over stdio or authenticated streamable-http.
"""

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import uuid
from collections.abc import Callable
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

# Ensure backend directory is in Python path
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from dotenv import load_dotenv  # noqa: E402

# Load backend/.env.local then backend/.env before importing local modules;
# importing `db` below also loads the repository root .env as a fallback
# for DATABASE_URL (e.g., when provisioned via `neon init`).
load_dotenv(os.path.join(_HERE, ".env.local"))
load_dotenv(os.path.join(_HERE, ".env"))

from mcp.server.mcpserver import MCPServer  # noqa: E402
from mcp.types import ToolAnnotations  # noqa: E402

import ai_insights  # noqa: E402
import confirmations  # noqa: E402
import security  # noqa: E402
from aws_engine import AWSEngine, generate_remediation_artifacts  # noqa: E402
from db import (  # noqa: E402
    AwsConnection,
    ExecutionLog,
    InfrastructureLog,
    SessionLocal,
    UserSubscription,
    bind_rls_user,
)
from redaction import redact_secrets_in_text  # noqa: E402
from security import verify_mcp_bearer_token  # noqa: E402

logger = logging.getLogger("tuff.mcp")

# Read-only by default; live AWS mutations require --allow-write or TUFF_MCP_ALLOW_WRITE=true.
ALLOW_WRITE: bool = os.getenv("TUFF_MCP_ALLOW_WRITE", "false").strip().lower() == "true"

# Tenant scope and transport mode per request.
# stdio defaults to local_stdio_user; streamable-http overrides both per request.
_current_tenant_id: ContextVar[str] = ContextVar(
    "_current_tenant_id", default="local_stdio_user"
)
_transport_mode: ContextVar[str] = ContextVar("_transport_mode", default="stdio")

_READ_ONLY_ANNOTATIONS = ToolAnnotations(readOnlyHint=True, destructiveHint=False)
_DESTRUCTIVE_ANNOTATIONS = ToolAnnotations(readOnlyHint=False, destructiveHint=True)

_REGION_PATTERN = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d$")
_RESOURCE_ID_PATTERN = re.compile(r"^[A-Za-z0-9/][A-Za-z0-9._\-/]{0,254}$")
_INSTANCE_TYPE_PATTERN = re.compile(r"^[a-z0-9]+\.[a-z0-9]+$")
_MIN_LIMIT = 1
_MAX_LIMIT = 50
_MAX_RETENTION_DAYS = 3653

# Matches app.py single `ai_explanations_per_month` limit table; legacy "pro" maps to "startup".
_TIER_AI_LIMITS: dict[str, int] = {
    "free": 15,
    "indie": 10_000,
    "startup": 50_000,
    "agency": 200_000,
}
_DESTRUCTIVE_ALLOWED_TIERS = frozenset({"startup", "agency", "pro"})

_SUPPORTED_REMEDIATION_ACTIONS = frozenset(
    {
        "stop_instance",
        "delete_instance",
        "delete_volume",
        "delete_vpc",
        "stop_rds",
        "delete_rds",
        "secure_s3",
        "scale_instance",
        "set_log_retention",
        "release_eip",
        "delete_nat_gateway",
        "revoke_sg_ingress",
    }
)


class _ClientSafeError(ValueError):
    """Validation or precondition error whose redacted message is safe to return."""


def _utcnow_naive() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _is_http_mode() -> bool:
    return _transport_mode.get() == "streamable-http"


def _is_live_destructive_allowed() -> bool:
    return os.getenv("TUFF_ALLOW_LIVE_DESTRUCTIVE", "false").strip().lower() == "true"


def _normalize_tier(raw_tier: str | None) -> str:
    tier = (raw_tier or "free").strip().lower()
    if tier == "pro":
        return "startup"
    return tier if tier in _TIER_AI_LIMITS else "free"


def _sanitize_error(exc: Exception, fallback: str) -> str:
    """Return a client-safe, secret-redacted error message."""
    if isinstance(
        exc, (_ClientSafeError, PermissionError, confirmations.ConfirmationError)
    ):
        return redact_secrets_in_text(str(exc))
    return redact_secrets_in_text(fallback)


def _redact_exc(exc: Exception) -> str:
    """Redact secrets from exception text before logging."""
    return redact_secrets_in_text(str(exc))


# ---------------------------------------------------------------------------
# Input Validation (aligned with backend/app.py)
# ---------------------------------------------------------------------------


def _validate_region(region: str, *, allow_empty: bool = False) -> str:
    cleaned = (region or "").strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise _ClientSafeError(
            "Invalid region: must be a valid AWS region such as us-east-1."
        )
    if not _REGION_PATTERN.match(cleaned):
        raise _ClientSafeError(
            "Invalid region: must be a valid AWS region such as us-east-1."
        )
    return cleaned


def _validate_resource_id(resource_id: str) -> str:
    cleaned = (resource_id or "").strip()
    if not cleaned or not _RESOURCE_ID_PATTERN.match(cleaned):
        raise _ClientSafeError(
            "Invalid resource_id: must be a valid AWS resource identifier."
        )
    return cleaned


def _validate_instance_type(instance_type: str) -> str:
    cleaned = (instance_type or "").strip().lower()
    if not cleaned or not _INSTANCE_TYPE_PATTERN.match(cleaned):
        raise _ClientSafeError(
            "Invalid target_type: must look like an EC2 instance type, e.g. t3.micro."
        )
    return cleaned


def _validate_action(action_type: str) -> str:
    action = (action_type or "").strip().lower()
    if action not in _SUPPORTED_REMEDIATION_ACTIONS:
        raise _ClientSafeError(f"Unsupported action_type: {action}")
    return action


def _validate_retention_days(retention_days: int) -> int:
    if isinstance(retention_days, bool) or not isinstance(retention_days, int):
        raise _ClientSafeError("retention_days must be a positive integer.")
    if retention_days <= 0:
        raise _ClientSafeError("retention_days must be positive.")
    if retention_days > _MAX_RETENTION_DAYS:
        raise _ClientSafeError(f"retention_days must not exceed {_MAX_RETENTION_DAYS}.")
    return retention_days


def _validate_limit(limit: int) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int):
        return 5
    return max(_MIN_LIMIT, min(_MAX_LIMIT, limit))


def _bound_target_type(action: str, target_type: str) -> str | None:
    if action == "scale_instance":
        return _validate_instance_type(target_type)
    return None


# ---------------------------------------------------------------------------
# Rate Limiting, Subscription Tier & AI Quota Helpers
# ---------------------------------------------------------------------------


def _enforce_rate_limit(
    tool_name: str,
    limit: int = 30,
    window_seconds: int = 60,
) -> dict[str, Any] | None:
    """Enforce per-tenant rate limiting in streamable-http mode."""
    if not _is_http_mode():
        return None
    tenant_id = _current_tenant_id.get()
    retry_after = security.check_rate_limit(
        f"mcp:{tool_name}:{tenant_id}",
        limit,
        window_seconds,
    )
    if retry_after is not None:
        return {
            "status": "rate_limited",
            "status_code": 429,
            "error": "Rate limit exceeded. Please try again later.",
            "retry_after_seconds": retry_after,
        }
    return None


def _get_tenant_tier(tenant_id: str) -> str:
    """Look up the tenant's normalized effective subscription tier."""
    db = SessionLocal()
    try:
        bind_rls_user(db, tenant_id)
        record = (
            db.query(UserSubscription)
            .filter(UserSubscription.user_id == tenant_id)
            .first()
        )
        if record is None:
            return "free"
        return _normalize_tier(record.effective_tier)
    finally:
        db.close()


def _reserve_ai_quota(
    tenant_id: str,
    count: int = 1,
    *,
    partial: bool = False,
) -> tuple[int, str]:
    """Reserve monthly AI explanation quota in a short DB transaction (no lock across LLM calls).

    Returns ``(reserved_count, month)``. ``reserved_count == 0`` means quota is exhausted.
    """
    if count <= 0:
        return 0, _utcnow_naive().strftime("%Y-%m")

    month = _utcnow_naive().strftime("%Y-%m")
    db = SessionLocal()
    try:
        bind_rls_user(db, tenant_id)
        record = (
            db.query(UserSubscription)
            .filter(UserSubscription.user_id == tenant_id)
            .with_for_update()
            .first()
        )
        if record is None:
            record = UserSubscription(
                user_id=tenant_id,
                subscription_tier="free",
                ai_month=month,
                ai_used=0,
            )
            db.add(record)
            db.flush()

        tier = _normalize_tier(record.effective_tier)
        monthly_limit = _TIER_AI_LIMITS.get(tier, _TIER_AI_LIMITS["free"])
        used = int(record.ai_used or 0) if record.ai_month == month else 0
        remaining = max(0, monthly_limit - used)

        if remaining <= 0 or (not partial and remaining < count):
            db.rollback()
            return 0, month

        reserved = min(count, remaining) if partial else count
        record.ai_month = month
        record.ai_used = used + reserved
        db.commit()
        return reserved, month
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _refund_ai_quota(tenant_id: str, month: str, count: int) -> None:
    """Refund unused or failed AI explanation reservations."""
    if count <= 0:
        return
    db = SessionLocal()
    try:
        bind_rls_user(db, tenant_id)
        record = (
            db.query(UserSubscription)
            .filter(UserSubscription.user_id == tenant_id)
            .with_for_update()
            .first()
        )
        if record is not None and record.ai_month == month:
            record.ai_used = max(0, int(record.ai_used or 0) - count)
            db.commit()
    except Exception as exc:
        db.rollback()
        logger.warning("Failed to refund AI quota for tenant: %s", _redact_exc(exc))
    finally:
        db.close()


def _quota_exceeded_response(region: str | None = None) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "status": "quota_exceeded",
        "status_code": 402,
        "code": "TUFF_CREDITS_EXHAUSTED",
        "error": "Monthly AI explanation limit reached. Run without AI or wait for the next UTC month.",
    }
    if region:
        resp["region"] = region
    return resp


# ---------------------------------------------------------------------------
# MCP Server & Auth Middleware
# ---------------------------------------------------------------------------

mcp = MCPServer("tuff")


async def _tenant_context_middleware(ctx: Any, call_next: Callable[[Any], Any]) -> Any:
    """Propagate verified HTTP tenant identity and transport mode into the MCP session task."""
    request = getattr(ctx, "request", None)
    if request is None:
        return await call_next(ctx)

    state = getattr(request, "state", None)
    uid = getattr(state, "tuff_uid", None)
    if isinstance(uid, str):
        uid = uid.strip()

    if not uid and _transport_mode.get() == "streamable-http":
        current_uid = _current_tenant_id.get()
        if current_uid and current_uid != "local_stdio_user":
            uid = current_uid

    if not uid:
        auth_header = request.headers.get("authorization", "")
        claims = await asyncio.to_thread(verify_mcp_bearer_token, auth_header)
        uid = str(claims.get("uid") or "").strip()
        if uid and state is not None:
            try:
                state.tuff_uid = uid
            except (AttributeError, TypeError):
                pass

    if not uid:
        raise ValueError("Authenticated request is missing a tenant uid")

    tenant_tok = _current_tenant_id.set(uid)
    mode_tok = _transport_mode.set("streamable-http")
    try:
        return await call_next(ctx)
    finally:
        _transport_mode.reset(mode_tok)
        _current_tenant_id.reset(tenant_tok)


mcp.middleware.append(_tenant_context_middleware)


class BearerAuthMiddleware:
    """ASGI middleware enforcing Bearer auth and setting tenant/transport context for HTTP requests."""

    def __init__(self, app: Any) -> None:
        self.app = app

    @staticmethod
    async def _send_unauthorized(
        send: Any, detail: str = "Invalid or missing bearer token"
    ) -> None:
        body = json.dumps({"error": "unauthorized", "detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"www-authenticate", b"Bearer"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        try:
            claims = await asyncio.to_thread(
                verify_mcp_bearer_token, headers.get("authorization", "")
            )
        except ValueError as exc:
            logger.debug("MCP HTTP bearer auth rejected: %s", _redact_exc(exc))
            await self._send_unauthorized(send, "Invalid or missing bearer token")
            return

        uid = str(claims.get("uid") or "").strip()
        if not uid:
            await self._send_unauthorized(send, "Invalid or missing bearer token")
            return

        scope.setdefault("state", {})["tuff_uid"] = uid
        tenant_tok = _current_tenant_id.set(uid)
        mode_tok = _transport_mode.set("streamable-http")
        try:
            await self.app(scope, receive, send)
        finally:
            _transport_mode.reset(mode_tok)
            _current_tenant_id.reset(tenant_tok)


def _ensure_http_auth_configured() -> None:
    """Fail closed before starting streamable-http if no auth mechanism is configured."""
    bearer = os.getenv("TUFF_MCP_BEARER_TOKEN", "").strip()
    firebase_pid = os.getenv("FIREBASE_PROJECT_ID", "").strip()
    if not bearer and not firebase_pid:
        raise RuntimeError(
            "streamable-http transport requires authentication: set "
            "TUFF_MCP_BEARER_TOKEN or FIREBASE_PROJECT_ID."
        )


def create_streamable_http_app(host: str = "127.0.0.1") -> Any:
    """Build the authenticated ASGI app for the streamable-http transport."""
    _ensure_http_auth_configured()
    return BearerAuthMiddleware(mcp.streamable_http_app(host=host))


# ---------------------------------------------------------------------------
# AWS Engine Resolution (strictly tenant-isolated in HTTP mode)
# ---------------------------------------------------------------------------


def _resolve_tenant_aws_connection(
    tenant_id: str,
    region: str = "",
    connection_id: int | None = None,
) -> tuple[str, str, str, int | None]:
    """Fetch the authenticated tenant's saved AwsConnection (fails closed)."""
    if not tenant_id or tenant_id == "local_stdio_user":
        raise PermissionError("Authenticated tenant identity is required.")

    db = SessionLocal()
    try:
        bind_rls_user(db, tenant_id)
        query = db.query(AwsConnection).filter(AwsConnection.user_id == tenant_id)
        if connection_id is not None:
            query = query.filter(AwsConnection.id == connection_id)
        else:
            query = query.order_by(
                AwsConnection.is_default.desc(), AwsConnection.id.asc()
            )
        conn = query.first()
        if conn is None:
            raise PermissionError("No saved AWS connection found for this tenant.")

        conn_role = (conn.role_arn or "").strip()
        conn_ext = (conn.external_id or "").strip()
        if not conn_role:
            raise PermissionError("Saved AWS connection is missing an IAM role ARN.")
        if not conn_ext:
            raise PermissionError("Saved AWS connection is missing an external ID.")

        target_region = _validate_region(
            region.strip() or (conn.region or "us-east-1").strip()
        )
        return target_region, conn_role, conn_ext, conn.id
    finally:
        db.close()


def _resolve_aws_engine(
    region: str = "us-east-1",
    role_arn: str = "",
    external_id: str = "",
    connection_id: int | None = None,
) -> AWSEngine:
    """Resolve an AWSEngine.

    In ``streamable-http`` mode, NEVER reads server env credentials or ambient AWS creds;
    it strictly loads the caller tenant's saved ``AwsConnection`` row with RLS bound and
    fails closed if missing or lacking ``external_id``.
    In local ``stdio`` mode, supports explicit or ambient/env developer credentials.
    """
    if _is_http_mode():
        tenant_id = _current_tenant_id.get()
        target_region, conn_role, conn_ext, _ = _resolve_tenant_aws_connection(
            tenant_id=tenant_id,
            region=region,
            connection_id=connection_id,
        )
        return AWSEngine(
            region_name=target_region,
            role_arn=conn_role,
            external_id=conn_ext,
        )

    target_region = (
        region.strip()
        or os.getenv("AWS_REGION", "").strip()
        or os.getenv("AWS_DEFAULT_REGION", "").strip()
        or "us-east-1"
    )
    resolved_role_arn = role_arn.strip() or os.getenv("TUFF_AWS_ROLE_ARN", "").strip()
    resolved_external_id = (
        external_id.strip() or os.getenv("TUFF_AWS_EXTERNAL_ID", "").strip()
    )

    kwargs: dict[str, Any] = {"region_name": target_region}
    if resolved_role_arn:
        kwargs["role_arn"] = resolved_role_arn
        if resolved_external_id:
            kwargs["external_id"] = resolved_external_id
    return AWSEngine(**kwargs)


def _finding_monthly_savings(finding: dict[str, Any]) -> float:
    """Extract monthly USD savings, falling back to estimated_monthly_cost."""
    raw = finding.get("estimated_monthly_savings")
    if raw is None:
        raw = finding.get("estimated_monthly_cost", 0)
    return float(raw or 0.0)


def _build_artifact_finding(
    resource_id: str,
    action: str = "",
    issue: str = "",
    resource_type: str = "",
    region: str = "us-east-1",
    target_type: str = "t3.micro",
) -> dict[str, Any]:
    """Map an action or finding attributes to the dict expected by generate_remediation_artifacts."""
    action_map = {
        "stop_instance": ("ec2", "Idle Instance", {}),
        "delete_instance": ("ec2", "Stopped Instance", {}),
        "scale_instance": (
            "ec2",
            "Scaling Candidate",
            {"suggested_type": target_type, "current_instance_type": "<current_type>"},
        ),
        "delete_volume": ("ebs_volume", "Unattached Volume", {}),
        "secure_s3": ("s3_bucket", "Public Access Block Disabled", {}),
        "stop_rds": ("rds", "Idle Database Instance", {}),
        "delete_rds": ("rds", "Idle Database Instance", {}),
        "delete_vpc": ("vpc", "Unused VPC", {}),
        "set_log_retention": ("cloudwatch_log_group", "Unbounded Log Retention", {}),
        "release_eip": (
            "elastic_ip",
            "Unattached Elastic IP",
            {"allocation_id": resource_id},
        ),
        "delete_nat_gateway": ("nat_gateway", "Idle NAT Gateway", {}),
        "revoke_sg_ingress": ("security_group", "Open Security Group Ingress", {}),
    }
    if action and action in action_map:
        rtype, mapped_issue, metrics = action_map[action]
        return {
            "resource_id": resource_id,
            "resource_type": rtype,
            "issue": mapped_issue,
            "region": region,
            "metrics": metrics,
        }

    metrics: dict[str, Any] = {}
    issue_lower = issue.lower()
    if resource_type.strip().lower() == "ec2" and (
        "over-provisioned" in issue_lower or "scaling" in issue_lower
    ):
        metrics["suggested_type"] = target_type or "t3.medium"
        metrics["current_instance_type"] = "<current_type>"
    return {
        "resource_id": resource_id,
        "resource_type": resource_type,
        "issue": issue,
        "region": region,
        "metrics": metrics,
    }


def _run_preflight_checks(
    engine: AWSEngine,
    action: str,
    resource_id: str,
    retention_days: int,
) -> None:
    """Validate target existence and safety preconditions without mutating AWS."""
    if not resource_id or not resource_id.strip():
        raise _ClientSafeError("resource_id must not be empty.")

    if action in ("stop_instance", "scale_instance"):
        engine.assert_instance_stoppable(resource_id)
    elif action == "delete_instance":
        engine.assert_instance_terminable(resource_id)
    elif action == "delete_volume":
        engine.assert_volume_deletable(resource_id)
    elif action == "stop_rds":
        engine.assert_rds_stoppable(resource_id)
    elif action == "delete_rds":
        pages = engine.client("rds").describe_db_instances(
            DBInstanceIdentifier=resource_id
        )
        databases = pages.get("DBInstances") or []
        if not databases:
            raise _ClientSafeError(f"RDS instance {resource_id} not found.")
        if databases[0].get("DeletionProtection"):
            raise _ClientSafeError(
                f"RDS instance {resource_id} has deletion protection enabled."
            )
    elif action == "delete_vpc":
        vpcs = engine.client("ec2").describe_vpcs(VpcIds=[resource_id]).get("Vpcs", [])
        if not vpcs:
            raise _ClientSafeError(f"VPC {resource_id} not found.")
    elif action == "set_log_retention":
        _validate_retention_days(retention_days)
    elif action == "revoke_sg_ingress":
        sgs = (
            engine.client("ec2")
            .describe_security_groups(GroupIds=[resource_id])
            .get("SecurityGroups", [])
        )
        if not sgs:
            raise _ClientSafeError(f"Security group {resource_id} not found.")


def _execute_remediation(
    engine: AWSEngine,
    action: str,
    resource_id: str,
    target_type: str,
    retention_days: int,
) -> tuple[str, str]:
    """Execute a validated live remediation action against AWS; returns (message, snapshot_id)."""
    snapshot_id = ""
    if action == "stop_instance":
        engine.assert_instance_stoppable(resource_id)
        engine.client("ec2").stop_instances(InstanceIds=[resource_id])
        return f"Stopped idle EC2 instance {resource_id}.", snapshot_id

    if action == "delete_instance":
        engine.assert_instance_terminable(resource_id)
        engine.client("ec2").terminate_instances(InstanceIds=[resource_id])
        return f"Terminated EC2 instance {resource_id}.", snapshot_id

    if action == "delete_volume":
        engine.assert_volume_deletable(resource_id)
        snapshot_id = engine.snapshot_volume_before_delete(resource_id) or ""
        engine.client("ec2").delete_volume(VolumeId=resource_id)
        suffix = f" (safety snapshot: {snapshot_id})." if snapshot_id else "."
        return f"Deleted unattached EBS volume {resource_id}{suffix}", snapshot_id

    if action == "delete_vpc":
        return engine.delete_vpc_safely(resource_id), snapshot_id

    if action == "stop_rds":
        engine.assert_rds_stoppable(resource_id)
        engine.client("rds").stop_db_instance(DBInstanceIdentifier=resource_id)
        return f"Stopped idle RDS instance {resource_id}.", snapshot_id

    if action == "delete_rds":
        pages = engine.client("rds").describe_db_instances(
            DBInstanceIdentifier=resource_id
        )
        databases = pages.get("DBInstances") or []
        if not databases:
            raise _ClientSafeError(f"RDS instance {resource_id} not found.")
        if databases[0].get("DeletionProtection"):
            raise _ClientSafeError(
                f"RDS instance {resource_id} has deletion protection enabled."
            )
        safe_prefix = re.sub(r"[^A-Za-z0-9-]", "-", resource_id)[:30].strip("-") or "db"
        snapshot_id = (
            f"tuff-final-{safe_prefix}-{_utcnow_naive().strftime('%Y%m%d%H%M%S')}"
        )
        engine.client("rds").delete_db_instance(
            DBInstanceIdentifier=resource_id,
            SkipFinalSnapshot=False,
            FinalDBSnapshotIdentifier=snapshot_id,
        )
        return (
            f"Deleted RDS instance {resource_id} after taking final snapshot {snapshot_id}.",
            snapshot_id,
        )

    if action == "secure_s3":
        engine.client("s3").put_public_access_block(
            Bucket=resource_id,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        return f"Enabled Public Access Block on S3 bucket {resource_id}.", snapshot_id

    if action == "scale_instance":
        engine.assert_instance_stoppable(resource_id)
        ec2 = engine.client("ec2")
        ec2.stop_instances(InstanceIds=[resource_id])
        ec2.get_waiter("instance_stopped").wait(
            InstanceIds=[resource_id],
            WaiterConfig={"Delay": 15, "MaxAttempts": 40},
        )
        ec2.modify_instance_attribute(
            InstanceId=resource_id, InstanceType={"Value": target_type}
        )
        ec2.start_instances(InstanceIds=[resource_id])
        return (
            f"Resized instance {resource_id} to {target_type} and restarted it.",
            snapshot_id,
        )

    if action == "set_log_retention":
        return engine.set_log_group_retention(
            resource_id, retention_days=retention_days
        ), snapshot_id

    if action == "release_eip":
        return engine.release_elastic_ip(resource_id), snapshot_id

    if action == "delete_nat_gateway":
        return engine.delete_nat_gateway(resource_id), snapshot_id

    if action == "revoke_sg_ingress":
        return engine.revoke_security_group_ingress(resource_id), snapshot_id

    raise _ClientSafeError(f"Unsupported action_type: {action}")


def _check_destructive_gates(
    action: str, resource_id: str, region: str
) -> dict[str, Any] | None:
    """Enforce env flag and Startup+ tier for destructive actions in streamable-http mode."""
    if not _is_http_mode() or not confirmations.is_destructive(action):
        return None

    if not _is_live_destructive_allowed():
        return {
            "dry_run": False,
            "status": "blocked_destructive_disabled",
            "error": "Live destructive actions are disabled on this server.",
            "action_type": action,
            "resource_id": resource_id,
            "region": region,
        }

    tenant_id = _current_tenant_id.get()
    tier = _get_tenant_tier(tenant_id)
    if tier not in _DESTRUCTIVE_ALLOWED_TIERS:
        return {
            "dry_run": False,
            "status": "blocked_tier_required",
            "status_code": 402,
            "error": "Destructive remediation requires a Startup or Agency plan.",
            "action_type": action,
            "resource_id": resource_id,
            "region": region,
        }
    return None


def _consume_http_confirmation(
    tenant_id: str,
    token: str,
    resource_id: str,
    region: str,
    action: str,
    target_type: str | None,
    connection_id: int | None = None,
) -> dict[str, Any] | None:
    """Consume a single-use confirmation token atomically in streamable-http mode."""
    if not token or not token.strip():
        return {
            "dry_run": False,
            "status": "blocked_confirmation_required",
            "error": "A single-use confirmation_token from tuff_prepare_remediation is required.",
            "action_type": action,
            "resource_id": resource_id,
            "region": region,
        }
    db = SessionLocal()
    try:
        bind_rls_user(db, tenant_id)
        confirmations.consume_confirmation(
            db,
            token=token.strip(),
            user_id=tenant_id,
            resource_id=resource_id,
            region=region,
            action_type=action,
            target_type=target_type,
            connection_id=connection_id,
        )
        return None
    except confirmations.ConfirmationError as exc:
        return {
            "dry_run": False,
            "status": "blocked_invalid_confirmation",
            "error": _sanitize_error(
                exc,
                "Confirmation token is invalid, expired, already used, or does not match this action.",
            ),
            "action_type": action,
            "resource_id": resource_id,
            "region": region,
        }
    finally:
        db.close()


# ---------------------------------------------------------------------------
# MCP Tools
# ---------------------------------------------------------------------------


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_audit_aws(
    region: str = "us-east-1",
    services: str = "all",
    include_global: bool = True,
    explain_with_ai: bool = False,
    connection_id: int | None = None,
) -> dict[str, Any]:
    """Audit AWS resources for cost waste and security risks.

    `services`: 'all' or comma-separated subset of ec2,ebs,s3,rds,vpc,nat,eip,snapshots,elb,logs,sg,ai.
    """
    limited = _enforce_rate_limit("tuff_audit_aws", limit=10, window_seconds=60)
    if limited is not None:
        return limited

    try:
        validated_region = _validate_region(region)
        engine = _resolve_aws_engine(validated_region, connection_id=connection_id)
        findings: list[dict[str, Any]] = []
        requested = {s.strip().lower() for s in services.split(",") if s.strip()} or {
            "all"
        }
        run_all = "all" in requested

        scanner_groups = [
            (
                "ec2",
                "EC2",
                (
                    engine.scan_zombie_ec2,
                    engine.scan_stopped_ec2,
                    engine.scan_scaling_candidates,
                ),
            ),
            ("ebs", "EBS", (engine.scan_zombie_ebs,)),
            ("rds", "RDS", (engine.scan_rds,)),
            ("vpc", "VPC", (engine.scan_vpc,)),
            ("nat", "NAT", (engine.scan_nat_gateways,)),
            ("eip", "EIP", (engine.scan_elastic_ips,)),
            ("snapshots", "Snapshots", (engine.scan_aged_snapshots,)),
            ("elb", "ELB", (engine.scan_idle_load_balancers,)),
            ("logs", "Logs", (engine.scan_cloudwatch_logs,)),
            ("sg", "SecurityGroups", (engine.scan_open_security_groups,)),
            ("ai", "AI", (engine.scan_idle_ai_endpoints,)),
        ]
        if include_global:
            scanner_groups.append(("s3", "S3", (engine.scan_public_s3,)))

        for svc_key, label, scanners in scanner_groups:
            if not (run_all or svc_key in requested):
                continue
            try:
                for scanner in scanners:
                    findings.extend(scanner())
            except Exception as e:
                logger.warning("%s scan error: %s", label, _redact_exc(e))

        unique_findings: list[dict[str, Any]] = []
        seen_keys = set()
        for f in findings:
            key = (f.get("resource_id"), f.get("issue"))
            if key not in seen_keys:
                seen_keys.add(key)
                unique_findings.append(f)

        total_monthly_savings = sum(
            _finding_monthly_savings(f) for f in unique_findings
        )
        severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in unique_findings:
            sev = (f.get("severity") or "low").lower()
            severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

        tenant_id = _current_tenant_id.get()
        if explain_with_ai and ai_insights.ai_configured():
            ai_candidates = [
                f for f in unique_findings if f.get("severity") in ("critical", "high")
            ]
            if ai_candidates:
                reserved = len(ai_candidates)
                ai_month = ""
                if _is_http_mode():
                    reserved, ai_month = _reserve_ai_quota(
                        tenant_id, len(ai_candidates), partial=True
                    )
                    if reserved <= 0:
                        return _quota_exceeded_response(region=validated_region)

                succeeded = 0
                for f in ai_candidates[:reserved]:
                    try:
                        exp, _ = ai_insights.explain_finding(f)
                        f["ai_explanation"] = exp
                        succeeded += 1
                    except Exception as ai_err:
                        logger.warning(
                            "AI explanation failed for %s: %s",
                            f.get("resource_id"),
                            _redact_exc(ai_err),
                        )
                if _is_http_mode() and succeeded < reserved:
                    _refund_ai_quota(tenant_id, ai_month, reserved - succeeded)

        scan_id = str(uuid.uuid4())
        try:
            db = SessionLocal()
            try:
                bind_rls_user(db, tenant_id)
                log_entry = InfrastructureLog(
                    scan_id=scan_id,
                    user_id=tenant_id,
                    region=validated_region,
                    findings=unique_findings,
                    findings_count=len(unique_findings),
                    status="completed",
                )
                db.add(log_entry)
                db.commit()
            finally:
                db.close()
        except Exception as db_err:
            logger.debug("Database record skipped: %s", _redact_exc(db_err))

        return {
            "scan_id": scan_id,
            "region": validated_region,
            "total_findings": len(unique_findings),
            "estimated_monthly_savings_usd": round(total_monthly_savings, 2),
            "estimated_annual_savings_usd": round(total_monthly_savings * 12, 2),
            "severity_counts": severity_breakdown,
            "findings": unique_findings,
        }

    except Exception as exc:
        logger.error("Audit failed: %s", _redact_exc(exc))
        return {
            "error": _sanitize_error(
                exc, "AWS audit failed. Check credentials and try again."
            ),
            "region": region,
            "status": "failed",
        }


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_get_cost_waste_report(
    region: str = "us-east-1",
    connection_id: int | None = None,
) -> dict[str, Any]:
    """Generate a FinOps waste report ranking idle or oversized AWS resources by monthly savings."""
    audit = tuff_audit_aws(
        region=region,
        services="all",
        include_global=False,
        explain_with_ai=False,
        connection_id=connection_id,
    )

    if "error" in audit:
        return audit

    cost_findings = [
        f for f in audit.get("findings", []) if _finding_monthly_savings(f) > 0
    ]
    cost_findings.sort(key=_finding_monthly_savings, reverse=True)

    by_type: dict[str, dict[str, Any]] = {}
    for f in cost_findings:
        rtype = f.get("resource_type", "unknown")
        if rtype not in by_type:
            by_type[rtype] = {"count": 0, "monthly_savings": 0.0, "items": []}
        savings = _finding_monthly_savings(f)
        by_type[rtype]["count"] += 1
        by_type[rtype]["monthly_savings"] = round(
            by_type[rtype]["monthly_savings"] + savings, 2
        )
        by_type[rtype]["items"].append(
            {
                "resource_id": f.get("resource_id"),
                "issue": f.get("issue"),
                "monthly_savings_usd": savings,
                "recommendation": f.get("recommendation"),
                "action_type": f.get("action_type"),
            }
        )

    total_monthly = round(sum(cat["monthly_savings"] for cat in by_type.values()), 2)

    return {
        "region": region,
        "total_wasteful_resources": len(cost_findings),
        "total_monthly_waste_usd": total_monthly,
        "total_annual_waste_usd": round(total_monthly * 12, 2),
        "categories": by_type,
        "top_waste_opportunities": cost_findings[:10],
    }


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_get_security_risks(
    region: str = "us-east-1",
    connection_id: int | None = None,
) -> dict[str, Any]:
    """Scan AWS for public S3, open security groups, orphaned VPCs, and high/critical risks."""
    audit = tuff_audit_aws(
        region=region,
        services="all",
        include_global=True,
        explain_with_ai=False,
        connection_id=connection_id,
    )

    if "error" in audit:
        return audit

    security_findings = [
        f
        for f in audit.get("findings", [])
        if (f.get("severity") or "").lower() in ("critical", "high")
        or (f.get("resource_type") or "").lower()
        in ("s3", "s3_bucket", "vpc", "security_group")
    ]

    critical = [f for f in security_findings if f.get("severity") == "critical"]
    high = [f for f in security_findings if f.get("severity") == "high"]
    medium = [f for f in security_findings if f.get("severity") == "medium"]

    return {
        "region": region,
        "total_security_issues": len(security_findings),
        "critical_count": len(critical),
        "high_count": len(high),
        "medium_count": len(medium),
        "critical_risks": critical,
        "high_risks": high,
        "other_risks": medium,
    }


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_explain_finding(
    resource_id: str,
    issue: str,
    resource_type: str,
    details: str = "",
    severity: str = "medium",
) -> dict[str, Any]:
    """Return root-cause analysis, AWS CLI command, and Terraform diff for a finding."""
    limited = _enforce_rate_limit("tuff_explain_finding", limit=30, window_seconds=60)
    if limited is not None:
        return limited

    try:
        validated_id = _validate_resource_id(resource_id)
    except _ClientSafeError as exc:
        return {
            "status": "failed",
            "error": _sanitize_error(exc, "Invalid resource_id."),
        }

    finding_dict = {
        "resource_id": validated_id,
        "issue": issue,
        "resource_type": resource_type,
        "details": details,
        "severity": severity,
    }
    artifacts = generate_remediation_artifacts(
        _build_artifact_finding(
            resource_id=validated_id,
            issue=issue,
            resource_type=resource_type,
            target_type="t3.medium",
        )
    )
    cli_cmd = artifacts["cli_command"]
    if cli_cmd.startswith("# Manual remediation required"):
        cli_cmd = f"# Review resource {validated_id} in AWS Console"

    if ai_insights.ai_configured():
        tenant_id = _current_tenant_id.get()
        reserved = 1
        ai_month = ""
        if _is_http_mode():
            try:
                reserved, ai_month = _reserve_ai_quota(tenant_id, 1, partial=False)
            except Exception as exc:
                logger.error("AI quota check failed: %s", _redact_exc(exc))
                return {
                    "status": "failed",
                    "error": "Unable to verify AI quota right now. Please try again.",
                }
            if reserved <= 0:
                return _quota_exceeded_response()

        try:
            explanation, _ = ai_insights.explain_finding(finding_dict)
            if isinstance(explanation, dict):
                explanation.setdefault("aws_cli_command", cli_cmd)
                explanation.setdefault("terraform_diff", artifacts["terraform_diff"])
            return {
                "source": "tuff_ai_engine",
                "finding": finding_dict,
                "analysis": explanation,
            }
        except Exception as e:
            if _is_http_mode():
                _refund_ai_quota(tenant_id, ai_month, reserved)
            logger.warning(
                "AI explanation fell back to heuristic playbook: %s", _redact_exc(e)
            )

    rtype = resource_type.strip().lower()
    issue_lower = issue.lower()
    if rtype == "s3" or "s3" in issue_lower:
        remediation_steps = [
            f"1. Verify if {validated_id} contains public assets.",
            "2. Apply S3 Public Access Block immediately if not public.",
            "3. Audit bucket policies and ACLs for Principal: '*' grants.",
        ]
    elif rtype in ("ebs", "ebs_volume") or "ebs" in issue_lower:
        remediation_steps = [
            f"1. Check if volume {validated_id} is needed for recovery.",
            "2. Create a snapshot backup before deletion.",
            f"3. Delete volume {validated_id} to eliminate GB/month charges.",
        ]
    elif rtype == "ec2" and "stopped" in issue_lower:
        remediation_steps = [
            f"1. Confirm instance {validated_id} is retired.",
            "2. Verify attached volumes have backups.",
            "3. Terminate instance to stop attached EBS billing.",
        ]
    elif rtype == "ec2" and ("idle" in issue_lower or "zombie" in issue_lower):
        remediation_steps = [
            f"1. Check running workloads and traffic on {validated_id}.",
            "2. Stop the instance if CPU and network traffic are near zero.",
        ]
    elif rtype == "ec2" and (
        "over-provisioned" in issue_lower or "scaling" in issue_lower
    ):
        remediation_steps = [
            f"1. Review 14-day CloudWatch CPU and RAM peaks for {validated_id}.",
            "2. Stop the instance, downsize instance type, and restart.",
        ]
    elif rtype == "rds":
        remediation_steps = [
            f"1. Confirm database {validated_id} has 0 active connections.",
            "2. Stop the DB instance (or take a final snapshot and delete).",
        ]
    elif rtype == "vpc":
        remediation_steps = [
            f"1. Audit remaining ENIs, subnets, route tables, and gateways in {validated_id}.",
            "2. Detach or delete scaffolding, then delete the VPC.",
        ]
    else:
        remediation_steps = [
            f"1. Inspect {validated_id} ({resource_type}).",
            "2. Evaluate utilization and security posture, then apply recommended fix.",
        ]

    return {
        "source": "tuff_expert_playbook",
        "finding": finding_dict,
        "analysis": {
            "root_cause": f"Resource {validated_id} is flagged for '{issue}'.",
            "business_impact": "Generates recurring AWS cost waste or exposes cloud assets to security risk.",
            "security_risk": "Elevated" if severity in ("critical", "high") else "Low",
            "remediation_guide": remediation_steps,
            "aws_cli_command": cli_cmd,
            "terraform_diff": artifacts["terraform_diff"],
        },
    }


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_get_least_privilege_iam_policy(
    include_remediation: bool = False,
) -> dict[str, Any]:
    """Return the least-privilege AWS IAM policy JSON for Tuff audits and optional remediation."""
    limited = _enforce_rate_limit(
        "tuff_get_least_privilege_iam_policy", limit=60, window_seconds=60
    )
    if limited is not None:
        return limited

    statements = [
        {
            "Sid": "TuffReadOnlyAuditAccess",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeInstances",
                "ec2:DescribeInstanceAttribute",
                "ec2:DescribeRegions",
                "ec2:DescribeVolumes",
                "ec2:DescribeAddresses",
                "ec2:DescribeSnapshots",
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
                "elasticloadbalancing:DescribeLoadBalancers",
                "logs:DescribeLogGroups",
                "rds:DescribeDBInstances",
                "s3:ListAllMyBuckets",
                "s3:GetBucketPublicAccessBlock",
                "s3:GetBucketLocation",
                "cloudwatch:GetMetricData",
                "cloudwatch:GetMetricStatistics",
                "cloudwatch:ListMetrics",
                "autoscaling:DescribeAutoScalingGroups",
                "autoscaling:DescribeAutoScalingInstances",
                "sagemaker:ListEndpoints",
                "sagemaker:DescribeEndpoint",
                "bedrock:ListProvisionedModelThroughputs",
            ],
            "Resource": "*",
        }
    ]

    if include_remediation:
        statements.append(
            {
                "Sid": "TuffOptionalRemediationAccess",
                "Effect": "Allow",
                "Action": [
                    "ec2:StopInstances",
                    "ec2:StartInstances",
                    "ec2:TerminateInstances",
                    "ec2:CreateSnapshot",
                    "ec2:DeleteVolume",
                    "ec2:ReleaseAddress",
                    "ec2:DeleteNatGateway",
                    "ec2:DeleteVpc",
                    "ec2:DeleteSubnet",
                    "ec2:DeleteInternetGateway",
                    "ec2:DetachInternetGateway",
                    "ec2:DeleteEgressOnlyInternetGateway",
                    "ec2:DeleteRouteTable",
                    "ec2:DisassociateRouteTable",
                    "ec2:DeleteSecurityGroup",
                    "ec2:RevokeSecurityGroupIngress",
                    "ec2:DeleteNetworkAcl",
                    "ec2:ModifyInstanceAttribute",
                    "logs:PutRetentionPolicy",
                    "rds:StopDBInstance",
                    "rds:DeleteDBInstance",
                    "s3:PutBucketPublicAccessBlock",
                ],
                "Resource": "*",
            }
        )

    return {
        "type": "read_and_remediation" if include_remediation else "read_only",
        "policy_json": {
            "Version": "2012-10-17",
            "Statement": statements,
        },
    }


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_get_scan_history(limit: int = 5) -> list[dict[str, Any]]:
    """Retrieve historical scan logs for the current tenant, ordered newest first (limit 1..50)."""
    if (
        _enforce_rate_limit("tuff_get_scan_history", limit=30, window_seconds=60)
        is not None
    ):
        return []

    bounded_limit = _validate_limit(limit)
    tenant_id = _current_tenant_id.get()
    try:
        db = SessionLocal()
        try:
            bind_rls_user(db, tenant_id)
            logs = (
                db.query(
                    InfrastructureLog.scan_id,
                    InfrastructureLog.region,
                    InfrastructureLog.timestamp,
                    InfrastructureLog.findings_count,
                    InfrastructureLog.status,
                    InfrastructureLog.error_message,
                )
                .filter(InfrastructureLog.user_id == tenant_id)
                .order_by(InfrastructureLog.timestamp.desc())
                .limit(bounded_limit)
                .all()
            )
            return [
                {
                    "scan_id": log.scan_id,
                    "region": log.region,
                    "timestamp": log.timestamp.isoformat() if log.timestamp else None,
                    "findings_count": log.findings_count,
                    "status": log.status,
                    "error_message": redact_secrets_in_text(log.error_message)
                    if log.error_message
                    else None,
                }
                for log in logs
            ]
        finally:
            db.close()
    except Exception as e:
        logger.warning("Could not read scan history from database: %s", _redact_exc(e))
        return []


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_prepare_remediation(
    resource_id: str,
    action_type: str,
    region: str = "us-east-1",
    target_type: str = "t3.micro",
    retention_days: int = 30,
    connection_id: int | None = None,
    scan_id: str = "",
) -> dict[str, Any]:
    """Run read-only preflight checks and issue a single-use confirmation token for live remediation."""
    limited = _enforce_rate_limit(
        "tuff_prepare_remediation", limit=20, window_seconds=60
    )
    if limited is not None:
        return limited

    try:
        action = _validate_action(action_type)
        validated_id = _validate_resource_id(resource_id)
        validated_region = _validate_region(region)
        bound_target = _bound_target_type(action, target_type)
        validated_retention = (
            _validate_retention_days(retention_days)
            if action == "set_log_retention"
            else retention_days
        )

        artifacts = generate_remediation_artifacts(
            _build_artifact_finding(
                resource_id=validated_id,
                action=action,
                region=validated_region,
                target_type=bound_target or target_type,
            )
        )

        tenant_id = _current_tenant_id.get()
        resolved_conn_id = connection_id
        if _is_http_mode():
            validated_region, conn_role, conn_ext, resolved_conn_id = (
                _resolve_tenant_aws_connection(
                    tenant_id=tenant_id,
                    region=validated_region,
                    connection_id=connection_id,
                )
            )
            engine = AWSEngine(
                region_name=validated_region,
                role_arn=conn_role,
                external_id=conn_ext,
            )
        else:
            engine = _resolve_aws_engine(validated_region, connection_id=connection_id)

        _run_preflight_checks(engine, action, validated_id, validated_retention)

        snap_available, rollback_note = confirmations.snapshot_info(action)
        destructive = confirmations.is_destructive(action)

        db = SessionLocal()
        try:
            bind_rls_user(db, tenant_id)
            issued = confirmations.issue_confirmation(
                db,
                user_id=tenant_id,
                resource_id=validated_id,
                region=validated_region,
                action_type=action,
                target_type=bound_target,
                connection_id=resolved_conn_id,
                scan_id=(scan_id or "").strip() or None,
            )
        finally:
            db.close()

        return {
            "status": "prepared",
            "dry_run": True,
            "resource_id": validated_id,
            "action_type": action,
            "region": validated_region,
            "is_destructive": destructive,
            "snapshot_available": snap_available,
            "warning": rollback_note,
            "rollback_note": rollback_note,
            "confirmation_token": issued["confirmation_token"],
            "expires_at": issued["expires_at"],
            "artifacts": artifacts,
        }
    except Exception as exc:
        logger.error("Prepare remediation failed: %s", _redact_exc(exc))
        return {
            "dry_run": True,
            "status": "failed",
            "error": _sanitize_error(
                exc,
                "Pre-flight preparation failed. Verify resource state and permissions.",
            ),
            "resource_id": resource_id,
            "action_type": action_type,
        }


@mcp.tool(annotations=_DESTRUCTIVE_ANNOTATIONS)
def tuff_remediate_resource(
    resource_id: str,
    action_type: str,
    region: str = "us-east-1",
    dry_run: bool = True,
    target_type: str = "t3.micro",
    retention_days: int = 30,
    confirmation_token: str = "",
    connection_id: int | None = None,
) -> dict[str, Any]:
    """Validate or execute remediation on a flagged AWS resource (defaults to dry_run=True).

    Live runs in streamable-http mode require TUFF_MCP_ALLOW_WRITE=true and a single-use
    `confirmation_token` issued by `tuff_prepare_remediation`.
    """
    limited = _enforce_rate_limit(
        "tuff_remediate_resource", limit=10, window_seconds=60
    )
    if limited is not None:
        return limited

    try:
        action = _validate_action(action_type)
        validated_id = _validate_resource_id(resource_id)
        validated_region = _validate_region(region)
        bound_target = _bound_target_type(action, target_type)
        validated_retention = (
            _validate_retention_days(retention_days)
            if action == "set_log_retention"
            else retention_days
        )

        artifacts = generate_remediation_artifacts(
            _build_artifact_finding(
                resource_id=validated_id,
                action=action,
                region=validated_region,
                target_type=bound_target or target_type,
            )
        )

        if not dry_run and not ALLOW_WRITE:
            return {
                "dry_run": False,
                "status": "blocked_read_only",
                "message": (
                    "MCP server is running in read-only mode. Pass --allow-write "
                    "(or set TUFF_MCP_ALLOW_WRITE=true) to permit live mutations, "
                    "or apply the deterministic fixes below."
                ),
                "action_type": action,
                "resource_id": validated_id,
                "region": validated_region,
                "artifacts": artifacts,
            }

        tenant_id = _current_tenant_id.get()
        if not dry_run:
            gate_error = _check_destructive_gates(
                action, validated_id, validated_region
            )
            if gate_error is not None:
                return gate_error

        resolved_conn_id = connection_id
        if _is_http_mode():
            validated_region, conn_role, conn_ext, resolved_conn_id = (
                _resolve_tenant_aws_connection(
                    tenant_id=tenant_id,
                    region=validated_region,
                    connection_id=connection_id,
                )
            )
            engine = AWSEngine(
                region_name=validated_region,
                role_arn=conn_role,
                external_id=conn_ext,
            )
        else:
            engine = _resolve_aws_engine(validated_region, connection_id=connection_id)

        if dry_run:
            _run_preflight_checks(engine, action, validated_id, validated_retention)
            return {
                "dry_run": True,
                "status": "validated",
                "message": f"Pre-flight check passed for {action} on {validated_id}. No changes were made.",
                "action_type": action,
                "resource_id": validated_id,
                "region": validated_region,
                "artifacts": artifacts,
            }

        if _is_http_mode():
            confirm_error = _consume_http_confirmation(
                tenant_id=tenant_id,
                token=confirmation_token,
                resource_id=validated_id,
                region=validated_region,
                action=action,
                target_type=bound_target,
                connection_id=resolved_conn_id,
            )
            if confirm_error is not None:
                return confirm_error

        msg, snapshot_id = _execute_remediation(
            engine,
            action,
            validated_id,
            bound_target or target_type,
            validated_retention,
        )

        try:
            db = SessionLocal()
            try:
                bind_rls_user(db, tenant_id)
                ex_log = ExecutionLog(
                    user_id=tenant_id,
                    connection_id=resolved_conn_id,
                    resource_id=validated_id,
                    action_type=action,
                    result={
                        "message": msg,
                        "target_type": bound_target or target_type,
                        **({"snapshot_id": snapshot_id} if snapshot_id else {}),
                    },
                    execution_status="success",
                )
                db.add(ex_log)
                db.commit()
            finally:
                db.close()
        except Exception as db_err:
            logger.debug("Could not write ExecutionLog: %s", _redact_exc(db_err))

        response: dict[str, Any] = {
            "dry_run": False,
            "status": "executed",
            "message": msg,
            "resource_id": validated_id,
            "action_type": action,
            "region": validated_region,
            "artifacts": artifacts,
        }
        if snapshot_id:
            response["snapshot_id"] = snapshot_id
        return response

    except Exception as exc:
        logger.error("Remediation failed: %s", _redact_exc(exc))
        return {
            "dry_run": dry_run,
            "status": "failed",
            "error": _sanitize_error(
                exc, "Remediation failed. Verify resource state and permissions."
            ),
            "resource_id": resource_id,
            "action_type": action_type,
        }


# ---------------------------------------------------------------------------
# MCP Resources & Prompts
# ---------------------------------------------------------------------------


@mcp.resource("tuff://policies/read-only-iam")
def get_iam_policy_resource() -> str:
    """Least-privilege AWS IAM policy JSON for Tuff read-only audits."""
    policy = tuff_get_least_privilege_iam_policy(include_remediation=False)
    return json.dumps(policy["policy_json"], indent=2)


@mcp.prompt()
def audit_cloud_costs(region: str = "us-east-1") -> str:
    """Templated prompt to audit cloud cost waste and identify prioritized savings opportunities."""
    return (
        f"Please run a Tuff cost optimization audit for AWS region '{region}'. "
        "Use the tool `tuff_get_cost_waste_report` to find idle EC2 instances, "
        "unattached EBS volumes, idle NAT gateways, unattached EIPs, and oversized workloads. "
        "Summarize total monthly and annual dollar waste, rank the top savings opportunities, "
        "and provide step-by-step remediation advice for each finding."
    )


@mcp.prompt()
def audit_security_hardening(region: str = "us-east-1") -> str:
    """Templated prompt to inspect AWS infrastructure for security vulnerabilities and public exposure."""
    return (
        f"Please perform a security risk audit for AWS region '{region}' using `tuff_get_security_risks`. "
        "Check for public S3 buckets, dangling VPC dependencies, and misconfigured infrastructure. "
        "List all critical and high findings with their root causes and safe remediation commands."
    )


# ---------------------------------------------------------------------------
# Server Entrypoint
# ---------------------------------------------------------------------------


def main() -> None:
    """CLI entrypoint for running the Tuff MCP server over stdio or authenticated streamable-http."""
    global ALLOW_WRITE

    parser = argparse.ArgumentParser(description="Tuff MCP Server")
    parser.add_argument(
        "--transport",
        default="stdio",
        help="Transport protocol: stdio (default) or streamable-http",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host for streamable-http transport (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8001,
        help="Port for streamable-http transport (default: 8001)",
    )
    parser.add_argument(
        "--allow-write",
        action="store_true",
        help="Permit live AWS mutations in tuff_remediate_resource (read-only by default)",
    )
    args = parser.parse_args()

    if args.allow_write:
        ALLOW_WRITE = True

    transport = (args.transport or "stdio").strip().lower()
    if transport == "sse":
        raise ValueError(
            "Legacy unauthenticated 'sse' transport has been removed. "
            "Use 'stdio' for local clients or authenticated 'streamable-http'."
        )
    if transport == "stdio":
        _transport_mode.set("stdio")
        mcp.run(transport="stdio")
    elif transport == "streamable-http":
        import uvicorn

        _transport_mode.set("streamable-http")
        app = create_streamable_http_app(host=args.host)
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            log_level=mcp.settings.log_level.lower(),
        )
    else:
        raise ValueError(
            f"Unsupported transport '{args.transport}'. Expected 'stdio' or 'streamable-http'."
        )


if __name__ == "__main__":
    main()
