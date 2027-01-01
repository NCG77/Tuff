"""Shared core AWS scan execution service for API routes and scheduled jobs.

Runs regional and account-global AWS scanners using module-level bounded
thread pools, caches free AWS pricing via ``db`` when single-threaded, uses
short atomic DB transactions for AI quota reservation/refund so no row lock is
ever held across external AWS or LLM I/O, and persists bounded rich findings.
"""

from __future__ import annotations

import concurrent.futures
import logging
import uuid
from datetime import datetime
from typing import Callable, Optional

from sqlalchemy.orm import Session

from ai_insights import (
    ai_configured,
    deterministic_explain_finding,
    explain_finding,
)
from aws_engine import (
    AWSEngine,
    finding_service_category,
    generate_remediation_artifacts,
    is_global_service,
    normalize_service_filter,
)
from db import AwsConnection, InfrastructureLog, UserSubscription, utcnow
from redaction import redact_secrets_in_text

logger = logging.getLogger(__name__)

MAX_FINDINGS_PER_SCAN = 250
MAX_PARALLEL_REGIONS = 6
MAX_PARALLEL_AI_CALLS = 8

# Bounded module-level executors shared across requests and scheduled scans.
_REGION_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=MAX_PARALLEL_REGIONS,
    thread_name_prefix="tuff-scan-region",
)
_AI_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=MAX_PARALLEL_AI_CALLS,
    thread_name_prefix="tuff-scan-ai",
)

TIER_ENTITLEMENTS: dict[str, dict] = {
    "free": {
        "max_aws_accounts": 1,
        "ai_explanations_per_month": 15,
        "drift_history": False,
        "alerts": False,
        "scheduled_scans": False,
        "notifications": False,
        "destructive_remediation": False,
        "github_pr": False,
        "audit_reports": False,
        "cloudtrail_iam": False,
        "white_label_reports": False,
        "portfolio_rollup": False,
    },
    "indie": {
        "max_aws_accounts": 3,
        "ai_explanations_per_month": 10_000,
        "drift_history": True,
        "alerts": True,
        "scheduled_scans": True,
        "notifications": True,
        "destructive_remediation": False,
        "github_pr": False,
        "audit_reports": False,
        "cloudtrail_iam": False,
        "white_label_reports": False,
        "portfolio_rollup": False,
    },
    "startup": {
        "max_aws_accounts": 10,
        "ai_explanations_per_month": 50_000,
        "drift_history": True,
        "alerts": True,
        "scheduled_scans": True,
        "notifications": True,
        "destructive_remediation": True,
        "github_pr": True,
        "audit_reports": True,
        "cloudtrail_iam": True,
        "white_label_reports": False,
        "portfolio_rollup": False,
    },
    "agency": {
        "max_aws_accounts": 25,
        "ai_explanations_per_month": 200_000,
        "drift_history": True,
        "alerts": True,
        "scheduled_scans": True,
        "notifications": True,
        "destructive_remediation": True,
        "github_pr": True,
        "audit_reports": True,
        "cloudtrail_iam": True,
        "white_label_reports": True,
        "portfolio_rollup": True,
    },
}

_LEGACY_TIER_MAP = {"pro": "startup"}


def normalize_tier(tier: Optional[str]) -> str:
    """Normalize a stored tier name, mapping legacy ``pro`` to ``startup``."""
    raw = (tier or "free").strip().lower()
    return _LEGACY_TIER_MAP.get(raw, raw)


def entitlements_for(tier: Optional[str]) -> dict:
    """Return a copy of the feature and quota entitlements for ``tier``."""
    normalized = normalize_tier(tier)
    return dict(TIER_ENTITLEMENTS.get(normalized, TIER_ENTITLEMENTS["free"]))


class ScanError(Exception):
    """Base error raised by core scan execution."""


class QuotaExhaustedError(ScanError):
    """Raised when the caller has exhausted their monthly AI explanation quota."""


class AiUnavailableError(ScanError):
    """Raised when AI analysis cannot run due to missing config or provider outage."""

    def __init__(self, message: str, status_code: int = 503):
        super().__init__(message)
        self.status_code = status_code


class AllRegionsFailedError(ScanError):
    """Raised when every requested AWS region failed and produced zero findings."""

    def __init__(self, message: str, first_error: Optional[Exception] = None):
        super().__init__(message)
        self.first_error = first_error


def format_utc(dt: Optional[datetime]) -> Optional[str]:
    from datetime import timezone

    if dt is None:
        return None
    if not isinstance(dt, datetime):
        return str(dt)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def finding_uid(resource_id: str, issue: str) -> str:
    """Stable per-finding key combining resource ID and issue label."""
    return f"{resource_id}::{issue}"


def monthly_ai_remaining(record: UserSubscription, month: str) -> int:
    limit = entitlements_for(record.effective_tier)["ai_explanations_per_month"]
    used = (record.ai_used or 0) if record.ai_month == month else 0
    return max(0, limit - used)


def _lock_subscription(db: Session, uid: str) -> UserSubscription:
    return (
        db.query(UserSubscription)
        .filter_by(user_id=uid)
        .populate_existing()
        .with_for_update()
        .one()
    )


def reserve_ai_quota(
    db: Session,
    uid: str,
    requested: int,
    *,
    month: Optional[str] = None,
) -> tuple[int, str]:
    """Atomically reserve up to ``requested`` monthly AI explanation units.

    Acquires ``FOR UPDATE`` only for the DB write and commits immediately so no
    row lock is ever held across external AWS or LLM network calls.
    """
    active_month = month or utcnow().strftime("%Y-%m")
    if requested <= 0:
        return 0, active_month

    record = _lock_subscription(db, uid)
    if record.ai_month != active_month:
        record.ai_month = active_month
        record.ai_used = 0
    limit = entitlements_for(record.effective_tier)["ai_explanations_per_month"]
    used = record.ai_used or 0
    remaining = max(0, limit - used)
    reserved = min(int(requested), remaining)
    if reserved > 0:
        record.ai_used = used + reserved
    db.commit()
    return reserved, active_month


def refund_ai_quota(
    db: Session,
    uid: str,
    amount: int,
    month: str,
) -> None:
    """Atomically refund unused or failed AI explanation units for ``month``."""
    if amount <= 0:
        return
    try:
        record = _lock_subscription(db, uid)
        if record.ai_month == month:
            record.ai_used = max(0, (record.ai_used or 0) - int(amount))
        db.commit()
    except Exception:
        logger.exception("Failed to refund %s AI quota unit(s) for user %s", amount, uid)
        try:
            db.rollback()
        except Exception:
            pass


def deduct_credits(db: Session, uid: str, amount: int) -> int:
    """Atomically deduct ``amount`` credits under a short row lock."""
    record = _lock_subscription(db, uid)
    if amount > 0:
        record.credits = max(0, (record.credits or 0) - int(amount))
    db.commit()
    return record.credits or 0


def _aws_error_code(exc: Exception) -> str:
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        err = resp.get("Error") or {}
        if isinstance(err, dict):
            return str(err.get("Code") or "").strip()
    return ""


def is_fatal_aws_auth_error(exc: Exception) -> bool:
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
    if code == "AccessDenied" and "assumerole" in str(exc).lower():
        return True
    return False


def _creds_from_connection(connection: AwsConnection) -> dict:
    return {
        "role_arn": (connection.role_arn or "").strip(),
        "external_id": (connection.external_id or "").strip(),
        "aws_access_key": "",
        "aws_secret_key": "",
        "connection_id": connection.id,
    }


def _default_build_engine(creds: dict, region: str, *, db: Optional[Session] = None) -> AWSEngine:
    if creds.get("role_arn"):
        return AWSEngine(
            region=region,
            role_arn=creds["role_arn"],
            external_id=creds.get("external_id", ""),
            db=db,
        )
    return AWSEngine(
        aws_access_key=creds.get("aws_access_key", ""),
        aws_secret_key=creds.get("aws_secret_key", ""),
        region_name=region,
        db=db,
    )


def _bound_str(value: object, max_len: int) -> Optional[str]:
    if value is None:
        return None
    text_val = redact_secrets_in_text(str(value))
    if len(text_val) > max_len:
        return text_val[: max_len - 3] + "..."
    return text_val


def _bound_metrics(metrics: object) -> dict:
    """Keep stored metrics bounded and JSON-safe without huge nested blobs."""
    if not isinstance(metrics, dict):
        return {}
    bounded: dict = {}
    for key, val in list(metrics.items())[:25]:
        k = str(key)[:64]
        if val is None or isinstance(val, (bool, int, float)):
            bounded[k] = val
        elif isinstance(val, str):
            bounded[k] = _bound_str(val, 256)
        elif isinstance(val, list):
            bounded[k] = [
                _bound_str(item, 128) if not isinstance(item, (bool, int, float)) else item
                for item in val[:10]
            ]
        else:
            bounded[k] = _bound_str(val, 256)
    return bounded


def build_finding_payload(finding: dict, analysis: dict, requested_region: str) -> dict:
    """Build the full API finding payload for responses."""
    metrics = finding.get("metrics", {}) or {}
    actionable = finding.get("actionable")
    if actionable is None:
        actionable = metrics.get("actionable", True)
    artifacts = generate_remediation_artifacts(finding)
    raw_cpu = metrics.get("cpu_avg")
    cpu_display = f"{raw_cpu}%" if isinstance(raw_cpu, (int, float)) else None
    return {
        "uid": finding_uid(finding["resource_id"], finding["issue"]),
        "id": finding["resource_id"],
        "type": f"{finding['issue']} ({finding['resource_type']})",
        "service": finding_service_category(finding),
        "inst": metrics.get("instance_type", finding["resource_type"]),
        "cpu": cpu_display,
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
        "manual_review": bool(finding.get("manual_review") or metrics.get("manual_review", False)),
        "blocking_dependencies": metrics.get("blocking_dependencies") or [],
        "remediation_mode": finding.get("remediation_mode") or metrics.get("remediation_mode"),
        "cli_command": artifacts.get("cli_command"),
        "terraform_diff": artifacts.get("terraform_diff"),
        "reversible": bool(artifacts.get("reversible", True)),
    }


def build_stored_finding(finding: dict, analysis: dict, requested_region: str = "") -> dict:
    """Build the bounded finding object persisted in ``InfrastructureLog.findings``."""
    metrics = finding.get("metrics", {}) or {}
    actionable = finding.get("actionable")
    if actionable is None:
        actionable = metrics.get("actionable", True)
    artifacts = generate_remediation_artifacts(finding)
    return {
        "id": finding["resource_id"],
        "uid": finding_uid(finding["resource_id"], finding["issue"]),
        "res_type": finding["resource_type"],
        "service": finding_service_category(finding),
        "issue": finding["issue"],
        "severity": finding.get("severity") or "medium",
        "region": finding.get("region", requested_region),
        "cost": finding.get("estimated_monthly_cost", 0),
        "save": analysis.get("estimated_savings", 0),
        "explanation": _bound_str(analysis.get("explanation"), 1000),
        "business_impact": _bound_str(analysis.get("business_impact"), 600),
        "recommended_action": _bound_str(analysis.get("recommended_action"), 600),
        "metrics": _bound_metrics(metrics),
        "actionable": bool(actionable),
        "cli_command": _bound_str(artifacts.get("cli_command"), 1500),
        "terraform_diff": _bound_str(artifacts.get("terraform_diff"), 2500),
        "reversible": bool(artifacts.get("reversible", True)),
    }


def log_scan_failure(
    db: Session,
    scan_id: str,
    user_id: str,
    region: str,
    message: str,
    *,
    role_arn: Optional[str] = None,
) -> None:
    try:
        db.rollback()
    except Exception:
        logger.exception("Failed to roll back session before recording scan failure")
    try:
        db.add(
            InfrastructureLog(
                scan_id=scan_id,
                user_id=user_id,
                role_arn=role_arn or None,
                region=region,
                findings=[],
                findings_count=0,
                status="failed",
                error_message=redact_secrets_in_text(message)[:500],
            )
        )
        db.commit()
    except Exception:
        logger.exception("Failed to persist scan failure for %s", scan_id)
        try:
            db.rollback()
        except Exception:
            pass


def list_enabled_regions(
    creds: dict,
    *,
    engine_builder: Optional[Callable[..., AWSEngine]] = None,
    db: Optional[Session] = None,
) -> list[str]:
    from botocore.exceptions import BotoCoreError, ClientError

    builder = engine_builder or _default_build_engine
    engine = builder(creds, "us-east-1", db=db)

    try:
        ec2_client = engine.client("ec2")
        regions = sorted(r["RegionName"] for r in ec2_client.describe_regions()["Regions"])
        if regions:
            return regions
    except (ClientError, BotoCoreError) as exc:
        if is_fatal_aws_auth_error(exc):
            raise
        code = ""
        if isinstance(exc, ClientError):
            code = exc.response.get("Error", {}).get("Code", "")
        logger.warning(
            "ec2:DescribeRegions unavailable (%s); falling back to botocore region list",
            code or type(exc).__name__,
        )

    fallback = sorted(engine.session.get_available_regions("ec2") or [])
    if not fallback:
        fallback = [
            "us-east-1", "us-east-2", "us-west-1", "us-west-2",
            "eu-west-1", "eu-west-2", "eu-central-1",
            "ap-south-1", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
            "ca-central-1", "sa-east-1",
        ]
    return fallback


def scan_region(
    creds: dict,
    region: str,
    *,
    services: Optional[list[str]] = None,
    engine_builder: Optional[Callable[..., AWSEngine]] = None,
    db: Optional[Session] = None,
) -> list:
    builder = engine_builder or _default_build_engine
    engine = builder(creds, region, db=db)
    if services is not None:
        return engine.execute_full_scan(include_global=False, services=services)
    return engine.execute_full_scan(include_global=False)


def scan_global_resources(
    creds: dict,
    *,
    services: Optional[list[str]] = None,
    engine_builder: Optional[Callable[..., AWSEngine]] = None,
    db: Optional[Session] = None,
) -> list:
    normalized = normalize_service_filter(services)
    if normalized is not None and "s3" not in normalized:
        return []
    builder = engine_builder or _default_build_engine
    engine = builder(creds, "us-east-1", db=db)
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
        except Exception as exc:
            logger.warning("Global %s scan failed: %s", label, redact_secrets_in_text(str(exc)))
    return findings


def _merge_scoped_findings(
    previous_findings: list,
    new_findings: list[dict],
    scanned_services: set[str],
    previous_region: Optional[str],
    scan_region: str,
) -> tuple[list[dict], str, bool]:
    """Merge a service-scoped scan into a previous account snapshot when region scopes match.

    Returns ``(merged_findings, persisted_region, did_merge)``.
    """
    prev_items = [f for f in (previous_findings or []) if isinstance(f, dict)]
    if not previous_region:
        return new_findings, scan_region, False

    if previous_region == scan_region:
        preserved = [
            f for f in prev_items if finding_service_category(f) not in scanned_services
        ]
        return preserved + new_findings, scan_region, True

    if previous_region == "all" and scan_region != "all":
        preserved = []
        for f in prev_items:
            cat = finding_service_category(f)
            if cat in scanned_services and (
                is_global_service(cat) or (f.get("region") or "") == scan_region
            ):
                continue
            preserved.append(f)
        return preserved + new_findings, "all", True

    # Incompatible region scopes (e.g. us-east-1 vs eu-west-1, or us-east-1 vs all):
    # avoid mixing stale findings from another region.
    return new_findings, scan_region, False


def _latest_compatible_log(
    db: Session,
    uid: str,
    role_arn: Optional[str],
) -> Optional[InfrastructureLog]:
    query = db.query(InfrastructureLog).filter(
        InfrastructureLog.user_id == uid,
        InfrastructureLog.status.in_(["completed", "partial"]),
    )
    if role_arn:
        query = query.filter(InfrastructureLog.role_arn == role_arn)
    else:
        query = query.filter(InfrastructureLog.role_arn.is_(None))
    return query.order_by(InfrastructureLog.timestamp.desc(), InfrastructureLog.id.desc()).first()


def execute_scan(
    db: Session,
    uid: str,
    connection: Optional[AwsConnection],
    region: str,
    use_ai: bool = False,
    services: Optional[list[str]] = None,
    *,
    creds: Optional[dict] = None,
    scan_id: Optional[str] = None,
    region_scanner: Optional[Callable[[dict, str], list]] = None,
    global_scanner: Optional[Callable[[dict], list]] = None,
    engine_builder: Optional[Callable[..., AWSEngine]] = None,
    ai_is_configured: Optional[Callable[[], bool]] = None,
    ai_explainer: Optional[Callable[[dict], tuple[dict, int]]] = None,
) -> dict:
    """Execute a cloud scan, persist ``InfrastructureLog``, and return structured results.

    Safe to call directly from both FastAPI routes and ``scheduled_scan.py``.
    No DB ``FOR UPDATE`` lock is held during AWS or LLM I/O.
    """
    resolved_scan_id = scan_id or str(uuid.uuid4())
    resolved_creds = creds if creds is not None else (_creds_from_connection(connection) if connection else None)
    if not resolved_creds:
        raise ValueError("AWS connection or credentials are required.")

    role_arn = (resolved_creds.get("role_arn") or "") or None
    normalized_services = normalize_service_filter(services)
    service_list = sorted(normalized_services) if normalized_services is not None else None
    check_ai_cfg = ai_is_configured or ai_configured
    run_ai_explain = ai_explainer or explain_finding

    if use_ai and not check_ai_cfg():
        raise AiUnavailableError("AI analysis is not configured on this deployment.", status_code=503)

    user_record = db.query(UserSubscription).filter_by(user_id=uid).first()
    if user_record is None:
        user_record = UserSubscription(user_id=uid, subscription_tier="free", credits=1000)
        db.add(user_record)
        db.commit()
        db.refresh(user_record)

    user_tier = normalize_tier(user_record.effective_tier)
    active_month = utcnow().strftime("%Y-%m")
    if use_ai and monthly_ai_remaining(user_record, active_month) <= 0:
        raise QuotaExhaustedError(
            "Monthly AI limit reached. Run a scan with AI off or wait for the next UTC month."
        )

    # End the read-only preflight transaction so no DB session remains idle in
    # transaction while multi-region AWS or LLM network calls execute.
    in_tx = getattr(db, "in_transaction", None)
    if callable(in_tx) and in_tx():
        db.rollback()

    logger.info(
        "Starting cloud audit region=%s scan=%s tier=%s use_ai=%s services=%s",
        region, resolved_scan_id, user_tier, use_ai, service_list or "all",
    )

    try:
        if region == "all":
            regions = list_enabled_regions(resolved_creds, engine_builder=engine_builder, db=db)
            logger.info("All-regions scan will cover %s region(s)", len(regions))
        else:
            regions = [region]

        raw_findings: list = []
        failed_regions: list[str] = []
        first_region_error: Optional[Exception] = None

        def _invoke_region(reg: str, use_db: Optional[Session]) -> list:
            if region_scanner is not None:
                return region_scanner(resolved_creds, reg)
            return scan_region(
                resolved_creds,
                reg,
                services=service_list,
                engine_builder=engine_builder,
                db=use_db,
            )

        if len(regions) == 1:
            # Single region runs directly on caller thread so db price cache is thread-safe.
            reg = regions[0]
            try:
                raw_findings.extend(_invoke_region(reg, db))
            except Exception as exc:
                logger.warning("Failed to scan region %s: %s", reg, redact_secrets_in_text(str(exc)))
                first_region_error = exc
                failed_regions.append(reg)
        else:
            # Multi-region fans out over the shared bounded executor (no shared Session across threads).
            future_map = {
                _REGION_EXECUTOR.submit(_invoke_region, reg, None): reg for reg in regions
            }
            for future in concurrent.futures.as_completed(future_map):
                reg = future_map[future]
                try:
                    raw_findings.extend(future.result())
                except Exception as exc:
                    logger.warning("Failed to scan region %s: %s", reg, redact_secrets_in_text(str(exc)))
                    if first_region_error is None:
                        first_region_error = exc
                    failed_regions.append(reg)

        # Run account-global S3 checks once per scan unless filtered out.
        if global_scanner is not None:
            global_findings = global_scanner(resolved_creds) if (normalized_services is None or "s3" in normalized_services) else []
        else:
            global_findings = scan_global_resources(
                resolved_creds,
                services=service_list,
                engine_builder=engine_builder,
                db=db,
            )
        if global_findings:
            logger.info("Global scanners added %s finding(s)", len(global_findings))
            raw_findings.extend(global_findings)

        if failed_regions and len(failed_regions) == len(regions) and not raw_findings:
            raise AllRegionsFailedError(
                "We couldn't read any of the selected AWS regions. Double-check your connection and permissions.",
                first_error=first_region_error,
            )

        raw_findings = raw_findings[:MAX_FINDINGS_PER_SCAN]

        reserved_ai = 0
        reserved_month = active_month
        if use_ai:
            if raw_findings:
                reserved_ai, reserved_month = reserve_ai_quota(
                    db, uid, len(raw_findings), month=active_month
                )
                if reserved_ai <= 0:
                    raise QuotaExhaustedError(
                        "Monthly AI limit reached. Run a scan with AI off or wait for the next UTC month."
                    )
                affordable = reserved_ai
            else:
                affordable = 0
        else:
            affordable = MAX_FINDINGS_PER_SCAN

        analyzable = raw_findings[:affordable]
        deferred = raw_findings[affordable:]

        logger.info(
            "Scan %s produced %s findings; analysing %s under '%s' quota (use_ai=%s)",
            resolved_scan_id, len(raw_findings), len(analyzable), user_tier, use_ai,
        )

        def _process_finding(finding: dict):
            try:
                if use_ai:
                    analysis, cost = run_ai_explain(finding)
                else:
                    analysis, cost = deterministic_explain_finding(finding)
                return finding, analysis, cost, None
            except RuntimeError as exc:
                return finding, None, 0, str(exc)

        results = []
        if analyzable:
            futures = [_AI_EXECUTOR.submit(_process_finding, f) for f in analyzable]
            results = [fut.result() for fut in futures]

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
        if use_ai and quota_error and not any(analysis for _, analysis, _, _ in results):
            if reserved_ai > 0:
                refund_ai_quota(db, uid, reserved_ai, reserved_month)
            log_scan_failure(db, resolved_scan_id, uid, region, quota_error, role_arn=role_arn)
            if "ERROR_INSUFFICIENT_FUNDS" in quota_error:
                raise AiUnavailableError(
                    "The AI provider is temporarily unavailable. Please try again later.",
                    status_code=503,
                )
            raise AiUnavailableError(
                "The AI provider is currently overloaded. Please try again later.",
                status_code=503,
            )

        ai_evaluated_queue = []
        stored_findings = []
        credits_used = 0
        degraded = 0

        for finding, analysis, cost, _error in results:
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
            ai_evaluated_queue.append(build_finding_payload(finding, analysis, region))
            stored_findings.append(build_stored_finding(finding, analysis, region))

        for finding in deferred:
            analysis, _ = deterministic_explain_finding(finding)
            payload = build_finding_payload(finding, analysis, region)
            payload["requires_upgrade"] = True
            ai_evaluated_queue.append(payload)
            stored_findings.append(build_stored_finding(finding, analysis, region))

        if use_ai:
            succeeded = len(results) - degraded
            unused = max(0, reserved_ai - succeeded)
            if unused > 0:
                refund_ai_quota(db, uid, unused, reserved_month)
            credits_remaining = deduct_credits(db, uid, credits_used)
        else:
            refreshed = db.query(UserSubscription).filter_by(user_id=uid).first()
            credits_remaining = (refreshed.credits or 0) if refreshed else 0

        persisted_findings = stored_findings
        persisted_region = region
        snapshot_merged = False
        if normalized_services is not None:
            prev_log = _latest_compatible_log(db, uid, role_arn)
            if prev_log is not None:
                persisted_findings, persisted_region, snapshot_merged = _merge_scoped_findings(
                    prev_log.findings or [],
                    stored_findings,
                    normalized_services,
                    prev_log.region,
                    region,
                )

        db.add(
            InfrastructureLog(
                scan_id=resolved_scan_id,
                user_id=uid,
                role_arn=role_arn,
                region=persisted_region,
                findings=persisted_findings,
                findings_count=len(persisted_findings),
                status="completed" if not failed_regions else "partial",
                error_message=f"Could not scan: {', '.join(failed_regions)}" if failed_regions else None,
            )
        )
        db.commit()

        return {
            "status": "success",
            "data": ai_evaluated_queue,
            "scan_id": resolved_scan_id,
            "timestamp": format_utc(utcnow()),
            "findings_count": len(ai_evaluated_queue),
            "tier_applied": user_tier,
            "use_ai": use_ai,
            "credits_remaining": credits_remaining,
            "deferred_count": len(deferred),
            "degraded_count": degraded,
            "failed_regions": failed_regions,
            "services_applied": service_list,
            "snapshot_merged": snapshot_merged,
            "snapshot_region": persisted_region,
            "stored_findings": persisted_findings,
            "role_arn": role_arn,
        }
    except (QuotaExhaustedError, AiUnavailableError, AllRegionsFailedError):
        raise
    except Exception as exc:
        if use_ai and 'reserved_ai' in locals() and reserved_ai > 0:
            refund_ai_quota(db, uid, reserved_ai, reserved_month)
        log_scan_failure(db, resolved_scan_id, uid, region, str(exc), role_arn=role_arn)
        raise
