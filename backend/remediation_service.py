"""Shared AWS remediation metadata, preflight checks, and synchronous executors.

Framework-agnostic domain service shared by the REST API (``backend/app.py``)
and the MCP server (``backend/mcp_server.py``). Intentionally contains no
FastAPI or MCP imports.

Note: ``scale_instance`` is intentionally excluded from
``execute_sync_remediation`` because REST executes it asynchronously via a
``RemediationJob`` (HTTP 202) whereas MCP executes it synchronously with an
EC2 waiter.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Callable, Dict, Optional, Tuple

from aws_engine import AWSEngine
from db import utcnow

MAX_RETENTION_DAYS = 3653

# Canonical 12-action metadata table: action_type -> (resource_type, default_issue).
ACTION_RESOURCE_META: Dict[str, Tuple[str, str]] = {
    "stop_instance": ("ec2", "Idle Instance"),
    "delete_instance": ("ec2", "Stopped Instance"),
    "scale_instance": ("ec2", "Scaling Candidate"),
    "delete_volume": ("ebs_volume", "Unattached Volume"),
    "delete_vpc": ("vpc", "Unused VPC"),
    "stop_rds": ("rds", "Idle Database Instance"),
    "delete_rds": ("rds", "Idle Database Instance"),
    "secure_s3": ("s3_bucket", "Public Access Block Disabled"),
    "revoke_sg_ingress": ("security_group", "Overly Permissive Ingress Rule"),
    "set_log_retention": ("cloudwatch_log_group", "Unbounded Log Retention"),
    "release_eip": ("elastic_ip", "Unattached Elastic IP"),
    "delete_nat_gateway": ("nat_gateway", "Idle NAT Gateway"),
}

SUPPORTED_REMEDIATION_ACTIONS: frozenset[str] = frozenset(ACTION_RESOURCE_META)


class RemediationValidationError(ValueError):
    """Validation or precondition error whose message is safe to return to clients."""


def validate_retention_days(retention_days: int) -> int:
    """Validate CloudWatch Logs retention_days within AWS-supported bounds."""
    if isinstance(retention_days, bool) or not isinstance(retention_days, int):
        raise RemediationValidationError("retention_days must be a positive integer.")
    if retention_days <= 0:
        raise RemediationValidationError("retention_days must be positive.")
    if retention_days > MAX_RETENTION_DAYS:
        raise RemediationValidationError(
            f"retention_days must not exceed {MAX_RETENTION_DAYS}."
        )
    return retention_days


def build_remediation_finding(
    resource_id: str,
    action: str = "",
    *,
    issue: str = "",
    resource_type: str = "",
    region: str = "us-east-1",
    target_type: str = "t3.micro",
) -> Dict[str, Any]:
    """Map an action or finding attributes to the dict expected by ``generate_remediation_artifacts``."""
    if action and action in ACTION_RESOURCE_META:
        rtype, mapped_issue = ACTION_RESOURCE_META[action]
        metrics: Dict[str, Any] = {}
        if action == "scale_instance":
            metrics["suggested_type"] = target_type or "t3.micro"
            metrics["current_instance_type"] = "<current_type>"
        elif action == "release_eip":
            metrics["allocation_id"] = resource_id
        return {
            "resource_id": resource_id,
            "resource_type": rtype,
            "issue": mapped_issue,
            "region": region,
            "metrics": metrics,
        }

    fallback_type = resource_type or ("AWS_Resource" if action else "")
    fallback_issue = issue or action
    metrics = {}
    issue_lower = fallback_issue.lower()
    if fallback_type.strip().lower() == "ec2" and (
        "over-provisioned" in issue_lower or "scaling" in issue_lower
    ):
        metrics["suggested_type"] = target_type or "t3.medium"
        metrics["current_instance_type"] = "<current_type>"
    return {
        "resource_id": resource_id,
        "resource_type": fallback_type,
        "issue": fallback_issue,
        "region": region,
        "metrics": metrics,
    }


def run_preflight_checks(
    engine: AWSEngine,
    action: str,
    resource_id: str,
    *,
    retention_days: Optional[int] = None,
) -> None:
    """Validate target existence and safety preconditions without mutating AWS."""
    if not resource_id or not resource_id.strip():
        raise RemediationValidationError("resource_id must not be empty.")

    if action in ("stop_instance", "scale_instance"):
        engine.assert_instance_stoppable(resource_id)
    elif action == "delete_instance":
        engine.assert_instance_terminable(resource_id)
    elif action == "delete_volume":
        engine.assert_volume_deletable(resource_id)
    elif action == "stop_rds":
        engine.assert_rds_stoppable(resource_id)
    elif action == "delete_rds":
        pages = engine.client("rds").describe_db_instances(DBInstanceIdentifier=resource_id)
        databases = pages.get("DBInstances") or []
        if not databases:
            raise RemediationValidationError(f"RDS instance {resource_id} not found.")
        if databases[0].get("DeletionProtection"):
            raise RemediationValidationError(
                f"RDS instance {resource_id} has deletion protection enabled."
            )
    elif action == "delete_vpc":
        vpcs = engine.client("ec2").describe_vpcs(VpcIds=[resource_id]).get("Vpcs", [])
        if not vpcs:
            raise RemediationValidationError(f"VPC {resource_id} not found.")
    elif action == "set_log_retention":
        if retention_days is not None:
            validate_retention_days(retention_days)
    elif action == "revoke_sg_ingress":
        sgs = engine.client("ec2").describe_security_groups(GroupIds=[resource_id]).get(
            "SecurityGroups", []
        )
        if not sgs:
            raise RemediationValidationError(f"Security group {resource_id} not found.")


def execute_sync_remediation(
    engine: AWSEngine,
    action: str,
    resource_id: str,
    *,
    retention_days: Optional[int] = None,
    now_fn: Optional[Callable[[], datetime]] = None,
) -> Tuple[str, str]:
    """Execute one of the 11 synchronous AWS remediation actions.

    Returns ``(message, snapshot_id)`` where ``snapshot_id`` is ``""`` when no
    snapshot was created. ``scale_instance`` is intentionally not handled here.
    """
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
        return (
            f"Stopped idle RDS instance {resource_id}. Storage is still billed while stopped.",
            snapshot_id,
        )

    if action == "delete_rds":
        pages = engine.client("rds").describe_db_instances(DBInstanceIdentifier=resource_id)
        databases = pages.get("DBInstances") or []
        if not databases:
            raise RemediationValidationError(f"RDS instance {resource_id} not found.")
        if databases[0].get("DeletionProtection"):
            raise RemediationValidationError(
                f"RDS instance {resource_id} has deletion protection enabled."
            )
        safe_prefix = re.sub(r"[^A-Za-z0-9-]", "-", resource_id)[:30].strip("-") or "db"
        now = (now_fn or utcnow)()
        snapshot_id = f"tuff-final-{safe_prefix}-{now.strftime('%Y%m%d%H%M%S')}"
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

    if action == "revoke_sg_ingress":
        result = engine.revoke_security_group_ingress(resource_id)
        msg = (
            result
            if isinstance(result, str) and result
            else f"Revoked overly permissive ingress rules on security group {resource_id}."
        )
        return msg, snapshot_id

    if action == "set_log_retention":
        if retention_days is not None:
            validate_retention_days(retention_days)
            return (
                engine.set_log_group_retention(resource_id, retention_days=retention_days),
                snapshot_id,
            )
        return engine.set_log_group_retention(resource_id), snapshot_id

    if action == "release_eip":
        return engine.release_elastic_ip(resource_id), snapshot_id

    if action == "delete_nat_gateway":
        return engine.delete_nat_gateway(resource_id), snapshot_id

    raise RemediationValidationError(f"Unsupported action_type: {action}")
