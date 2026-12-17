#!/usr/bin/env python3
"""Tuff Model Context Protocol (MCP) Server.

Exposes Tuff's Cloud Infrastructure Analysis Engine (cost optimization,
security auditing, AWS resource scanning, and gated remediation) to external
MCP-compliant AI clients over stdio or authenticated streamable-http.
"""

import argparse
from contextvars import ContextVar
import json
import logging
import os
import sys
import uuid
from typing import Any, Callable, Dict, List

# Ensure backend directory is in Python path
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from dotenv import load_dotenv

# Load backend/.env.local then backend/.env before importing local modules;
# importing `db` below also loads the repository root .env as a fallback
# for DATABASE_URL (e.g., when provisioned via `neon init`).
load_dotenv(os.path.join(_HERE, ".env.local"))
load_dotenv(os.path.join(_HERE, ".env"))

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

import ai_insights
from aws_engine import AWSEngine, generate_remediation_artifacts
from db import (
    ExecutionLog,
    InfrastructureLog,
    SessionLocal,
    set_rls_user_context,
)
from security import verify_mcp_bearer_token

logger = logging.getLogger("tuff.mcp")

# Read-only by default; live AWS mutations require --allow-write or TUFF_MCP_ALLOW_WRITE=true.
ALLOW_WRITE: bool = os.getenv("TUFF_MCP_ALLOW_WRITE", "false").strip().lower() == "true"

# Tenant scope per request: defaults to local_stdio_user in stdio mode, overridden per
# authenticated request in streamable-http mode.
_current_tenant_id: ContextVar[str] = ContextVar("_current_tenant_id", default="local_stdio_user")

_READ_ONLY_ANNOTATIONS = ToolAnnotations(readOnlyHint=True, destructiveHint=False)
_DESTRUCTIVE_ANNOTATIONS = ToolAnnotations(readOnlyHint=False, destructiveHint=True)

_SUPPORTED_REMEDIATION_ACTIONS = frozenset({
    "stop_instance",
    "delete_instance",
    "delete_volume",
    "delete_vpc",
    "stop_rds",
    "secure_s3",
    "scale_instance",
    "set_log_retention",
    "release_eip",
    "delete_nat_gateway",
    "revoke_sg_ingress",
})

# Initialize MCP Server
mcp = MCPServer("tuff")


async def _tenant_context_middleware(ctx: Any, call_next: Callable[[Any], Any]) -> Any:
    """Propagate verified HTTP tenant identity into the MCP ServerSession task."""
    request = getattr(ctx, "request", None)
    if request is None:
        return await call_next(ctx)

    uid = getattr(getattr(request, "state", None), "tuff_uid", None)
    if not uid:
        auth_header = request.headers.get("authorization", "")
        claims = verify_mcp_bearer_token(auth_header)
        uid = str(claims.get("uid") or "").strip()

    if not uid:
        raise ValueError("Authenticated request is missing a tenant uid")

    token = _current_tenant_id.set(uid)
    try:
        return await call_next(ctx)
    finally:
        _current_tenant_id.reset(token)


mcp.middleware.append(_tenant_context_middleware)


class BearerAuthMiddleware:
    """ASGI middleware enforcing Bearer auth and setting tenant context for HTTP requests."""

    def __init__(self, app: Any) -> None:
        self.app = app

    @staticmethod
    async def _send_unauthorized(send: Any, detail: str) -> None:
        body = json.dumps({"error": "unauthorized", "detail": detail}).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"www-authenticate", b"Bearer"),
            ],
        })
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        try:
            claims = verify_mcp_bearer_token(headers.get("authorization", ""))
        except ValueError as exc:
            await self._send_unauthorized(send, str(exc))
            return

        uid = str(claims.get("uid") or "").strip()
        if not uid:
            await self._send_unauthorized(send, "Token missing user identifier")
            return

        scope.setdefault("state", {})["tuff_uid"] = uid
        token = _current_tenant_id.set(uid)
        try:
            await self.app(scope, receive, send)
        finally:
            _current_tenant_id.reset(token)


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


def _resolve_aws_engine(
    region: str = "us-east-1",
    role_arn: str = "",
    external_id: str = "",
) -> AWSEngine:
    """Resolve an AWSEngine using STS AssumeRole or ambient AWS credentials/profile."""
    target_region = (
        region.strip()
        or os.getenv("AWS_REGION", "").strip()
        or os.getenv("AWS_DEFAULT_REGION", "").strip()
        or "us-east-1"
    )
    resolved_role_arn = role_arn.strip() or os.getenv("TUFF_AWS_ROLE_ARN", "").strip()
    resolved_external_id = external_id.strip() or os.getenv("TUFF_AWS_EXTERNAL_ID", "").strip()

    kwargs: Dict[str, Any] = {"region_name": target_region}
    if resolved_role_arn:
        kwargs["role_arn"] = resolved_role_arn
        if resolved_external_id:
            kwargs["external_id"] = resolved_external_id
    return AWSEngine(**kwargs)


def _finding_monthly_savings(finding: Dict[str, Any]) -> float:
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
) -> Dict[str, Any]:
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
        "delete_vpc": ("vpc", "Unused VPC", {}),
        "set_log_retention": ("cloudwatch_log_group", "Unbounded Log Retention", {}),
        "release_eip": ("elastic_ip", "Unattached Elastic IP", {"allocation_id": resource_id}),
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

    metrics: Dict[str, Any] = {}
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
        raise ValueError("resource_id must not be empty.")

    if action in ("stop_instance", "scale_instance"):
        engine.assert_instance_stoppable(resource_id)
    elif action == "delete_instance":
        engine.assert_instance_terminable(resource_id)
    elif action == "delete_volume":
        engine.assert_volume_deletable(resource_id)
    elif action == "stop_rds":
        engine.assert_rds_stoppable(resource_id)
    elif action == "delete_vpc":
        vpcs = engine.client("ec2").describe_vpcs(VpcIds=[resource_id]).get("Vpcs", [])
        if not vpcs:
            raise ValueError(f"VPC {resource_id} not found.")
    elif action == "set_log_retention":
        if retention_days <= 0:
            raise ValueError("retention_days must be positive.")
    elif action == "revoke_sg_ingress":
        sgs = engine.client("ec2").describe_security_groups(GroupIds=[resource_id]).get(
            "SecurityGroups", []
        )
        if not sgs:
            raise ValueError(f"Security group {resource_id} not found.")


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
        return f"Resized instance {resource_id} to {target_type} and restarted it.", snapshot_id

    if action == "set_log_retention":
        return engine.set_log_group_retention(resource_id, retention_days=retention_days), snapshot_id

    if action == "release_eip":
        return engine.release_elastic_ip(resource_id), snapshot_id

    if action == "delete_nat_gateway":
        return engine.delete_nat_gateway(resource_id), snapshot_id

    if action == "revoke_sg_ingress":
        return engine.revoke_security_group_ingress(resource_id), snapshot_id

    raise ValueError(f"Unsupported action_type: {action}")


# ---------------------------------------------------------------------------
# MCP Tools
# ---------------------------------------------------------------------------


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_audit_aws(
    region: str = "us-east-1",
    services: str = "all",
    include_global: bool = True,
    explain_with_ai: bool = False,
) -> Dict[str, Any]:
    """Audit AWS resources for cost waste and security risks using ambient/role credentials.

    `services`: 'all' or comma-separated subset of ec2,ebs,s3,rds,vpc,nat,eip,snapshots,elb,logs,sg,ai.
    """
    try:
        engine = _resolve_aws_engine(region)
        findings: List[Dict[str, Any]] = []
        requested = {s.strip().lower() for s in services.split(",") if s.strip()} or {"all"}
        run_all = "all" in requested

        scanner_groups = [
            ("ec2", "EC2", (engine.scan_zombie_ec2, engine.scan_stopped_ec2, engine.scan_scaling_candidates)),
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
                logger.warning("%s scan error: %s", label, e)

        unique_findings: List[Dict[str, Any]] = []
        seen_keys = set()
        for f in findings:
            key = (f.get("resource_id"), f.get("issue"))
            if key not in seen_keys:
                seen_keys.add(key)
                unique_findings.append(f)

        total_monthly_savings = sum(_finding_monthly_savings(f) for f in unique_findings)
        severity_breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in unique_findings:
            sev = (f.get("severity") or "low").lower()
            severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1

        if explain_with_ai and ai_insights.ai_configured():
            for f in unique_findings:
                if f.get("severity") in ("critical", "high"):
                    try:
                        exp, _ = ai_insights.explain_finding(f)
                        f["ai_explanation"] = exp
                    except Exception as ai_err:
                        logger.warning("AI explanation failed for %s: %s", f.get("resource_id"), ai_err)

        scan_id = str(uuid.uuid4())
        tenant_id = _current_tenant_id.get()
        try:
            db = SessionLocal()
            try:
                set_rls_user_context(db, tenant_id)
                log_entry = InfrastructureLog(
                    scan_id=scan_id,
                    user_id=tenant_id,
                    region=region,
                    findings=unique_findings,
                    findings_count=len(unique_findings),
                    status="completed",
                )
                db.add(log_entry)
                db.commit()
            finally:
                db.close()
        except Exception as db_err:
            logger.debug("Database record skipped: %s", db_err)

        return {
            "scan_id": scan_id,
            "region": region,
            "total_findings": len(unique_findings),
            "estimated_monthly_savings_usd": round(total_monthly_savings, 2),
            "estimated_annual_savings_usd": round(total_monthly_savings * 12, 2),
            "severity_counts": severity_breakdown,
            "findings": unique_findings,
        }

    except Exception as exc:
        logger.error("Audit failed: %s", exc, exc_info=True)
        return {
            "error": str(exc),
            "region": region,
            "status": "failed",
        }


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_get_cost_waste_report(region: str = "us-east-1") -> Dict[str, Any]:
    """Generate a FinOps waste report ranking idle or oversized AWS resources by monthly savings."""
    audit = tuff_audit_aws(
        region=region,
        services="all",
        include_global=False,
        explain_with_ai=False,
    )

    if "error" in audit:
        return audit

    cost_findings = [
        f for f in audit.get("findings", [])
        if _finding_monthly_savings(f) > 0
    ]
    cost_findings.sort(key=_finding_monthly_savings, reverse=True)

    by_type: Dict[str, Dict[str, Any]] = {}
    for f in cost_findings:
        rtype = f.get("resource_type", "unknown")
        if rtype not in by_type:
            by_type[rtype] = {"count": 0, "monthly_savings": 0.0, "items": []}
        savings = _finding_monthly_savings(f)
        by_type[rtype]["count"] += 1
        by_type[rtype]["monthly_savings"] = round(by_type[rtype]["monthly_savings"] + savings, 2)
        by_type[rtype]["items"].append({
            "resource_id": f.get("resource_id"),
            "issue": f.get("issue"),
            "monthly_savings_usd": savings,
            "recommendation": f.get("recommendation"),
            "action_type": f.get("action_type"),
        })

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
def tuff_get_security_risks(region: str = "us-east-1") -> Dict[str, Any]:
    """Scan AWS for public S3, open security groups, orphaned VPCs, and high/critical risks."""
    audit = tuff_audit_aws(
        region=region,
        services="all",
        include_global=True,
        explain_with_ai=False,
    )

    if "error" in audit:
        return audit

    security_findings = [
        f for f in audit.get("findings", [])
        if (f.get("severity") or "").lower() in ("critical", "high")
        or (f.get("resource_type") or "").lower() in ("s3", "s3_bucket", "vpc", "security_group")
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
) -> Dict[str, Any]:
    """Return root-cause analysis, AWS CLI command, and Terraform diff for a finding."""
    finding_dict = {
        "resource_id": resource_id,
        "issue": issue,
        "resource_type": resource_type,
        "details": details,
        "severity": severity,
    }
    artifacts = generate_remediation_artifacts(
        _build_artifact_finding(
            resource_id=resource_id,
            issue=issue,
            resource_type=resource_type,
            target_type="t3.medium",
        )
    )
    cli_cmd = artifacts["cli_command"]
    if cli_cmd.startswith("# Manual remediation required"):
        cli_cmd = f"# Review resource {resource_id} in AWS Console"

    if ai_insights.ai_configured():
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
            logger.warning("AI explanation fell back to heuristic playbook: %s", e)

    rtype = resource_type.strip().lower()
    issue_lower = issue.lower()
    if rtype == "s3" or "s3" in issue_lower:
        remediation_steps = [
            f"1. Verify if {resource_id} contains public assets.",
            "2. Apply S3 Public Access Block immediately if not public.",
            "3. Audit bucket policies and ACLs for Principal: '*' grants.",
        ]
    elif rtype in ("ebs", "ebs_volume") or "ebs" in issue_lower:
        remediation_steps = [
            f"1. Check if volume {resource_id} is needed for recovery.",
            "2. Create a snapshot backup before deletion.",
            f"3. Delete volume {resource_id} to eliminate GB/month charges.",
        ]
    elif rtype == "ec2" and "stopped" in issue_lower:
        remediation_steps = [
            f"1. Confirm instance {resource_id} is retired.",
            "2. Verify attached volumes have backups.",
            "3. Terminate instance to stop attached EBS billing.",
        ]
    elif rtype == "ec2" and ("idle" in issue_lower or "zombie" in issue_lower):
        remediation_steps = [
            f"1. Check running workloads and traffic on {resource_id}.",
            "2. Stop the instance if CPU and network traffic are near zero.",
        ]
    elif rtype == "ec2" and ("over-provisioned" in issue_lower or "scaling" in issue_lower):
        remediation_steps = [
            f"1. Review 14-day CloudWatch CPU and RAM peaks for {resource_id}.",
            "2. Stop the instance, downsize instance type, and restart.",
        ]
    elif rtype == "rds":
        remediation_steps = [
            f"1. Confirm database {resource_id} has 0 active connections.",
            "2. Stop the DB instance (or take a final snapshot and delete).",
        ]
    elif rtype == "vpc":
        remediation_steps = [
            f"1. Audit remaining ENIs, subnets, route tables, and gateways in {resource_id}.",
            "2. Detach or delete scaffolding, then delete the VPC.",
        ]
    else:
        remediation_steps = [
            f"1. Inspect {resource_id} ({resource_type}).",
            "2. Evaluate utilization and security posture, then apply recommended fix.",
        ]

    return {
        "source": "tuff_expert_playbook",
        "finding": finding_dict,
        "analysis": {
            "root_cause": f"Resource {resource_id} is flagged for '{issue}'.",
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
) -> Dict[str, Any]:
    """Return the least-privilege AWS IAM policy JSON for Tuff audits and optional remediation."""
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
        statements.append({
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
        })

    return {
        "type": "read_and_remediation" if include_remediation else "read_only",
        "policy_json": {
            "Version": "2012-10-17",
            "Statement": statements,
        },
    }


@mcp.tool(annotations=_READ_ONLY_ANNOTATIONS)
def tuff_get_scan_history(limit: int = 5) -> List[Dict[str, Any]]:
    """Retrieve historical scan logs for the current tenant, ordered newest first."""
    tenant_id = _current_tenant_id.get()
    try:
        db = SessionLocal()
        try:
            set_rls_user_context(db, tenant_id)
            logs = (
                db.query(InfrastructureLog)
                .filter(InfrastructureLog.user_id == tenant_id)
                .order_by(InfrastructureLog.timestamp.desc())
                .limit(limit)
                .all()
            )
            return [
                {
                    "scan_id": log.scan_id,
                    "region": log.region,
                    "timestamp": log.timestamp.isoformat() if log.timestamp else None,
                    "findings_count": log.findings_count,
                    "status": log.status,
                    "error_message": log.error_message,
                }
                for log in logs
            ]
        finally:
            db.close()
    except Exception as e:
        logger.warning("Could not read scan history from database: %s", e)
        return []


@mcp.tool(annotations=_DESTRUCTIVE_ANNOTATIONS)
def tuff_remediate_resource(
    resource_id: str,
    action_type: str,
    region: str = "us-east-1",
    dry_run: bool = True,
    target_type: str = "t3.micro",
    retention_days: int = 30,
) -> Dict[str, Any]:
    """Validate or execute remediation on a flagged AWS resource (defaults to dry_run=True).

    Supported `action_type`: stop_instance, delete_instance, delete_volume, delete_vpc,
    stop_rds, secure_s3, scale_instance, set_log_retention, release_eip, delete_nat_gateway,
    revoke_sg_ingress. Live runs require --allow-write or TUFF_MCP_ALLOW_WRITE=true.
    """
    try:
        action = action_type.strip().lower()
        if action not in _SUPPORTED_REMEDIATION_ACTIONS:
            raise ValueError(f"Unsupported action_type: {action}")

        artifacts = generate_remediation_artifacts(
            _build_artifact_finding(
                resource_id=resource_id,
                action=action,
                region=region,
                target_type=target_type,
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
                "resource_id": resource_id,
                "region": region,
                "artifacts": artifacts,
            }

        engine = _resolve_aws_engine(region)

        if dry_run:
            _run_preflight_checks(engine, action, resource_id, retention_days)
            return {
                "dry_run": True,
                "status": "validated",
                "message": f"Pre-flight check passed for {action} on {resource_id}. No changes were made.",
                "action_type": action,
                "resource_id": resource_id,
                "region": region,
                "artifacts": artifacts,
            }

        msg, snapshot_id = _execute_remediation(
            engine, action, resource_id, target_type, retention_days
        )

        tenant_id = _current_tenant_id.get()
        try:
            db = SessionLocal()
            try:
                set_rls_user_context(db, tenant_id)
                ex_log = ExecutionLog(
                    user_id=tenant_id,
                    resource_id=resource_id,
                    action_type=action,
                    result={
                        "message": msg,
                        "target_type": target_type,
                        **({"snapshot_id": snapshot_id} if snapshot_id else {}),
                    },
                    execution_status="success",
                )
                db.add(ex_log)
                db.commit()
            finally:
                db.close()
        except Exception as db_err:
            logger.debug("Could not write ExecutionLog: %s", db_err)

        response: Dict[str, Any] = {
            "dry_run": False,
            "status": "executed",
            "message": msg,
            "resource_id": resource_id,
            "action_type": action,
            "region": region,
            "artifacts": artifacts,
        }
        if snapshot_id:
            response["snapshot_id"] = snapshot_id
        return response

    except Exception as exc:
        logger.error("Remediation failed: %s", exc, exc_info=True)
        return {
            "dry_run": dry_run,
            "status": "failed",
            "error": str(exc),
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
        mcp.run(transport="stdio")
    elif transport == "streamable-http":
        import uvicorn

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
