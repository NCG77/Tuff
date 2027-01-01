"""Unit tests for Tuff Model Context Protocol (MCP) Server."""

import asyncio
import json
import os
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

# Ensure backend directory is in python path
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from datetime import UTC

import mcp_server
from aws_engine import AWSEngine
from mcp_server import (
    BearerAuthMiddleware,
    _current_tenant_id,
    _ensure_http_auth_configured,
    _resolve_aws_engine,
    _tenant_context_middleware,
    _transport_mode,
    audit_cloud_costs,
    audit_security_hardening,
    create_streamable_http_app,
    get_iam_policy_resource,
    main,
    mcp,
    tuff_audit_aws,
    tuff_explain_finding,
    tuff_get_cost_waste_report,
    tuff_get_least_privilege_iam_policy,
    tuff_get_scan_history,
    tuff_get_security_risks,
    tuff_prepare_remediation,
    tuff_remediate_resource,
)


@pytest.fixture(autouse=True)
def mock_db_session():
    """Autouse fixture to mock DB SessionLocal so unit tests don't stall on remote pooler network calls."""
    with patch("mcp_server.SessionLocal") as mock_session_cls:
        mock_db = MagicMock()
        mock_session_cls.return_value = mock_db
        yield mock_session_cls


class TestResolveAWSEngine:
    """Test resolution order for AWSEngine using IAM Role / ExternalId or ambient credentials."""

    @patch("mcp_server.AWSEngine")
    def test_explicit_role_and_external_id_passed(self, mock_engine_cls):
        _resolve_aws_engine(
            region="us-west-2",
            role_arn="arn:aws:iam::123456789012:role/TuffAuditRole",
            external_id="ext-123",
        )
        mock_engine_cls.assert_called_once_with(
            region_name="us-west-2",
            role_arn="arn:aws:iam::123456789012:role/TuffAuditRole",
            external_id="ext-123",
        )

    @patch("mcp_server.AWSEngine")
    def test_explicit_role_without_external_id(self, mock_engine_cls):
        with patch.dict(os.environ, {"TUFF_AWS_EXTERNAL_ID": ""}, clear=False):
            _resolve_aws_engine(
                region="us-west-2",
                role_arn="arn:aws:iam::123456789012:role/TuffAuditRole",
                external_id="",
            )
        mock_engine_cls.assert_called_once_with(
            region_name="us-west-2",
            role_arn="arn:aws:iam::123456789012:role/TuffAuditRole",
        )

    @patch("mcp_server.AWSEngine")
    def test_environment_variables_fallback(self, mock_engine_cls):
        env = {
            "AWS_REGION": "eu-central-1",
            "TUFF_AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/EnvRole",
            "TUFF_AWS_EXTERNAL_ID": "env-ext-id",
        }
        with patch.dict(os.environ, env, clear=False):
            _resolve_aws_engine(region="", role_arn="", external_id="")

        mock_engine_cls.assert_called_once_with(
            region_name="eu-central-1",
            role_arn="arn:aws:iam::123456789012:role/EnvRole",
            external_id="env-ext-id",
        )

    @patch("mcp_server.AWSEngine")
    def test_ambient_fallback_when_empty(self, mock_engine_cls):
        env_to_clear = {
            "AWS_REGION": "",
            "AWS_DEFAULT_REGION": "",
            "TUFF_AWS_ROLE_ARN": "",
            "TUFF_AWS_EXTERNAL_ID": "",
        }
        with patch.dict(os.environ, env_to_clear, clear=False):
            _resolve_aws_engine(region="", role_arn="", external_id="")

        mock_engine_cls.assert_called_once_with(region_name="us-east-1")

    @patch("mcp_server.AWSEngine")
    def test_default_region_fallback(self, mock_engine_cls):
        env = {
            "AWS_REGION": "",
            "AWS_DEFAULT_REGION": "ap-southeast-1",
            "TUFF_AWS_ROLE_ARN": "",
            "TUFF_AWS_EXTERNAL_ID": "",
        }
        with patch.dict(os.environ, env, clear=False):
            _resolve_aws_engine(region="", role_arn="", external_id="")

        mock_engine_cls.assert_called_once_with(region_name="ap-southeast-1")


class TestMCPServerRegistrations:
    """Test tool registrations, ToolAnnotations, zero raw key parameters, and schema token budget."""

    def test_tools_registered(self):
        tools = asyncio.run(mcp.list_tools())
        tool_names = [t.name for t in tools]

        expected_tools = [
            "tuff_audit_aws",
            "tuff_get_cost_waste_report",
            "tuff_get_security_risks",
            "tuff_explain_finding",
            "tuff_get_least_privilege_iam_policy",
            "tuff_get_scan_history",
            "tuff_prepare_remediation",
            "tuff_remediate_resource",
        ]
        for expected in expected_tools:
            assert expected in tool_names, (
                f"Tool {expected} not registered in MCP server"
            )

    def test_zero_raw_aws_key_parameters_on_all_tools(self):
        tools = asyncio.run(mcp.list_tools())
        assert len(tools) == 8
        for tool in tools:
            props = (tool.input_schema or {}).get("properties", {})
            assert "aws_access_key" not in props, f"{tool.name} exposes aws_access_key"
            assert "aws_secret_key" not in props, f"{tool.name} exposes aws_secret_key"

    def test_tool_annotations_read_only_vs_destructive(self):
        tools = {t.name: t for t in asyncio.run(mcp.list_tools())}

        read_only_tools = [
            "tuff_audit_aws",
            "tuff_get_cost_waste_report",
            "tuff_get_security_risks",
            "tuff_explain_finding",
            "tuff_get_least_privilege_iam_policy",
            "tuff_get_scan_history",
            "tuff_prepare_remediation",
        ]
        for name in read_only_tools:
            ann = tools[name].annotations
            assert ann is not None, f"{name} missing ToolAnnotations"
            assert ann.read_only_hint is True, f"{name} should have readOnlyHint=True"
            assert ann.destructive_hint is False, (
                f"{name} should have destructiveHint=False"
            )

        remed_ann = tools["tuff_remediate_resource"].annotations
        assert remed_ann is not None
        assert remed_ann.read_only_hint is False
        assert remed_ann.destructive_hint is True

    def test_lean_schema_token_footprint(self):
        tools = asyncio.run(mcp.list_tools())
        serialized = json.dumps([t.model_dump(exclude_none=True) for t in tools])
        estimated_tokens = len(serialized) / 4.0
        assert estimated_tokens < 3000, (
            f"Tool schemas too large: ~{estimated_tokens:.0f} tokens"
        )

    def test_resources_registered(self):
        resources = asyncio.run(mcp.list_resources())
        resource_uris = [str(r.uri) for r in resources]
        assert "tuff://policies/read-only-iam" in resource_uris

    def test_prompts_registered(self):
        prompts = asyncio.run(mcp.list_prompts())
        prompt_names = [p.name for p in prompts]
        assert "audit_cloud_costs" in prompt_names
        assert "audit_security_hardening" in prompt_names


class TestMCPToolsInvocation:
    """Test functionality and edge-case handling of MCP server tools."""

    @patch("mcp_server._resolve_aws_engine")
    @patch("mcp_server.SessionLocal")
    def test_tuff_audit_aws_success_and_metrics(
        self, mock_session_local, mock_resolve_engine
    ):
        mock_engine = MagicMock()
        mock_resolve_engine.return_value = mock_engine

        mock_engine.scan_zombie_ec2.return_value = [
            {
                "resource_id": "i-1",
                "issue": "Idle Instance",
                "severity": "medium",
                "estimated_monthly_savings": 50.0,
            }
        ]
        mock_engine.scan_stopped_ec2.return_value = []
        mock_engine.scan_scaling_candidates.return_value = []
        mock_engine.scan_zombie_ebs.return_value = [
            {
                "resource_id": "vol-1",
                "issue": "Unattached Volume",
                "severity": "high",
                "estimated_monthly_savings": 20.0,
            }
        ]
        mock_engine.scan_public_s3.return_value = [
            {
                "resource_id": "bucket-1",
                "issue": "Public Access Block Disabled",
                "severity": "critical",
                "estimated_monthly_savings": 0.0,
            }
        ]
        mock_engine.scan_rds.return_value = []
        mock_engine.scan_vpc.return_value = []
        mock_engine.scan_nat_gateways.return_value = []
        mock_engine.scan_elastic_ips.return_value = []
        mock_engine.scan_aged_snapshots.return_value = []
        mock_engine.scan_idle_load_balancers.return_value = []
        mock_engine.scan_cloudwatch_logs.return_value = []

        mock_db = MagicMock()
        mock_session_local.return_value = mock_db

        result = tuff_audit_aws(region="us-east-1", services="all", include_global=True)

        assert result["region"] == "us-east-1"
        assert result["total_findings"] == 3
        assert result["estimated_monthly_savings_usd"] == 70.0
        assert result["estimated_annual_savings_usd"] == 840.0
        assert result["severity_counts"]["critical"] == 1
        assert result["severity_counts"]["high"] == 1
        assert result["severity_counts"]["medium"] == 1
        assert result["severity_counts"]["low"] == 0
        assert "scan_id" in result
        mock_db.add.assert_called_once()
        mock_db.commit.assert_called_once()

    @patch("mcp_server._resolve_aws_engine")
    def test_tuff_audit_aws_service_scope_filtering(self, mock_resolve_engine):
        mock_engine = MagicMock()
        mock_resolve_engine.return_value = mock_engine

        mock_engine.scan_zombie_ec2.return_value = [
            {"resource_id": "i-1", "issue": "Idle"}
        ]
        mock_engine.scan_stopped_ec2.return_value = []
        mock_engine.scan_scaling_candidates.return_value = []

        result_ec2 = tuff_audit_aws(region="us-east-1", services="ec2")
        mock_engine.scan_zombie_ec2.assert_called_once()
        mock_engine.scan_zombie_ebs.assert_not_called()
        mock_engine.scan_public_s3.assert_not_called()
        mock_engine.scan_nat_gateways.assert_not_called()
        assert result_ec2["total_findings"] == 1

    @patch("mcp_server._resolve_aws_engine")
    def test_tuff_audit_aws_sg_ai_and_all_scanners(self, mock_resolve_engine):
        mock_engine = MagicMock()
        mock_resolve_engine.return_value = mock_engine

        sg_finding = {
            "resource_id": "sg-001",
            "resource_type": "security_group",
            "issue": "Open Security Group Ingress",
            "severity": "critical",
            "estimated_monthly_savings": 0.0,
        }
        ai_finding = {
            "resource_id": "ep-idle-1",
            "resource_type": "sagemaker_endpoint",
            "issue": "Idle AI Endpoint",
            "severity": "high",
            "estimated_monthly_savings": 730.0,
        }
        mock_engine.scan_open_security_groups.return_value = [sg_finding]
        mock_engine.scan_idle_ai_endpoints.return_value = [ai_finding]

        # services="sg" runs only security group scanner
        res_sg = tuff_audit_aws(region="us-east-1", services="sg", include_global=True)
        assert res_sg["total_findings"] == 1
        assert res_sg["findings"][0]["resource_id"] == "sg-001"
        mock_engine.scan_open_security_groups.assert_called_once()
        mock_engine.scan_idle_ai_endpoints.assert_not_called()
        mock_engine.scan_zombie_ec2.assert_not_called()
        mock_engine.scan_public_s3.assert_not_called()

        # services="ai" runs only AI endpoint scanner
        mock_engine.reset_mock()
        res_ai = tuff_audit_aws(region="us-east-1", services="ai", include_global=True)
        assert res_ai["total_findings"] == 1
        assert res_ai["findings"][0]["resource_id"] == "ep-idle-1"
        assert res_ai["estimated_monthly_savings_usd"] == 730.0
        mock_engine.scan_idle_ai_endpoints.assert_called_once()
        mock_engine.scan_open_security_groups.assert_not_called()
        mock_engine.scan_zombie_ec2.assert_not_called()
        mock_engine.scan_public_s3.assert_not_called()

        # services="all" invokes all 12 scanner groups (all regional + global scanners)
        mock_engine.reset_mock()
        scanner_names = [
            "scan_zombie_ec2",
            "scan_stopped_ec2",
            "scan_scaling_candidates",
            "scan_zombie_ebs",
            "scan_rds",
            "scan_vpc",
            "scan_nat_gateways",
            "scan_elastic_ips",
            "scan_aged_snapshots",
            "scan_idle_load_balancers",
            "scan_cloudwatch_logs",
            "scan_open_security_groups",
            "scan_idle_ai_endpoints",
            "scan_public_s3",
        ]
        for name in scanner_names:
            getattr(mock_engine, name).return_value = []
        mock_engine.scan_open_security_groups.return_value = [sg_finding]
        mock_engine.scan_idle_ai_endpoints.return_value = [ai_finding]

        res_all = tuff_audit_aws(
            region="us-east-1", services="all", include_global=True
        )
        assert res_all["total_findings"] == 2
        for name in scanner_names:
            getattr(mock_engine, name).assert_called_once()

    @patch("mcp_server._resolve_aws_engine")
    def test_tuff_audit_aws_deduplication(self, mock_resolve_engine):
        mock_engine = MagicMock()
        mock_resolve_engine.return_value = mock_engine

        dup = {
            "resource_id": "i-dup",
            "issue": "Duplicate Issue",
            "severity": "low",
            "estimated_monthly_savings": 10.0,
        }
        mock_engine.scan_zombie_ec2.return_value = [dup, dup]
        mock_engine.scan_stopped_ec2.return_value = []
        mock_engine.scan_scaling_candidates.return_value = []
        mock_engine.scan_zombie_ebs.return_value = []
        mock_engine.scan_public_s3.return_value = []
        mock_engine.scan_rds.return_value = []
        mock_engine.scan_vpc.return_value = []
        mock_engine.scan_nat_gateways.return_value = []
        mock_engine.scan_elastic_ips.return_value = []
        mock_engine.scan_aged_snapshots.return_value = []
        mock_engine.scan_idle_load_balancers.return_value = []
        mock_engine.scan_cloudwatch_logs.return_value = []

        result = tuff_audit_aws(region="us-east-1", services="all")
        assert result["total_findings"] == 1
        assert result["estimated_monthly_savings_usd"] == 10.0

    @patch("mcp_server._resolve_aws_engine")
    def test_tuff_audit_aws_handles_scan_exception_gracefully(
        self, mock_resolve_engine
    ):
        mock_resolve_engine.side_effect = RuntimeError(
            "AWS Authentication Failure AKIAIOSFODNN7EXAMPLE secret=supersecret"
        )

        result = tuff_audit_aws(region="us-east-1")
        assert result["status"] == "failed"
        assert "AKIAIOSFODNN7EXAMPLE" not in result["error"]
        assert "supersecret" not in result["error"]
        assert result["error"] == "AWS audit failed. Check credentials and try again."
        assert result["region"] == "us-east-1"

    @patch("mcp_server._resolve_aws_engine")
    def test_tuff_audit_aws_individual_service_errors_logged(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine

        mock_engine.scan_zombie_ec2.side_effect = Exception("EC2 error")
        mock_engine.scan_zombie_ebs.side_effect = Exception("EBS error")
        mock_engine.scan_public_s3.side_effect = Exception("S3 error")
        mock_engine.scan_rds.side_effect = Exception("RDS error")
        mock_engine.scan_vpc.side_effect = Exception("VPC error")
        mock_engine.scan_nat_gateways.side_effect = Exception("NAT error")
        mock_engine.scan_elastic_ips.side_effect = Exception("EIP error")
        mock_engine.scan_aged_snapshots.side_effect = Exception("Snap error")
        mock_engine.scan_idle_load_balancers.side_effect = Exception("ELB error")
        mock_engine.scan_cloudwatch_logs.side_effect = Exception("Logs error")

        result = tuff_audit_aws(region="us-east-1", services="all", include_global=True)
        assert result["total_findings"] == 0
        assert result["estimated_monthly_savings_usd"] == 0.0

    @patch("mcp_server._resolve_aws_engine")
    def test_tuff_audit_aws_explain_with_ai(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine

        crit_finding = {
            "resource_id": "bucket-crit",
            "issue": "Public Bucket",
            "severity": "critical",
            "estimated_monthly_savings": 0.0,
        }
        mock_engine.scan_zombie_ec2.return_value = []
        mock_engine.scan_stopped_ec2.return_value = []
        mock_engine.scan_scaling_candidates.return_value = []
        mock_engine.scan_zombie_ebs.return_value = []
        mock_engine.scan_public_s3.return_value = [crit_finding]
        mock_engine.scan_rds.return_value = []
        mock_engine.scan_vpc.return_value = []
        mock_engine.scan_nat_gateways.return_value = []
        mock_engine.scan_elastic_ips.return_value = []
        mock_engine.scan_aged_snapshots.return_value = []
        mock_engine.scan_idle_load_balancers.return_value = []
        mock_engine.scan_cloudwatch_logs.return_value = []

        with (
            patch("mcp_server.ai_insights.ai_configured", return_value=True),
            patch(
                "mcp_server.ai_insights.explain_finding",
                return_value=({"root_cause": "AI Cause"}, "mock-model"),
            ),
        ):
            result = tuff_audit_aws(region="us-east-1", explain_with_ai=True)
            assert result["findings"][0]["ai_explanation"] == {"root_cause": "AI Cause"}

    @patch("mcp_server._resolve_aws_engine")
    def test_tuff_audit_aws_explain_with_ai_failure_handled(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine

        crit_finding = {
            "resource_id": "bucket-crit",
            "issue": "Public Bucket",
            "severity": "critical",
        }
        mock_engine.scan_zombie_ec2.return_value = []
        mock_engine.scan_stopped_ec2.return_value = []
        mock_engine.scan_scaling_candidates.return_value = []
        mock_engine.scan_zombie_ebs.return_value = []
        mock_engine.scan_public_s3.return_value = [crit_finding]
        mock_engine.scan_rds.return_value = []
        mock_engine.scan_vpc.return_value = []
        mock_engine.scan_nat_gateways.return_value = []
        mock_engine.scan_elastic_ips.return_value = []
        mock_engine.scan_aged_snapshots.return_value = []
        mock_engine.scan_idle_load_balancers.return_value = []
        mock_engine.scan_cloudwatch_logs.return_value = []

        with (
            patch("mcp_server.ai_insights.ai_configured", return_value=True),
            patch(
                "mcp_server.ai_insights.explain_finding",
                side_effect=Exception("API limit"),
            ),
        ):
            result = tuff_audit_aws(region="us-east-1", explain_with_ai=True)
            assert "ai_explanation" not in result["findings"][0]

    @patch("mcp_server.tuff_audit_aws")
    def test_tuff_get_cost_waste_report(self, mock_audit):
        mock_audit.return_value = {
            "region": "us-east-1",
            "findings": [
                {
                    "resource_id": "i-1",
                    "resource_type": "ec2",
                    "issue": "Idle Instance",
                    "estimated_monthly_savings": 50.0,
                    "recommendation": "Stop",
                    "action_type": "stop_instance",
                },
                {
                    "resource_id": "vol-1",
                    "resource_type": "ebs",
                    "issue": "Unattached Volume",
                    "estimated_monthly_savings": 25.0,
                    "recommendation": "Delete",
                    "action_type": "delete_volume",
                },
                {
                    "resource_id": "i-2",
                    "resource_type": "ec2",
                    "issue": "Idle Instance 2",
                    "estimated_monthly_savings": 100.0,
                    "recommendation": "Stop",
                    "action_type": "stop_instance",
                },
                {
                    "resource_id": "bucket-1",
                    "resource_type": "s3",
                    "issue": "Public Bucket",
                    "estimated_monthly_savings": 0.0,
                },
            ],
        }

        report = tuff_get_cost_waste_report(region="us-east-1")
        assert report["region"] == "us-east-1"
        assert report["total_wasteful_resources"] == 3
        assert report["total_monthly_waste_usd"] == 175.0
        assert report["total_annual_waste_usd"] == 2100.0
        assert report["top_waste_opportunities"][0]["resource_id"] == "i-2"
        assert (
            report["top_waste_opportunities"][0]["estimated_monthly_savings"] == 100.0
        )
        assert report["categories"]["ec2"]["count"] == 2
        assert report["categories"]["ec2"]["monthly_savings"] == 150.0

    @patch("mcp_server.tuff_audit_aws")
    def test_tuff_get_cost_waste_report_error(self, mock_audit):
        mock_audit.return_value = {"error": "Scan failed", "status": "failed"}
        report = tuff_get_cost_waste_report(region="us-east-1")
        assert "error" in report
        assert report["status"] == "failed"

    @patch("mcp_server.tuff_audit_aws")
    def test_tuff_get_security_risks(self, mock_audit):
        mock_audit.return_value = {
            "region": "us-east-1",
            "findings": [
                {
                    "resource_id": "bucket-crit",
                    "resource_type": "s3",
                    "severity": "critical",
                    "issue": "Public S3",
                },
                {
                    "resource_id": "vpc-high",
                    "resource_type": "vpc",
                    "severity": "high",
                    "issue": "VPC Leak",
                },
                {
                    "resource_id": "s3-med",
                    "resource_type": "s3",
                    "severity": "medium",
                    "issue": "Missing Encryption",
                },
                {
                    "resource_id": "ec2-low",
                    "resource_type": "ec2",
                    "severity": "low",
                    "issue": "Low Severity Cost",
                },
            ],
        }

        risks = tuff_get_security_risks(region="us-east-1")
        assert risks["total_security_issues"] == 3
        assert risks["critical_count"] == 1
        assert risks["high_count"] == 1
        assert risks["medium_count"] == 1
        assert risks["critical_risks"][0]["resource_id"] == "bucket-crit"

    @patch("mcp_server.tuff_audit_aws")
    def test_tuff_get_security_risks_includes_security_groups(self, mock_audit):
        mock_audit.return_value = {
            "region": "us-east-1",
            "findings": [
                {
                    "resource_id": "sg-crit",
                    "resource_type": "security_group",
                    "severity": "critical",
                    "issue": "Open Security Group Ingress",
                },
                {
                    "resource_id": "sg-med",
                    "resource_type": "security_group",
                    "severity": "medium",
                    "issue": "Open Security Group Ingress",
                },
                {
                    "resource_id": "ec2-low",
                    "resource_type": "ec2",
                    "severity": "low",
                    "issue": "Scaling Candidate",
                },
            ],
        }

        risks = tuff_get_security_risks(region="us-east-1")
        assert risks["total_security_issues"] == 2
        assert risks["critical_count"] == 1
        assert risks["medium_count"] == 1
        assert risks["critical_risks"][0]["resource_id"] == "sg-crit"
        assert risks["other_risks"][0]["resource_id"] == "sg-med"

    @patch("mcp_server.tuff_audit_aws")
    def test_tuff_get_security_risks_error(self, mock_audit):
        mock_audit.return_value = {"error": "Audit error", "status": "failed"}
        res = tuff_get_security_risks(region="us-east-1")
        assert "error" in res
        assert res["status"] == "failed"

    def test_tuff_explain_finding_ai_configured(self):
        with (
            patch("mcp_server.ai_insights.ai_configured", return_value=True),
            patch(
                "mcp_server.ai_insights.explain_finding",
                return_value=({"root_cause": "AI Cause"}, "mock_model"),
            ),
        ):
            res = tuff_explain_finding(
                resource_id="i-12345",
                issue="Idle Instance",
                resource_type="ec2",
                details="CPU avg 1%",
                severity="medium",
            )
            assert res["source"] == "tuff_ai_engine"
            assert res["analysis"]["root_cause"] == "AI Cause"
            assert "aws_cli_command" in res["analysis"]
            assert "terraform_diff" in res["analysis"]

    def test_tuff_explain_finding_heuristic_fallback_s3(self):
        with patch("mcp_server.ai_insights.ai_configured", return_value=False):
            res = tuff_explain_finding(
                resource_id="my-test-bucket",
                issue="Public Access Block Disabled",
                resource_type="s3",
                severity="critical",
            )
            assert res["source"] == "tuff_expert_playbook"
            assert (
                "aws s3api put-public-access-block"
                in res["analysis"]["aws_cli_command"]
            )
            assert res["analysis"]["security_risk"] == "Elevated"

    def test_tuff_explain_finding_heuristic_fallback_ebs(self):
        with patch("mcp_server.ai_insights.ai_configured", return_value=False):
            res = tuff_explain_finding(
                resource_id="vol-0123456",
                issue="Unattached EBS Volume",
                resource_type="ebs",
                severity="high",
            )
            assert res["source"] == "tuff_expert_playbook"
            assert (
                "aws ec2 delete-volume --volume-id vol-0123456"
                in res["analysis"]["aws_cli_command"]
            )

    def test_tuff_explain_finding_heuristic_fallback_ec2_types(self):
        with patch("mcp_server.ai_insights.ai_configured", return_value=False):
            res_stopped = tuff_explain_finding(
                resource_id="i-stopped",
                issue="Stopped Instance",
                resource_type="ec2",
            )
            assert (
                "aws ec2 terminate-instances"
                in res_stopped["analysis"]["aws_cli_command"]
            )

            res_idle = tuff_explain_finding(
                resource_id="i-idle",
                issue="Idle Instance",
                resource_type="ec2",
            )
            assert "aws ec2 stop-instances" in res_idle["analysis"]["aws_cli_command"]

            res_scaled = tuff_explain_finding(
                resource_id="i-scaled",
                issue="Over-provisioned Instance",
                resource_type="ec2",
            )
            assert (
                "modify-instance-attribute" in res_scaled["analysis"]["aws_cli_command"]
            )

            res_rds = tuff_explain_finding(
                resource_id="my-rds-db",
                issue="Idle Database",
                resource_type="rds",
            )
            assert "aws rds stop-db-instance" in res_rds["analysis"]["aws_cli_command"]

            res_vpc = tuff_explain_finding(
                resource_id="vpc-12345",
                issue="Unused VPC",
                resource_type="vpc",
            )
            assert "aws ec2 delete-vpc" in res_vpc["analysis"]["aws_cli_command"]

            res_gen = tuff_explain_finding(
                resource_id="other-123",
                issue="Other Issue",
                resource_type="other",
            )
            assert (
                "# Review resource other-123 in AWS Console"
                in res_gen["analysis"]["aws_cli_command"]
            )

    def test_tuff_get_least_privilege_iam_policy(self):
        ro_policy = tuff_get_least_privilege_iam_policy(include_remediation=False)
        assert ro_policy["type"] == "read_only"
        statements = ro_policy["policy_json"]["Statement"]
        assert len(statements) == 1
        assert statements[0]["Sid"] == "TuffReadOnlyAuditAccess"
        assert "ec2:DescribeInstances" in statements[0]["Action"]
        assert "ec2:StopInstances" not in statements[0]["Action"]

        remed_policy = tuff_get_least_privilege_iam_policy(include_remediation=True)
        assert remed_policy["type"] == "read_and_remediation"
        remed_statements = remed_policy["policy_json"]["Statement"]
        assert len(remed_statements) == 2
        assert remed_statements[1]["Sid"] == "TuffOptionalRemediationAccess"
        assert "ec2:StopInstances" in remed_statements[1]["Action"]
        assert "s3:PutBucketPublicAccessBlock" in remed_statements[1]["Action"]

    def test_get_iam_policy_resource(self):
        content = get_iam_policy_resource()
        parsed = json.loads(content)
        assert parsed["Version"] == "2012-10-17"
        assert any(
            stmt["Sid"] == "TuffReadOnlyAuditAccess" for stmt in parsed["Statement"]
        )

    def test_prompts_formatting(self):
        cost_prompt = audit_cloud_costs("eu-west-1")
        assert "eu-west-1" in cost_prompt
        assert "tuff_get_cost_waste_report" in cost_prompt

        sec_prompt = audit_security_hardening("ap-south-1")
        assert "ap-south-1" in sec_prompt
        assert "tuff_get_security_risks" in sec_prompt

    @patch("mcp_server.bind_rls_user")
    @patch("mcp_server.SessionLocal")
    def test_tuff_get_scan_history(self, mock_session_local, mock_bind_rls):
        mock_db = MagicMock()
        mock_session_local.return_value = mock_db

        mock_log = MagicMock()
        mock_log.scan_id = "test-scan-123"
        mock_log.region = "us-east-1"
        mock_log.timestamp = None
        mock_log.findings_count = 5
        mock_log.status = "completed"
        mock_log.error_message = None

        query_mock = mock_db.query.return_value
        filter_mock = query_mock.filter.return_value
        filter_mock.order_by.return_value.limit.return_value.all.return_value = [
            mock_log
        ]

        token = _current_tenant_id.set("tenant-xyz")
        try:
            history = tuff_get_scan_history(limit=5)
        finally:
            _current_tenant_id.reset(token)

        assert len(history) == 1
        assert history[0]["scan_id"] == "test-scan-123"
        assert history[0]["status"] == "completed"
        mock_bind_rls.assert_called_once_with(mock_db, "tenant-xyz")
        query_mock.filter.assert_called_once()
        filter_expr = query_mock.filter.call_args[0][0]
        assert filter_expr.left.key == "user_id"
        assert filter_expr.right.value == "tenant-xyz"

    @patch("mcp_server.SessionLocal")
    def test_tuff_get_scan_history_db_unreachable(self, mock_session_local):
        mock_session_local.side_effect = Exception("DB Connection Down")
        history = tuff_get_scan_history()
        assert history == []

    @patch("mcp_server.bind_rls_user")
    def test_tuff_get_scan_history_omits_findings_column_from_sql(self, mock_bind_rls):
        import re
        from datetime import datetime, timedelta

        from sqlalchemy import create_engine, event
        from sqlalchemy.orm import sessionmaker
        from sqlalchemy.pool import StaticPool

        from db import Base, InfrastructureLog

        eng = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=eng)
        SessionCls = sessionmaker(autocommit=False, autoflush=False, bind=eng)
        now = datetime.now(UTC).replace(tzinfo=None)

        with SessionCls() as db:
            db.add_all(
                [
                    InfrastructureLog(
                        scan_id="mcp-old",
                        user_id="tenant-sql",
                        region="us-east-1",
                        status="completed",
                        findings=[{"id": "i-1", "explanation": "x" * 1000}],
                        findings_count=3,
                        timestamp=now - timedelta(hours=2),
                        error_message=None,
                    ),
                    InfrastructureLog(
                        scan_id="mcp-new",
                        user_id="tenant-sql",
                        region="us-west-2",
                        status="partial",
                        findings=[{"id": "i-2", "explanation": "y" * 1000}],
                        findings_count=4,
                        timestamp=now - timedelta(hours=1),
                        error_message="failed with key AKIAIOSFODNN7EXAMPLE",
                    ),
                    InfrastructureLog(
                        scan_id="mcp-other",
                        user_id="other-tenant",
                        region="eu-west-1",
                        status="completed",
                        findings=[{"id": "i-3"}],
                        findings_count=1,
                        timestamp=now,
                    ),
                ]
            )
            db.commit()

        executed_sql = []

        def _capture(conn, cursor, statement, parameters, context, executemany):
            executed_sql.append(statement)

        event.listen(eng, "before_cursor_execute", _capture)
        token = _current_tenant_id.set("tenant-sql")
        try:
            with patch("mcp_server.SessionLocal", SessionCls):
                history = tuff_get_scan_history(limit=10)
        finally:
            _current_tenant_id.reset(token)
            event.remove(eng, "before_cursor_execute", _capture)
            eng.dispose()

        assert [row["scan_id"] for row in history] == ["mcp-new", "mcp-old"]
        assert history[0]["region"] == "us-west-2"
        assert history[0]["findings_count"] == 4
        assert history[0]["status"] == "partial"
        assert "AKIAIOSFODNN7EXAMPLE" not in (history[0]["error_message"] or "")
        assert history[1]["error_message"] is None
        mock_bind_rls.assert_called_once()

        infra_queries = [q for q in executed_sql if "infrastructure_logs" in q.lower()]
        assert len(infra_queries) == 1
        select_clause = infra_queries[0].lower().split("from")[0]
        assert re.search(r"\bfindings\b", select_clause) is None


class TestMCPRemediateResource:
    """Test safety checks, read-only gate, dry-run validations, and live execution."""

    @patch("mcp_server._resolve_aws_engine")
    def test_read_only_mode_blocks_live_execution_with_artifacts(
        self, mock_resolve_engine
    ):
        with patch.object(mcp_server, "ALLOW_WRITE", False):
            res = tuff_remediate_resource("vol-123", "delete_volume", dry_run=False)

        assert res["dry_run"] is False
        assert res["status"] == "blocked_read_only"
        assert "read-only mode" in res["message"]
        assert "artifacts" in res
        assert (
            "aws ec2 delete-volume --volume-id vol-123"
            in res["artifacts"]["cli_command"]
        )
        assert "terraform_diff" in res["artifacts"]
        mock_resolve_engine.assert_not_called()

    @patch("mcp_server._resolve_aws_engine")
    def test_dry_run_validations(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine

        res_stop = tuff_remediate_resource("i-1", "stop_instance", dry_run=True)
        mock_engine.assert_instance_stoppable.assert_called_once_with("i-1")
        assert res_stop["dry_run"] is True
        assert res_stop["status"] == "validated"
        assert "artifacts" in res_stop

        res_vol = tuff_remediate_resource("vol-1", "delete_volume", dry_run=True)
        mock_engine.assert_volume_deletable.assert_called_once_with("vol-1")
        assert res_vol["dry_run"] is True
        assert res_vol["status"] == "validated"

        res_inst = tuff_remediate_resource("i-2", "delete_instance", dry_run=True)
        mock_engine.assert_instance_terminable.assert_called_once_with("i-2")
        assert res_inst["status"] == "validated"

        res_rds = tuff_remediate_resource("db-1", "stop_rds", dry_run=True)
        mock_engine.assert_rds_stoppable.assert_called_once_with("db-1")
        assert res_rds["status"] == "validated"

        res_logs_bad = tuff_remediate_resource(
            "/aws/lambda/fn", "set_log_retention", dry_run=True, retention_days=0
        )
        assert res_logs_bad["status"] == "failed"
        assert "positive" in res_logs_bad["error"]

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_stop_instance(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_ec2 = MagicMock()
        mock_engine.client.return_value = mock_ec2

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource("i-1", "stop_instance", dry_run=False)

        mock_engine.assert_instance_stoppable.assert_called_once_with("i-1")
        mock_ec2.stop_instances.assert_called_once_with(InstanceIds=["i-1"])
        assert res["dry_run"] is False
        assert res["status"] == "executed"
        assert "Stopped idle EC2 instance" in res["message"]

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_delete_volume_takes_safety_snapshot(
        self, mock_resolve_engine
    ):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_engine.snapshot_volume_before_delete.return_value = "snap-safety-999"
        mock_ec2 = MagicMock()
        mock_engine.client.return_value = mock_ec2

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource("vol-1", "delete_volume", dry_run=False)

        mock_engine.assert_volume_deletable.assert_called_once_with("vol-1")
        mock_engine.snapshot_volume_before_delete.assert_called_once_with("vol-1")
        mock_ec2.delete_volume.assert_called_once_with(VolumeId="vol-1")
        assert res["status"] == "executed"
        assert res["snapshot_id"] == "snap-safety-999"
        assert "snap-safety-999" in res["message"]

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_secure_s3(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_s3 = MagicMock()
        mock_engine.client.return_value = mock_s3

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource("my-bucket", "secure_s3", dry_run=False)

        mock_s3.put_public_access_block.assert_called_once()
        assert res["status"] == "executed"
        assert "Enabled Public Access Block" in res["message"]

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_delete_vpc(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_engine.delete_vpc_safely.return_value = "VPC deleted"

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource("vpc-1", "delete_vpc", dry_run=False)

        mock_engine.delete_vpc_safely.assert_called_once_with("vpc-1")
        assert res["status"] == "executed"

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_scale_instance(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_ec2 = MagicMock()
        mock_engine.client.return_value = mock_ec2

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource(
                "i-1", "scale_instance", dry_run=False, target_type="t3.small"
            )

        mock_engine.assert_instance_stoppable.assert_called_once_with("i-1")
        mock_ec2.modify_instance_attribute.assert_called_once_with(
            InstanceId="i-1", InstanceType={"Value": "t3.small"}
        )
        assert res["status"] == "executed"

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_delete_instance(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_ec2 = MagicMock()
        mock_engine.client.return_value = mock_ec2

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource("i-123", "delete_instance", dry_run=False)

        mock_engine.assert_instance_terminable.assert_called_once_with("i-123")
        mock_ec2.terminate_instances.assert_called_once_with(InstanceIds=["i-123"])
        assert res["status"] == "executed"

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_stop_rds(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_rds = MagicMock()
        mock_engine.client.return_value = mock_rds

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource("db-test", "stop_rds", dry_run=False)

        mock_engine.assert_rds_stoppable.assert_called_once_with("db-test")
        mock_rds.stop_db_instance.assert_called_once_with(
            DBInstanceIdentifier="db-test"
        )
        assert res["status"] == "executed"

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_set_log_retention(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_engine.set_log_group_retention.return_value = (
            "Set retention policy to 14 days."
        )

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource(
                "/aws/lambda/app", "set_log_retention", dry_run=False, retention_days=14
            )

        mock_engine.set_log_group_retention.assert_called_once_with(
            "/aws/lambda/app", retention_days=14
        )
        assert res["status"] == "executed"
        assert "14 days" in res["message"]

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_release_eip(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_engine.release_elastic_ip.return_value = (
            "Released Elastic IP eipalloc-123."
        )

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource("eipalloc-123", "release_eip", dry_run=False)

        mock_engine.release_elastic_ip.assert_called_once_with("eipalloc-123")
        assert res["status"] == "executed"
        assert "eipalloc-123" in res["message"]

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_delete_nat_gateway(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_engine.delete_nat_gateway.return_value = (
            "Initiated deletion of NAT Gateway nat-123."
        )

        with patch.object(mcp_server, "ALLOW_WRITE", True):
            res = tuff_remediate_resource(
                "nat-123", "delete_nat_gateway", dry_run=False
            )

        mock_engine.delete_nat_gateway.assert_called_once_with("nat-123")
        assert res["status"] == "executed"
        assert "nat-123" in res["message"]

    @patch("mcp_server._resolve_aws_engine")
    def test_dry_run_delete_vpc_validations(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_ec2 = MagicMock()
        mock_engine.client.return_value = mock_ec2

        mock_ec2.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-1"}]}
        res = tuff_remediate_resource("vpc-1", "delete_vpc", dry_run=True)
        assert res["status"] == "validated"

        mock_ec2.describe_vpcs.return_value = {"Vpcs": []}
        res_fail = tuff_remediate_resource("vpc-missing", "delete_vpc", dry_run=True)
        assert res_fail["status"] == "failed"
        assert "not found" in res_fail["error"]

    @patch("mcp_server._resolve_aws_engine")
    def test_live_execution_db_logging_error_resilient(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_ec2 = MagicMock()
        mock_engine.client.return_value = mock_ec2

        with (
            patch.object(mcp_server, "ALLOW_WRITE", True),
            patch("mcp_server.SessionLocal", side_effect=Exception("DB write error")),
        ):
            res = tuff_remediate_resource("i-1", "stop_instance", dry_run=False)
            assert res["status"] == "executed"

    @patch("mcp_server._resolve_aws_engine")
    def test_remediation_unsupported_action(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine

        res = tuff_remediate_resource("res-1", "unsupported_action", dry_run=False)
        assert res["status"] == "failed"
        assert "Unsupported action_type" in res["error"]

    @patch("mcp_server._resolve_aws_engine")
    def test_revoke_sg_ingress_dry_run_and_live_execution(self, mock_resolve_engine):
        mock_engine = MagicMock(spec=AWSEngine)
        mock_resolve_engine.return_value = mock_engine
        mock_ec2 = MagicMock()
        mock_engine.client.return_value = mock_ec2

        # Pre-flight dry_run=True when SG exists
        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [{"GroupId": "sg-open123"}]
        }
        dry_res = tuff_remediate_resource(
            "sg-open123", "revoke_sg_ingress", dry_run=True
        )
        assert dry_res["dry_run"] is True
        assert dry_res["status"] == "validated"
        assert "revoke-security-group-ingress" in dry_res["artifacts"]["cli_command"]
        mock_ec2.describe_security_groups.assert_called_once_with(
            GroupIds=["sg-open123"]
        )
        mock_engine.revoke_security_group_ingress.assert_not_called()

        # Pre-flight dry_run=True when SG missing
        mock_ec2.describe_security_groups.return_value = {"SecurityGroups": []}
        dry_missing = tuff_remediate_resource(
            "sg-missing", "revoke_sg_ingress", dry_run=True
        )
        assert dry_missing["status"] == "failed"
        assert "not found" in dry_missing["error"]

        # Live execution with ALLOW_WRITE=True
        mock_engine.revoke_security_group_ingress.return_value = (
            "Revoked 1 exposed public ingress rule(s) from security group sg-open123."
        )
        with patch.object(mcp_server, "ALLOW_WRITE", True):
            live_res = tuff_remediate_resource(
                "sg-open123", "revoke_sg_ingress", dry_run=False
            )

        assert live_res["dry_run"] is False
        assert live_res["status"] == "executed"
        assert "sg-open123" in live_res["message"]
        mock_engine.revoke_security_group_ingress.assert_called_once_with("sg-open123")


class TestMCPStreamableHttpAuth:
    """Test Bearer authentication and tenant propagation for streamable-http transport."""

    def test_ensure_http_auth_configured_fails_closed(self):
        with patch.dict(
            os.environ,
            {"TUFF_MCP_BEARER_TOKEN": "", "FIREBASE_PROJECT_ID": ""},
            clear=False,
        ):
            with pytest.raises(
                RuntimeError, match="streamable-http transport requires authentication"
            ):
                _ensure_http_auth_configured()

    def test_bearer_auth_middleware_rejects_unauthenticated_and_propagates_tenant(self):
        observed_tenants = []

        async def downstream_app(scope, receive, send):
            observed_tenants.append(
                (_current_tenant_id.get(), scope["state"].get("tuff_uid"))
            )
            body = json.dumps({"tenant": _current_tenant_id.get()}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})

        protected_app = BearerAuthMiddleware(downstream_app)
        http_client = TestClient(protected_app)

        static_token = "super-secret-mcp-token-at-least-32-chars"
        with (
            patch("security.FIREBASE_PROJECT_ID", ""),
            patch.dict(
                os.environ,
                {
                    "TUFF_MCP_BEARER_TOKEN": static_token,
                    "TUFF_MCP_USER_ID": "tenant-mcp-42",
                    "FIREBASE_PROJECT_ID": "",
                },
                clear=False,
            ),
        ):
            # Missing header -> 401 generic error
            unauth_resp = http_client.get("/mcp")
            assert unauth_resp.status_code == 401
            assert unauth_resp.headers.get("www-authenticate") == "Bearer"
            assert unauth_resp.json()["detail"] == "Invalid or missing bearer token"

            # Wrong token -> 401 generic error
            bad_resp = http_client.get(
                "/mcp", headers={"Authorization": "Bearer wrong-token"}
            )
            assert bad_resp.status_code == 401
            assert bad_resp.json()["detail"] == "Invalid or missing bearer token"

            # Valid token -> 200 and tenant propagated
            ok_resp = http_client.get(
                "/mcp", headers={"Authorization": f"Bearer {static_token}"}
            )
            assert ok_resp.status_code == 200
            assert ok_resp.json()["tenant"] == "tenant-mcp-42"

        assert observed_tenants == [("tenant-mcp-42", "tenant-mcp-42")]
        assert _current_tenant_id.get() == "local_stdio_user"
        assert _transport_mode.get() == "stdio"

    def test_create_streamable_http_app_wraps_with_bearer_middleware(self):
        with patch.dict(
            os.environ,
            {
                "TUFF_MCP_BEARER_TOKEN": "mcp-ci-token-with-at-least-32-characters",
                "TUFF_MCP_USER_ID": "ci-tenant",
            },
            clear=False,
        ):
            asgi_app = create_streamable_http_app(host="127.0.0.1")

        assert isinstance(asgi_app, BearerAuthMiddleware)
        http_client = TestClient(asgi_app)
        unauth = http_client.post("/mcp", json={})
        assert unauth.status_code == 401
        assert unauth.json()["detail"] == "Invalid or missing bearer token"

    def test_tenant_context_middleware_propagates_request_state_uid(self):
        seen = []

        async def _call_next(_ctx):
            seen.append(_current_tenant_id.get())
            return "ok"

        ctx = MagicMock()
        ctx.request.state.tuff_uid = "firebase-user-99"
        result = asyncio.run(_tenant_context_middleware(ctx, _call_next))
        assert result == "ok"
        assert seen == ["firebase-user-99"]
        assert _current_tenant_id.get() == "local_stdio_user"

    def test_bearer_auth_middleware_offloads_blocking_verification(self):
        main_thread_id = threading.get_ident()
        worker_thread_ids = []
        observed = []
        responses = []

        def slow_verify(auth_header):
            worker_thread_ids.append(threading.get_ident())
            time.sleep(0.15)
            assert auth_header == "Bearer slow-token"
            return {"uid": "firebase-user-slow"}

        async def downstream_app(scope, receive, send):
            observed.append(
                (
                    _current_tenant_id.get(),
                    _transport_mode.get(),
                    scope["state"].get("tuff_uid"),
                )
            )
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def run_test():
            done = asyncio.Event()
            ticks = 0

            async def heartbeat():
                nonlocal ticks
                while not done.is_set():
                    ticks += 1
                    await asyncio.sleep(0.01)

            middleware = BearerAuthMiddleware(downstream_app)
            scope = {
                "type": "http",
                "headers": [(b"authorization", b"Bearer slow-token")],
            }

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                responses.append(message)

            hb_task = asyncio.create_task(heartbeat())
            try:
                await middleware(scope, receive, send)
            finally:
                done.set()
                await hb_task
            return ticks

        with patch("mcp_server.verify_mcp_bearer_token", side_effect=slow_verify):
            ticks = asyncio.run(run_test())

        assert worker_thread_ids and worker_thread_ids[0] != main_thread_id
        assert ticks >= 3
        assert responses[0]["status"] == 200
        assert observed == [
            ("firebase-user-slow", "streamable-http", "firebase-user-slow")
        ]
        assert _current_tenant_id.get() == "local_stdio_user"
        assert _transport_mode.get() == "stdio"

    def test_tenant_context_middleware_offloads_fallback_verification(self):
        main_thread_id = threading.get_ident()
        worker_thread_ids = []
        seen = []

        def slow_verify(auth_header):
            worker_thread_ids.append(threading.get_ident())
            time.sleep(0.15)
            assert auth_header == "Bearer fallback-token"
            return {"uid": "firebase-fallback-user"}

        async def _call_next(_ctx):
            seen.append((_current_tenant_id.get(), _transport_mode.get()))
            return "ok"

        ctx = SimpleNamespace(
            request=SimpleNamespace(
                state=SimpleNamespace(),
                headers={"authorization": "Bearer fallback-token"},
            )
        )

        async def run_test():
            done = asyncio.Event()
            ticks = 0

            async def heartbeat():
                nonlocal ticks
                while not done.is_set():
                    ticks += 1
                    await asyncio.sleep(0.01)

            hb_task = asyncio.create_task(heartbeat())
            try:
                result = await _tenant_context_middleware(ctx, _call_next)
            finally:
                done.set()
                await hb_task
            return result, ticks

        with patch("mcp_server.verify_mcp_bearer_token", side_effect=slow_verify):
            result, ticks = asyncio.run(run_test())

        assert result == "ok"
        assert worker_thread_ids and worker_thread_ids[0] != main_thread_id
        assert ticks >= 3
        assert seen == [("firebase-fallback-user", "streamable-http")]
        assert ctx.request.state.tuff_uid == "firebase-fallback-user"
        assert _current_tenant_id.get() == "local_stdio_user"
        assert _transport_mode.get() == "stdio"

    def test_bearer_and_tenant_middleware_verify_once_and_fail_closed(self):
        seen_tenants = []

        async def downstream_with_state(scope, receive, send):
            ctx = SimpleNamespace(
                request=SimpleNamespace(
                    state=SimpleNamespace(**scope.get("state", {})),
                    headers={"authorization": "Bearer valid-token"},
                )
            )

            async def _call_next(_ctx):
                seen_tenants.append(("with_state", _current_tenant_id.get()))
                return "ok"

            await _tenant_context_middleware(ctx, _call_next)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def downstream_without_state(scope, receive, send):
            ctx = SimpleNamespace(
                request=SimpleNamespace(
                    state=SimpleNamespace(),
                    headers={"authorization": "Bearer valid-token"},
                )
            )

            async def _call_next(_ctx):
                seen_tenants.append(("without_state", _current_tenant_id.get()))
                return "ok"

            await _tenant_context_middleware(ctx, _call_next)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        with patch(
            "mcp_server.verify_mcp_bearer_token",
            return_value={"uid": "tenant-dedup"},
        ) as mock_verify:
            resp_a = TestClient(BearerAuthMiddleware(downstream_with_state)).get(
                "/mcp", headers={"Authorization": "Bearer valid-token"}
            )
            assert resp_a.status_code == 200
            assert mock_verify.call_count == 1

            mock_verify.reset_mock()
            resp_b = TestClient(BearerAuthMiddleware(downstream_without_state)).get(
                "/mcp", headers={"Authorization": "Bearer valid-token"}
            )
            assert resp_b.status_code == 200
            assert mock_verify.call_count == 1

        assert seen_tenants == [
            ("with_state", "tenant-dedup"),
            ("without_state", "tenant-dedup"),
        ]

        # Fail closed on missing or invalid tokens in both middlewares
        with patch(
            "mcp_server.verify_mcp_bearer_token",
            side_effect=ValueError("Invalid token"),
        ):
            bad_resp = TestClient(BearerAuthMiddleware(downstream_with_state)).get(
                "/mcp", headers={"Authorization": "Bearer bad-token"}
            )
            assert bad_resp.status_code == 401
            assert bad_resp.json()["detail"] == "Invalid or missing bearer token"

            missing_resp = TestClient(BearerAuthMiddleware(downstream_with_state)).get(
                "/mcp"
            )
            assert missing_resp.status_code == 401
            assert missing_resp.json()["detail"] == "Invalid or missing bearer token"

            ctx_invalid = SimpleNamespace(
                request=SimpleNamespace(
                    state=SimpleNamespace(),
                    headers={"authorization": "Bearer bad-token"},
                )
            )
            with pytest.raises(ValueError, match="Invalid token"):
                asyncio.run(_tenant_context_middleware(ctx_invalid, lambda _c: None))

            ctx_missing = SimpleNamespace(
                request=SimpleNamespace(
                    state=SimpleNamespace(),
                    headers={},
                )
            )
            with pytest.raises(ValueError, match="Invalid token"):
                asyncio.run(_tenant_context_middleware(ctx_missing, lambda _c: None))


class TestMCPMainEntrypoint:
    """Test CLI arguments handling for running MCP server."""

    @patch.object(mcp, "run")
    def test_main_stdio_default(self, mock_mcp_run):
        with patch.object(sys, "argv", ["mcp_server.py"]):
            main()
            mock_mcp_run.assert_called_once_with(transport="stdio")

    def test_main_sse_transport_rejected(self):
        with patch.object(
            sys, "argv", ["mcp_server.py", "--transport", "sse", "--port", "9000"]
        ):
            with pytest.raises(
                ValueError,
                match="Legacy unauthenticated 'sse' transport has been removed",
            ):
                main()

    def test_main_unsupported_transport_rejected(self):
        with patch.object(sys, "argv", ["mcp_server.py", "--transport", "websocket"]):
            with pytest.raises(ValueError, match="Unsupported transport"):
                main()


class TestMCPHttpMultiTenantHardening:
    """End-to-end hardening tests for streamable-http multi-tenant MCP execution."""

    @pytest.fixture
    def http_db(self):
        """Real in-memory SQLite DB wired into mcp_server.SessionLocal."""
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker

        from db import (
            ActionConfirmation,
            AwsConnection,
            Base,
            ExecutionLog,
            InfrastructureLog,
            UserSubscription,
        )

        engine = create_engine(
            "sqlite:///:memory:", connect_args={"check_same_thread": False}
        )
        Base.metadata.create_all(
            bind=engine,
            tables=[
                AwsConnection.__table__,
                UserSubscription.__table__,
                ActionConfirmation.__table__,
                InfrastructureLog.__table__,
                ExecutionLog.__table__,
            ],
        )
        TestingSession = sessionmaker(bind=engine)
        with patch("mcp_server.SessionLocal", TestingSession):
            yield TestingSession
        engine.dispose()

    @staticmethod
    def _http_context(tenant_id: str):
        class _Ctx:
            def __enter__(self):
                self._t = _current_tenant_id.set(tenant_id)
                self._m = _transport_mode.set("streamable-http")
                return self

            def __exit__(self, *_args):
                _transport_mode.reset(self._m)
                _current_tenant_id.reset(self._t)

        return _Ctx()

    @staticmethod
    def _seed_connection(
        session_cls, user_id, role_arn, external_id, region="us-east-1", is_default=True
    ):
        from db import AwsConnection

        db = session_cls()
        try:
            conn = AwsConnection(
                user_id=user_id,
                role_arn=role_arn,
                external_id=external_id,
                region=region,
                is_default=is_default,
            )
            db.add(conn)
            db.commit()
            db.refresh(conn)
            return conn.id
        finally:
            db.close()

    @staticmethod
    def _seed_subscription(session_cls, user_id, tier="free", ai_month=None, ai_used=0):
        from db import UserSubscription

        db = session_cls()
        try:
            sub = UserSubscription(
                user_id=user_id,
                subscription_tier=tier,
                ai_month=ai_month,
                ai_used=ai_used,
            )
            db.add(sub)
            db.commit()
        finally:
            db.close()

    @patch("mcp_server.AWSEngine")
    def test_http_mode_never_uses_env_or_ambient_creds(self, mock_engine_cls, http_db):
        env = {
            "TUFF_AWS_ROLE_ARN": "arn:aws:iam::999999999999:role/ServerAdminRole",
            "TUFF_AWS_EXTERNAL_ID": "server-ext-secret",
            "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
            "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        }
        with patch.dict(os.environ, env, clear=False), self._http_context("tenant-a"):
            with pytest.raises(PermissionError, match="No saved AWS connection"):
                _resolve_aws_engine(region="us-east-1")
        mock_engine_cls.assert_not_called()

    @patch("mcp_server.AWSEngine")
    def test_http_mode_tenant_a_cannot_use_tenant_b_connection(
        self, mock_engine_cls, http_db
    ):
        self._seed_connection(
            http_db,
            user_id="tenant-a",
            role_arn="arn:aws:iam::111111111111:role/TenantARole",
            external_id="ext-tenant-a",
        )
        tenant_b_conn_id = self._seed_connection(
            http_db,
            user_id="tenant-b",
            role_arn="arn:aws:iam::222222222222:role/TenantBRole",
            external_id="ext-tenant-b",
        )
        with self._http_context("tenant-a"):
            # Explicit connection_id belonging to tenant B must fail closed.
            with pytest.raises(PermissionError, match="No saved AWS connection"):
                _resolve_aws_engine(region="us-east-1", connection_id=tenant_b_conn_id)

            # Default lookup strictly uses tenant A's connection (ignoring caller-supplied role/ext).
            _resolve_aws_engine(
                region="us-west-2",
                role_arn="arn:aws:iam::222222222222:role/TenantBRole",
                external_id="spoofed-ext",
            )

        mock_engine_cls.assert_called_once_with(
            region_name="us-west-2",
            role_arn="arn:aws:iam::111111111111:role/TenantARole",
            external_id="ext-tenant-a",
        )

    @patch("mcp_server.AWSEngine")
    def test_http_mode_rejects_missing_external_id(self, mock_engine_cls, http_db):
        self._seed_connection(
            http_db,
            user_id="tenant-no-ext",
            role_arn="arn:aws:iam::111111111111:role/NoExtRole",
            external_id="   ",
        )
        with self._http_context("tenant-no-ext"):
            with pytest.raises(PermissionError, match="external ID"):
                _resolve_aws_engine(region="us-east-1")
        mock_engine_cls.assert_not_called()

    def test_input_validation_rejects_malformed_parameters(self, http_db):
        with self._http_context("tenant-val"):
            bad_region = tuff_audit_aws(region="us-east-1; rm -rf /")
            assert bad_region["status"] == "failed"
            assert "region" in bad_region["error"].lower()

            bad_res = tuff_remediate_resource(
                "i-123;whoami", "stop_instance", dry_run=True
            )
            assert bad_res["status"] == "failed"
            assert "resource_id" in bad_res["error"].lower()

            bad_type = tuff_remediate_resource(
                "i-123", "scale_instance", dry_run=True, target_type="t3.micro$(id)"
            )
            assert bad_type["status"] == "failed"
            assert "target_type" in bad_type["error"].lower()

            bad_explain = tuff_explain_finding(
                resource_id="bad id with spaces!",
                issue="Idle",
                resource_type="ec2",
            )
            assert bad_explain["status"] == "failed"

            bad_prepare = tuff_prepare_remediation(
                resource_id="i-123",
                action_type="stop_instance",
                region="not_a_region",
            )
            assert bad_prepare["status"] == "failed"

    def test_get_scan_history_clamps_limit(self, http_db):
        with patch("mcp_server.bind_rls_user"):
            res = tuff_get_scan_history(limit=9999)
        assert res == []
        assert mcp_server._validate_limit(9999) == 50
        assert mcp_server._validate_limit(0) == 1
        assert mcp_server._validate_limit(-10) == 1

    @patch("mcp_server.AWSEngine")
    def test_http_live_write_requires_confirmation_token(
        self, mock_engine_cls, http_db
    ):
        self._seed_connection(
            http_db,
            user_id="tenant-confirm",
            role_arn="arn:aws:iam::111111111111:role/Role",
            external_id="ext-confirm",
        )
        self._seed_subscription(http_db, "tenant-confirm", tier="startup")
        mock_engine = MagicMock(spec=AWSEngine)
        mock_engine_cls.return_value = mock_engine

        with (
            patch.object(mcp_server, "ALLOW_WRITE", True),
            self._http_context("tenant-confirm"),
        ):
            res = tuff_remediate_resource("i-123", "stop_instance", dry_run=False)

        assert res["status"] == "blocked_confirmation_required"
        mock_engine.client.assert_not_called()

    @pytest.mark.parametrize(
        "action,resource_id",
        [
            ("delete_volume", "vol-abc123"),
            ("release_eip", "eipalloc-abc123"),
            ("delete_rds", "db-prod-1"),
        ],
    )
    @patch("mcp_server.AWSEngine")
    def test_http_destructive_blocked_without_env_or_startup_tier(
        self, mock_engine_cls, http_db, action, resource_id
    ):
        self._seed_connection(
            http_db,
            user_id="tenant-tier",
            role_arn="arn:aws:iam::111111111111:role/Role",
            external_id="ext-tier",
        )
        mock_engine = MagicMock(spec=AWSEngine)
        mock_engine_cls.return_value = mock_engine

        # 1. Blocked when TUFF_ALLOW_LIVE_DESTRUCTIVE=false (even on startup tier)
        self._seed_subscription(http_db, "tenant-tier", tier="startup")
        with (
            patch.object(mcp_server, "ALLOW_WRITE", True),
            patch.dict(
                os.environ, {"TUFF_ALLOW_LIVE_DESTRUCTIVE": "false"}, clear=False
            ),
            self._http_context("tenant-tier"),
        ):
            res_env = tuff_remediate_resource(resource_id, action, dry_run=False)
        assert res_env["status"] == "blocked_destructive_disabled"

        # 2. Blocked on free tier even when TUFF_ALLOW_LIVE_DESTRUCTIVE=true
        db = http_db()
        try:
            from db import UserSubscription

            sub = db.query(UserSubscription).filter_by(user_id="tenant-tier").one()
            sub.subscription_tier = "free"
            db.commit()
        finally:
            db.close()

        with (
            patch.object(mcp_server, "ALLOW_WRITE", True),
            patch.dict(
                os.environ, {"TUFF_ALLOW_LIVE_DESTRUCTIVE": "true"}, clear=False
            ),
            self._http_context("tenant-tier"),
        ):
            res_free = tuff_remediate_resource(resource_id, action, dry_run=False)
        assert res_free["status"] == "blocked_tier_required"
        assert res_free["status_code"] == 402

        # 3. Blocked on indie tier even when TUFF_ALLOW_LIVE_DESTRUCTIVE=true
        db = http_db()
        try:
            from db import UserSubscription

            sub = db.query(UserSubscription).filter_by(user_id="tenant-tier").one()
            sub.subscription_tier = "indie"
            db.commit()
        finally:
            db.close()

        with (
            patch.object(mcp_server, "ALLOW_WRITE", True),
            patch.dict(
                os.environ, {"TUFF_ALLOW_LIVE_DESTRUCTIVE": "true"}, clear=False
            ),
            self._http_context("tenant-tier"),
        ):
            res_indie = tuff_remediate_resource(resource_id, action, dry_run=False)
        assert res_indie["status"] == "blocked_tier_required"
        assert res_indie["status_code"] == 402
        mock_engine.client.assert_not_called()

    @patch("mcp_server.AWSEngine")
    def test_prepare_then_execute_succeeds_once_and_rejects_replay(
        self, mock_engine_cls, http_db
    ):
        self._seed_connection(
            http_db,
            user_id="tenant-flow",
            role_arn="arn:aws:iam::111111111111:role/Role",
            external_id="ext-flow",
        )
        self._seed_subscription(http_db, "tenant-flow", tier="startup")
        mock_engine = MagicMock(spec=AWSEngine)
        mock_engine_cls.return_value = mock_engine
        mock_engine.snapshot_volume_before_delete.return_value = "snap-123"
        mock_ec2 = MagicMock()
        mock_engine.client.return_value = mock_ec2

        with (
            patch.object(mcp_server, "ALLOW_WRITE", True),
            patch.dict(
                os.environ, {"TUFF_ALLOW_LIVE_DESTRUCTIVE": "true"}, clear=False
            ),
            self._http_context("tenant-flow"),
        ):
            prepared = tuff_prepare_remediation(
                "vol-123", "delete_volume", region="us-east-1"
            )
            assert prepared["status"] == "prepared"
            assert prepared["is_destructive"] is True
            assert prepared["snapshot_available"] is True
            assert "snapshot" in prepared["warning"].lower()
            token = prepared["confirmation_token"]
            assert token

            first = tuff_remediate_resource(
                "vol-123",
                "delete_volume",
                region="us-east-1",
                dry_run=False,
                confirmation_token=token,
            )
            assert first["status"] == "executed"
            assert first["snapshot_id"] == "snap-123"
            mock_ec2.delete_volume.assert_called_once_with(VolumeId="vol-123")

            replay = tuff_remediate_resource(
                "vol-123",
                "delete_volume",
                region="us-east-1",
                dry_run=False,
                confirmation_token=token,
            )
            assert replay["status"] == "blocked_invalid_confirmation"
            assert mock_ec2.delete_volume.call_count == 1

    @patch("mcp_server.AWSEngine")
    def test_http_remediate_rejects_cross_connection_and_switched_default_token_replay(
        self, mock_engine_cls, http_db
    ):
        from db import AwsConnection, ExecutionLog

        staging_id = self._seed_connection(
            http_db,
            user_id="tenant-multi",
            role_arn="arn:aws:iam::111111111111:role/StagingRole",
            external_id="ext-staging",
            is_default=True,
        )
        prod_id = self._seed_connection(
            http_db,
            user_id="tenant-multi",
            role_arn="arn:aws:iam::222222222222:role/ProdRole",
            external_id="ext-prod",
            is_default=False,
        )
        self._seed_subscription(http_db, "tenant-multi", tier="startup")

        mock_engine = MagicMock(spec=AWSEngine)
        mock_engine.set_log_group_retention.return_value = (
            "Updated log retention to 30 days."
        )
        mock_engine_cls.return_value = mock_engine

        with (
            patch.object(mcp_server, "ALLOW_WRITE", True),
            self._http_context("tenant-multi"),
        ):
            # 1. Prepare on staging, attempt replay on prod -> blocked_invalid_confirmation.
            prep = tuff_prepare_remediation(
                resource_id="/aws/lambda/shared-fn",
                action_type="set_log_retention",
                region="us-east-1",
                connection_id=staging_id,
            )
            assert prep["status"] == "prepared"
            token = prep["confirmation_token"]

            cross = tuff_remediate_resource(
                resource_id="/aws/lambda/shared-fn",
                action_type="set_log_retention",
                region="us-east-1",
                dry_run=False,
                confirmation_token=token,
                connection_id=prod_id,
            )
            assert cross["status"] == "blocked_invalid_confirmation"
            mock_engine.set_log_group_retention.assert_not_called()

            # Token remains unconsumed and succeeds against staging.
            ok = tuff_remediate_resource(
                resource_id="/aws/lambda/shared-fn",
                action_type="set_log_retention",
                region="us-east-1",
                dry_run=False,
                confirmation_token=token,
                connection_id=staging_id,
            )
            assert ok["status"] == "executed"
            assert mock_engine.set_log_group_retention.call_count == 1

            # 2. Prepare with default connection (staging), switch default to prod, replay with connection_id=None.
            prep_default = tuff_prepare_remediation(
                resource_id="/aws/lambda/default-fn",
                action_type="set_log_retention",
                region="us-east-1",
            )
            assert prep_default["status"] == "prepared"

            db = http_db()
            try:
                db.query(AwsConnection).filter_by(id=staging_id).update(
                    {"is_default": False}
                )
                db.query(AwsConnection).filter_by(id=prod_id).update(
                    {"is_default": True}
                )
                db.commit()
            finally:
                db.close()

            switched = tuff_remediate_resource(
                resource_id="/aws/lambda/default-fn",
                action_type="set_log_retention",
                region="us-east-1",
                dry_run=False,
                confirmation_token=prep_default["confirmation_token"],
            )
            assert switched["status"] == "blocked_invalid_confirmation"
            assert mock_engine.set_log_group_retention.call_count == 1

        # Verify ExecutionLog recorded the resolved staging connection_id.
        db = http_db()
        try:
            logs = db.query(ExecutionLog).filter_by(user_id="tenant-multi").all()
            assert len(logs) == 1
            assert logs[0].connection_id == staging_id
        finally:
            db.close()

    @patch("mcp_server.AWSEngine")
    def test_prepare_release_eip_warns_no_snapshot_rollback(
        self, mock_engine_cls, http_db
    ):
        self._seed_connection(
            http_db,
            user_id="tenant-eip",
            role_arn="arn:aws:iam::111111111111:role/Role",
            external_id="ext-eip",
        )
        mock_engine_cls.return_value = MagicMock(spec=AWSEngine)
        with self._http_context("tenant-eip"):
            prepared = tuff_prepare_remediation(
                "eipalloc-123", "release_eip", region="us-east-1"
            )
        assert prepared["status"] == "prepared"
        assert prepared["is_destructive"] is True
        assert prepared["snapshot_available"] is False
        assert "NO snapshot rollback" in prepared["warning"]

    @patch("mcp_server.AWSEngine")
    def test_delete_rds_respects_deletion_protection_and_takes_final_snapshot(
        self, mock_engine_cls, http_db
    ):
        self._seed_connection(
            http_db,
            user_id="tenant-rds",
            role_arn="arn:aws:iam::111111111111:role/Role",
            external_id="ext-rds",
        )
        self._seed_subscription(http_db, "tenant-rds", tier="agency")
        mock_engine = MagicMock(spec=AWSEngine)
        mock_engine_cls.return_value = mock_engine
        mock_rds = MagicMock()
        mock_engine.client.return_value = mock_rds

        # Protected DB blocked in prepare
        mock_rds.describe_db_instances.return_value = {
            "DBInstances": [{"DeletionProtection": True}]
        }
        with self._http_context("tenant-rds"):
            prep_blocked = tuff_prepare_remediation(
                "db-protected", "delete_rds", region="us-east-1"
            )
        assert prep_blocked["status"] == "failed"
        assert "deletion protection" in prep_blocked["error"].lower()

        # Unprotected DB succeeds with SkipFinalSnapshot=False
        mock_rds.describe_db_instances.return_value = {
            "DBInstances": [{"DeletionProtection": False}]
        }
        with (
            patch.object(mcp_server, "ALLOW_WRITE", True),
            patch.dict(
                os.environ, {"TUFF_ALLOW_LIVE_DESTRUCTIVE": "true"}, clear=False
            ),
            self._http_context("tenant-rds"),
        ):
            prep_ok = tuff_prepare_remediation(
                "db-idle", "delete_rds", region="us-east-1"
            )
            assert prep_ok["status"] == "prepared"
            res = tuff_remediate_resource(
                "db-idle",
                "delete_rds",
                region="us-east-1",
                dry_run=False,
                confirmation_token=prep_ok["confirmation_token"],
            )
        assert res["status"] == "executed"
        call_kwargs = mock_rds.delete_db_instance.call_args.kwargs
        assert call_kwargs["SkipFinalSnapshot"] is False
        assert call_kwargs["FinalDBSnapshotIdentifier"].startswith(
            "tuff-final-db-idle-"
        )

    def test_http_ai_quota_enforced_and_refunded_on_failure(self, http_db):
        month = mcp_server._utcnow_naive().strftime("%Y-%m")
        self._seed_subscription(
            http_db, "tenant-ai-free", tier="free", ai_month=month, ai_used=15
        )

        with (
            patch("mcp_server.ai_insights.ai_configured", return_value=True),
            patch("mcp_server.ai_insights.explain_finding") as mock_explain,
            self._http_context("tenant-ai-free"),
        ):
            res = tuff_explain_finding("i-123", "Idle Instance", "ec2")
        assert res["status"] == "quota_exceeded"
        assert res["status_code"] == 402
        mock_explain.assert_not_called()

        # Refund when LLM fails
        self._seed_subscription(
            http_db, "tenant-ai-refund", tier="free", ai_month=month, ai_used=14
        )
        with (
            patch("mcp_server.ai_insights.ai_configured", return_value=True),
            patch(
                "mcp_server.ai_insights.explain_finding",
                side_effect=RuntimeError("LLM timeout"),
            ),
            self._http_context("tenant-ai-refund"),
        ):
            res_fb = tuff_explain_finding("i-123", "Idle Instance", "ec2")
        assert res_fb["source"] == "tuff_expert_playbook"

        from db import UserSubscription

        db = http_db()
        try:
            sub = db.query(UserSubscription).filter_by(user_id="tenant-ai-refund").one()
            assert sub.ai_used == 14
        finally:
            db.close()

    @patch("mcp_server.AWSEngine")
    def test_http_audit_ai_quota_exhausted_returns_402(self, mock_engine_cls, http_db):
        month = mcp_server._utcnow_naive().strftime("%Y-%m")
        self._seed_connection(
            http_db,
            user_id="tenant-audit-ai",
            role_arn="arn:aws:iam::111111111111:role/Role",
            external_id="ext-audit-ai",
        )
        self._seed_subscription(
            http_db, "tenant-audit-ai", tier="free", ai_month=month, ai_used=15
        )
        mock_engine = MagicMock(spec=AWSEngine)
        mock_engine_cls.return_value = mock_engine
        mock_engine.scan_public_s3.return_value = [
            {"resource_id": "pub-bucket", "issue": "Public S3", "severity": "critical"}
        ]

        with (
            patch("mcp_server.ai_insights.ai_configured", return_value=True),
            patch("mcp_server.ai_insights.explain_finding") as mock_explain,
            self._http_context("tenant-audit-ai"),
        ):
            res = tuff_audit_aws(
                region="us-east-1",
                services="s3",
                include_global=True,
                explain_with_ai=True,
            )
        assert res["status"] == "quota_exceeded"
        assert res["status_code"] == 402
        mock_explain.assert_not_called()

    def test_http_rate_limit_enforced(self, http_db):
        with (
            patch("mcp_server.security.check_rate_limit", return_value=42) as mock_rl,
            self._http_context("tenant-rl"),
        ):
            res = tuff_audit_aws(region="us-east-1")
        assert res["status"] == "rate_limited"
        assert res["status_code"] == 429
        assert res["retry_after_seconds"] == 42
        mock_rl.assert_called_once_with("mcp:tuff_audit_aws:tenant-rl", 10, 60)

    def test_bearer_auth_401_does_not_leak_internal_error(self):
        async def noop(_scope, _receive, _send):
            raise AssertionError("Should not reach downstream app")

        app = BearerAuthMiddleware(noop)
        client = TestClient(app)
        with patch(
            "mcp_server.verify_mcp_bearer_token",
            side_effect=ValueError(
                "SECRET_INTERNAL_TOKEN_HINT sk-ant-1234567890abcdef1234"
            ),
        ):
            resp = client.get("/mcp", headers={"Authorization": "Bearer anything"})
        assert resp.status_code == 401
        assert resp.json()["detail"] == "Invalid or missing bearer token"
        assert "SECRET_INTERNAL_TOKEN_HINT" not in resp.text
        assert "sk-ant-" not in resp.text

    def test_tool_exception_sanitization_redacts_secrets(self, http_db):
        with patch(
            "mcp_server._resolve_aws_engine",
            side_effect=RuntimeError(
                "postgres://admin:supersecret@db.internal/tuff sk-1234567890abcdefghijklmnop"
            ),
        ):
            res = tuff_remediate_resource("i-123", "stop_instance", dry_run=True)
        assert res["status"] == "failed"
        assert "supersecret" not in res["error"]
        assert "sk-1234567890" not in res["error"]
        assert (
            res["error"] == "Remediation failed. Verify resource state and permissions."
        )

    def test_pro_tier_maps_to_startup_ai_limit(self, http_db):
        month = mcp_server._utcnow_naive().strftime("%Y-%m")
        self._seed_subscription(
            http_db, "tenant-pro", tier="pro", ai_month=month, ai_used=49_999
        )
        reserved, _ = mcp_server._reserve_ai_quota("tenant-pro", 2, partial=True)
        assert reserved == 1
        reserved_next, _ = mcp_server._reserve_ai_quota("tenant-pro", 1, partial=False)
        assert reserved_next == 0
