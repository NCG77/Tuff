"""Unit tests for backend/remediation_service.py and extended scan_runner AI quota helpers."""

from __future__ import annotations

import ast
import os
import sys
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import remediation_service
import scan_runner
from aws_engine import AWSEngine
from db import Base, UserSubscription


@pytest.fixture()
def db_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


class TestRemediationServiceIsolationAndMetadata:
    def test_no_fastapi_or_mcp_imports(self):
        module_path = Path(remediation_service.__file__)
        tree = ast.parse(module_path.read_text(encoding="utf-8"))
        imported_roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])

        assert "fastapi" not in imported_roots
        assert "mcp" not in imported_roots
        assert "starlette" not in imported_roots

    def test_canonical_12_actions_present(self):
        expected = {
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
        assert set(remediation_service.ACTION_RESOURCE_META) == expected
        assert remediation_service.SUPPORTED_REMEDIATION_ACTIONS == expected

    def test_build_remediation_finding_for_known_and_fallback_actions(self):
        scale = remediation_service.build_remediation_finding(
            "i-123", action="scale_instance", region="eu-west-1", target_type="t3.small"
        )
        assert scale["resource_type"] == "ec2"
        assert scale["metrics"]["suggested_type"] == "t3.small"
        assert scale["metrics"]["current_instance_type"] == "<current_type>"

        eip = remediation_service.build_remediation_finding("eipalloc-9", action="release_eip")
        assert eip["resource_type"] == "elastic_ip"
        assert eip["metrics"]["allocation_id"] == "eipalloc-9"

        fallback = remediation_service.build_remediation_finding(
            "i-over", issue="Over-provisioned EC2 instance", resource_type="ec2", target_type="t3.medium"
        )
        assert fallback["metrics"]["suggested_type"] == "t3.medium"


class TestPreflightAndSyncExecution:
    def test_preflight_checks_errors(self):
        engine = MagicMock(spec=AWSEngine)
        with pytest.raises(remediation_service.RemediationValidationError, match="must not be empty"):
            remediation_service.run_preflight_checks(engine, "stop_instance", "   ")

        mock_rds = MagicMock()
        mock_rds.describe_db_instances.return_value = {"DBInstances": []}
        engine.client.return_value = mock_rds
        with pytest.raises(remediation_service.RemediationValidationError, match="not found"):
            remediation_service.run_preflight_checks(engine, "delete_rds", "db-missing")

        mock_rds.describe_db_instances.return_value = {
            "DBInstances": [{"DeletionProtection": True}]
        }
        with pytest.raises(
            remediation_service.RemediationValidationError, match="deletion protection"
        ):
            remediation_service.run_preflight_checks(engine, "delete_rds", "db-protected")

        mock_ec2 = MagicMock()
        mock_ec2.describe_vpcs.return_value = {"Vpcs": []}
        mock_ec2.describe_security_groups.return_value = {"SecurityGroups": []}
        engine.client.return_value = mock_ec2
        with pytest.raises(remediation_service.RemediationValidationError, match="VPC"):
            remediation_service.run_preflight_checks(engine, "delete_vpc", "vpc-missing")
        with pytest.raises(
            remediation_service.RemediationValidationError, match="Security group"
        ):
            remediation_service.run_preflight_checks(engine, "revoke_sg_ingress", "sg-missing")

        with pytest.raises(remediation_service.RemediationValidationError, match="positive"):
            remediation_service.run_preflight_checks(
                engine, "set_log_retention", "/aws/lambda/fn", retention_days=0
            )

    def test_execute_sync_remediation_rejects_scale_instance_and_unknown(self):
        engine = MagicMock(spec=AWSEngine)
        with pytest.raises(remediation_service.RemediationValidationError, match="Unsupported"):
            remediation_service.execute_sync_remediation(engine, "scale_instance", "i-123")
        with pytest.raises(remediation_service.RemediationValidationError, match="Unsupported"):
            remediation_service.execute_sync_remediation(engine, "unknown_action", "i-123")

    def test_execute_sync_remediation_delete_volume_and_delete_rds_snapshots(self):
        engine = MagicMock(spec=AWSEngine)
        engine.snapshot_volume_before_delete.return_value = "snap-001"
        ec2 = MagicMock()
        rds = MagicMock()
        rds.describe_db_instances.return_value = {"DBInstances": [{"DeletionProtection": False}]}
        engine.client.side_effect = lambda svc: ec2 if svc == "ec2" else rds

        msg_vol, snap_vol = remediation_service.execute_sync_remediation(
            engine, "delete_volume", "vol-1"
        )
        assert snap_vol == "snap-001"
        assert "snap-001" in msg_vol
        ec2.delete_volume.assert_called_once_with(VolumeId="vol-1")

        fixed_now = lambda: datetime(2026, 5, 1, 12, 30, 45)
        msg_rds, snap_rds = remediation_service.execute_sync_remediation(
            engine, "delete_rds", "db_prod.1", now_fn=fixed_now
        )
        assert snap_rds == "tuff-final-db-prod-1-20260501123045"
        assert snap_rds in msg_rds
        rds.delete_db_instance.assert_called_once_with(
            DBInstanceIdentifier="db_prod.1",
            SkipFinalSnapshot=False,
            FinalDBSnapshotIdentifier=snap_rds,
        )


class TestScanRunnerQuotaExtensions:
    def test_reserve_ai_quota_create_if_missing_and_partial_flag(self, db_session):
        # create_if_missing=True auto-provisions a free tier user (limit=15)
        reserved, month = scan_runner.reserve_ai_quota(
            db_session,
            "new-user",
            10,
            month="2026-05",
            partial=False,
            create_if_missing=True,
        )
        assert reserved == 10
        assert month == "2026-05"

        # partial=False rejects request exceeding remaining (5 left, asking for 6)
        denied, _ = scan_runner.reserve_ai_quota(
            db_session,
            "new-user",
            6,
            month="2026-05",
            partial=False,
            create_if_missing=True,
        )
        assert denied == 0

        # partial=True reserves remaining 5 units
        partial_res, _ = scan_runner.reserve_ai_quota(
            db_session,
            "new-user",
            6,
            month="2026-05",
            partial=True,
            create_if_missing=True,
        )
        assert partial_res == 5

        # Refund restores units; refunding missing user is a no-op
        scan_runner.refund_ai_quota(db_session, "new-user", 3, "2026-05")
        scan_runner.refund_ai_quota(db_session, "nonexistent-user", 1, "2026-05")
        row = db_session.query(UserSubscription).filter_by(user_id="new-user").one()
        assert row.ai_used == 12
