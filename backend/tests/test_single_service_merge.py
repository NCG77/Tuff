"""Tests for single-service scan snapshot merging, reload restoration, and drift accuracy."""

import os
import sys
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import app as app_module
from aws_engine import finding_service_category
from db import AwsConnection, Base, InfrastructureLog, UserSubscription, get_db
from scan_runner import execute_scan
from security import get_current_user


def _make_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    return sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _raw_finding(resource_id: str, resource_type: str, issue: str, region: str = "us-east-1", cost: float = 25.0):
    return {
        "resource_id": resource_id,
        "resource_type": resource_type,
        "issue": issue,
        "region": region,
        "severity": "medium",
        "estimated_monthly_cost": cost,
        "recommendation": f"Remediate {resource_id}",
        "metrics": {},
    }


class TestFindingServiceCategory:
    @pytest.mark.parametrize(
        "finding,expected",
        [
            ({"resource_type": "EC2", "issue": "Idle Instance"}, "ec2"),
            ({"resource_type": "EBS_Volume", "issue": "Unattached Volume"}, "ebs"),
            ({"resource_type": "ebs_volume", "issue": "gp2 to gp3"}, "ebs"),
            ({"resource_type": "ebs_snapshot", "issue": "Aged Snapshot"}, "snapshots"),
            ({"type": "Aged Snapshot (ebs_snapshot)"}, "snapshots"),
            ({"resource_type": "S3_Bucket", "issue": "Public S3 Bucket"}, "s3"),
            ({"resource_type": "VPC", "issue": "Unused VPC"}, "vpc"),
            ({"resource_type": "RDS", "issue": "Idle RDS"}, "rds"),
            ({"resource_type": "nat_gateway", "issue": "Idle NAT Gateway"}, "nat"),
            ({"resource_type": "elastic_ip", "issue": "Unattached Elastic IP"}, "eip"),
            ({"resource_type": "load_balancer", "issue": "Idle Load Balancer"}, "elb"),
            ({"resource_type": "cloudwatch_log_group", "issue": "Unbounded Log Retention"}, "logs"),
            ({"resource_type": "security_group", "issue": "Open SSH Security Group"}, "sg"),
            ({"resource_type": "sagemaker_endpoint", "issue": "Idle SageMaker Endpoint"}, "ai"),
            ({"resource_type": "bedrock_provisioned_model", "issue": "Idle Bedrock Model"}, "ai"),
            # Legacy persisted finding without explicit service field
            ({"res_type": "EC2", "issue": "Stopped Instance"}, "ec2"),
            ({"res_type": "S3_Bucket", "issue": "Public Access"}, "s3"),
        ],
    )
    def test_classifies_all_services_consistently(self, finding, expected):
        assert finding_service_category(finding) == expected


class TestSingleServiceSnapshotMerge:
    def test_single_service_scan_merges_into_latest_account_snapshot(self):
        SessionLocal = _make_db()
        db = SessionLocal()
        uid = "user-merge-1"
        role_arn = "arn:aws:iam::123456789012:role/TuffAuditRole"
        creds = {"role_arn": role_arn, "external_id": "ext-1"}

        try:
            # 1. Full-account scan with EC2 + RDS + S3 findings
            full_regional = [
                _raw_finding("i-111", "EC2", "Idle Instance", "us-east-1", 40.0),
                _raw_finding("i-222", "EC2", "Stopped Instance", "us-east-1", 15.0),
                _raw_finding("db-111", "RDS", "Idle RDS", "us-east-1", 80.0),
            ]
            full_global = [
                _raw_finding("my-public-bucket", "S3_Bucket", "Public S3 Bucket", "global", 0.0),
            ]

            res_full = execute_scan(
                db,
                uid,
                None,
                "us-east-1",
                use_ai=False,
                services=None,
                creds=creds,
                region_scanner=lambda c, r: list(full_regional),
                global_scanner=lambda c: list(full_global),
            )
            assert res_full["findings_count"] == 4
            assert res_full["snapshot_merged"] is False

            # 2. User fixes i-111 and runs a single-service EC2 scan
            ec2_only = [
                _raw_finding("i-222", "EC2", "Stopped Instance", "us-east-1", 15.0),
            ]
            res_ec2 = execute_scan(
                db,
                uid,
                None,
                "us-east-1",
                use_ai=False,
                services=["ec2"],
                creds=creds,
                region_scanner=lambda c, r: list(ec2_only),
                global_scanner=lambda c: [],
            )
            # Response `data` stays scoped to EC2 findings
            assert len(res_ec2["data"]) == 1
            assert res_ec2["data"][0]["id"] == "i-222"
            assert res_ec2["data"][0]["service"] == "ec2"
            assert res_ec2["snapshot_merged"] is True

            # Persisted InfrastructureLog contains merged account snapshot:
            # updated EC2 (i-222 only) + preserved RDS (db-111) + preserved S3 (my-public-bucket)
            latest_log = (
                db.query(InfrastructureLog)
                .filter_by(user_id=uid)
                .order_by(InfrastructureLog.id.desc())
                .first()
            )
            assert latest_log is not None
            persisted_ids = {f["id"] for f in latest_log.findings}
            assert persisted_ids == {"i-222", "db-111", "my-public-bucket"}
            assert latest_log.findings_count == 3
            assert latest_log.region == "us-east-1"

            # 3. Single-service S3 scan returning 0 findings clears stale S3 while keeping EC2 + RDS
            res_s3_zero = execute_scan(
                db,
                uid,
                None,
                "us-east-1",
                use_ai=False,
                services=["s3"],
                creds=creds,
                region_scanner=lambda c, r: [],
                global_scanner=lambda c: [],
            )
            assert res_s3_zero["data"] == []
            assert res_s3_zero["snapshot_merged"] is True

            latest_after_s3 = (
                db.query(InfrastructureLog)
                .filter_by(user_id=uid)
                .order_by(InfrastructureLog.id.desc())
                .first()
            )
            assert {f["id"] for f in latest_after_s3.findings} == {"i-222", "db-111"}
            assert latest_after_s3.findings_count == 2

            # 4. Full-account scan replaces the entire snapshot
            res_full_2 = execute_scan(
                db,
                uid,
                None,
                "us-east-1",
                use_ai=False,
                services=None,
                creds=creds,
                region_scanner=lambda c, r: [_raw_finding("vol-999", "EBS_Volume", "Unattached Volume", "us-east-1", 10.0)],
                global_scanner=lambda c: [],
            )
            assert res_full_2["snapshot_merged"] is False
            latest_after_full = (
                db.query(InfrastructureLog)
                .filter_by(user_id=uid)
                .order_by(InfrastructureLog.id.desc())
                .first()
            )
            assert {f["id"] for f in latest_after_full.findings} == {"vol-999"}
        finally:
            db.close()

    def test_incompatible_region_or_role_does_not_mix_stale_findings(self):
        SessionLocal = _make_db()
        db = SessionLocal()
        uid = "user-merge-guard"
        role_a = "arn:aws:iam::111111111111:role/RoleA"
        role_b = "arn:aws:iam::222222222222:role/RoleB"

        try:
            # Full scan in us-east-1 for Role A
            execute_scan(
                db,
                uid,
                None,
                "us-east-1",
                use_ai=False,
                services=None,
                creds={"role_arn": role_a, "external_id": "ext-a"},
                region_scanner=lambda c, r: [
                    _raw_finding("db-east", "RDS", "Idle RDS", "us-east-1", 50.0),
                ],
                global_scanner=lambda c: [],
            )

            # Single-service EC2 scan in eu-west-1 for Role A must NOT mix us-east-1 RDS findings
            res_eu = execute_scan(
                db,
                uid,
                None,
                "eu-west-1",
                use_ai=False,
                services=["ec2"],
                creds={"role_arn": role_a, "external_id": "ext-a"},
                region_scanner=lambda c, r: [
                    _raw_finding("i-eu", "EC2", "Idle Instance", "eu-west-1", 30.0),
                ],
                global_scanner=lambda c: [],
            )
            assert res_eu["snapshot_merged"] is False
            latest_eu = (
                db.query(InfrastructureLog)
                .filter_by(user_id=uid)
                .order_by(InfrastructureLog.id.desc())
                .first()
            )
            assert {f["id"] for f in latest_eu.findings} == {"i-eu"}
            assert latest_eu.region == "eu-west-1"

            # Single-service scan for Role B in eu-west-1 must NOT inherit Role A findings
            res_role_b = execute_scan(
                db,
                uid,
                None,
                "eu-west-1",
                use_ai=False,
                services=["rds"],
                creds={"role_arn": role_b, "external_id": "ext-b"},
                region_scanner=lambda c, r: [],
                global_scanner=lambda c: [],
            )
            assert res_role_b["snapshot_merged"] is False
            latest_b = (
                db.query(InfrastructureLog)
                .filter_by(user_id=uid, role_arn=role_b)
                .order_by(InfrastructureLog.id.desc())
                .first()
            )
            assert latest_b.findings == []
        finally:
            db.close()

    def test_narrowing_from_all_regions_preserves_other_regions_and_services(self):
        SessionLocal = _make_db()
        db = SessionLocal()
        uid = "user-merge-all"
        role_arn = "arn:aws:iam::123456789012:role/TuffAuditRole"
        creds = {"role_arn": role_arn, "external_id": "ext-all"}

        try:
            def _region_scan(c, reg):
                if reg == "us-east-1":
                    return [
                        _raw_finding("i-east-old", "EC2", "Idle Instance", "us-east-1", 20.0),
                        _raw_finding("db-east", "RDS", "Idle RDS", "us-east-1", 60.0),
                    ]
                if reg == "eu-west-1":
                    return [
                        _raw_finding("i-eu-keep", "EC2", "Idle Instance", "eu-west-1", 25.0),
                    ]
                return []

            with patch("scan_runner.list_enabled_regions", return_value=["us-east-1", "eu-west-1"]):
                execute_scan(
                    db,
                    uid,
                    None,
                    "all",
                    use_ai=False,
                    services=None,
                    creds=creds,
                    region_scanner=_region_scan,
                    global_scanner=lambda c: [],
                )

            # Rescan EC2 in us-east-1 only: replaces i-east-old, keeps i-eu-keep and db-east
            res_narrow = execute_scan(
                db,
                uid,
                None,
                "us-east-1",
                use_ai=False,
                services=["ec2"],
                creds=creds,
                region_scanner=lambda c, r: [
                    _raw_finding("i-east-new", "EC2", "Idle Instance", "us-east-1", 10.0),
                ],
                global_scanner=lambda c: [],
            )
            assert res_narrow["snapshot_merged"] is True
            assert res_narrow["snapshot_region"] == "all"
            latest = (
                db.query(InfrastructureLog)
                .filter_by(user_id=uid)
                .order_by(InfrastructureLog.id.desc())
                .first()
            )
            assert latest.region == "all"
            assert {f["id"] for f in latest.findings} == {"i-east-new", "i-eu-keep", "db-east"}
        finally:
            db.close()

    def test_bootstrap_and_drift_reflect_merged_snapshot_without_false_resolutions(self):
        SessionLocal = _make_db()
        db = SessionLocal()
        uid = "user-drift-merge"
        role_arn = "arn:aws:iam::123456789012:role/DriftRole"

        db.add(UserSubscription(user_id=uid, subscription_tier="indie", credits=1000))
        db.add(
            AwsConnection(
                user_id=uid,
                role_arn=role_arn,
                external_id="ext-drift",
                region="us-east-1",
                is_default=True,
            )
        )
        db.commit()

        creds = {"role_arn": role_arn, "external_id": "ext-drift"}
        # Scan 1: Full scan (2 EC2 + 1 RDS + 1 S3)
        execute_scan(
            db,
            uid,
            None,
            "us-east-1",
            use_ai=False,
            services=None,
            creds=creds,
            region_scanner=lambda c, r: [
                _raw_finding("i-fixed", "EC2", "Idle Instance", "us-east-1", 50.0),
                _raw_finding("i-still-idle", "EC2", "Idle Instance", "us-east-1", 30.0),
                _raw_finding("db-untouched", "RDS", "Idle RDS", "us-east-1", 90.0),
            ],
            global_scanner=lambda c: [
                _raw_finding("bucket-untouched", "S3_Bucket", "Public S3 Bucket", "global", 0.0),
            ],
        )
        # Scan 2: Single-service EC2 scan after fixing i-fixed
        execute_scan(
            db,
            uid,
            None,
            "us-east-1",
            use_ai=False,
            services=["ec2"],
            creds=creds,
            region_scanner=lambda c, r: [
                _raw_finding("i-still-idle", "EC2", "Idle Instance", "us-east-1", 30.0),
            ],
            global_scanner=lambda c: [],
        )

        def override_get_db():
            try:
                yield db
            finally:
                pass

        app_module.app.dependency_overrides[get_db] = override_get_db
        app_module.app.dependency_overrides[get_current_user] = lambda: {"uid": uid, "email": "u@example.com"}

        try:
            client = TestClient(app_module.app)

            # Reloading dashboard via /api/me/bootstrap restores merged multi-service snapshot
            boot_res = client.get("/api/me/bootstrap?include=latest_scan,drift")
            assert boot_res.status_code == 200
            boot_data = boot_res.json()
            latest_ids = {f["id"] for f in boot_data["latest_scan"]["findings"]}
            assert latest_ids == {"i-still-idle", "db-untouched", "bucket-untouched"}

            # Drift only marks i-fixed as resolved — NOT db-untouched or bucket-untouched
            drift = boot_data["drift"]
            assert drift["has_comparison"] is True
            assert drift["resolved_findings_count"] == 1
            assert [f["id"] for f in drift["resolved_findings"]] == ["i-fixed"]
            assert drift["new_findings_count"] == 0
            assert drift["waste_delta"] == -50.0
        finally:
            app_module.app.dependency_overrides.clear()
            db.close()
