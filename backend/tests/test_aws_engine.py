"""Unit tests for AWSEngine and AWS cost/security optimization engine."""

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

# Ensure backend directory is in python path
_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from aws_engine import (
    AWSEngine,
    generate_remediation_artifacts,
    _monthly_ec2_cost,
    _monthly_rds_cost,
    _monthly_ebs_cost,
    suggest_smaller_type,
    LOOKBACK_DAYS,
)


class TestAWSEngineInitialization:
    """Test AWSEngine initialization and boto3 credential fallback behavior."""

    @patch("aws_engine.boto3.Session")
    def test_init_with_explicit_credentials(self, mock_session_cls):
        """When explicit credentials are provided, boto3.Session receives them."""
        engine = AWSEngine(
            aws_access_key="AKIAEXAMPLE123",
            aws_secret_key="secretkey456",
            region_name="us-west-2",
        )

        mock_session_cls.assert_called_once_with(
            region_name="us-west-2",
            aws_access_key_id="AKIAEXAMPLE123",
            aws_secret_access_key="secretkey456",
        )
        assert engine.region == "us-west-2"
        assert engine._client_config.connect_timeout == 10
        assert engine._client_config.read_timeout == 30

    @patch("aws_engine.boto3.Session")
    def test_init_with_none_credentials_ambient_fallback(self, mock_session_cls):
        """When credentials are None (default), boto3.Session is called without access keys,
        triggering ambient credentials / IAM role fallback."""
        engine = AWSEngine()

        mock_session_cls.assert_called_once_with(
            region_name="us-east-1",
        )
        assert engine.region == "us-east-1"

    @patch("aws_engine.boto3.Session")
    def test_init_with_partial_credentials(self, mock_session_cls):
        """When only one of access key or secret key is provided, neither should be passed to Session."""
        engine1 = AWSEngine(aws_access_key="AKIAEXAMPLE", aws_secret_key=None, region_name="eu-west-1")
        mock_session_cls.assert_called_with(region_name="eu-west-1")

        mock_session_cls.reset_mock()
        engine2 = AWSEngine(aws_access_key=None, aws_secret_key="secret", region_name="eu-west-1")
        mock_session_cls.assert_called_with(region_name="eu-west-1")

    @patch("aws_engine.boto3.Session")
    def test_client_creation(self, mock_session_cls):
        """client() should delegate to session.client with the configured retry/timeout config."""
        mock_session_inst = MagicMock()
        mock_session_cls.return_value = mock_session_inst

        engine = AWSEngine()
        client = engine.client("ec2")

        mock_session_inst.client.assert_called_once_with("ec2", config=engine._client_config)
        assert client == mock_session_inst.client.return_value

    @patch("aws_engine.boto3.Session")
    @patch("aws_engine.boto3.client")
    def test_init_with_role_arn_and_external_id(self, mock_boto_client, mock_session_cls):
        """When role_arn is provided, AWSEngine calls sts:AssumeRole with ExternalId."""
        mock_sts = MagicMock()
        mock_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "ASIA_TEMP_KEY",
                "SecretAccessKey": "TEMP_SECRET",
                "SessionToken": "TEMP_TOKEN",
            }
        }
        mock_boto_client.return_value = mock_sts

        engine = AWSEngine(
            region="us-west-2",
            role_arn="arn:aws:iam::123456789012:role/TuffAuditRole",
            external_id="ext-id-xyz",
            session_name="tuff-test-session",
        )

        mock_boto_client.assert_called_once_with(
            "sts", region_name="us-west-2", config=engine._client_config
        )
        mock_sts.assume_role.assert_called_once_with(
            RoleArn="arn:aws:iam::123456789012:role/TuffAuditRole",
            RoleSessionName="tuff-test-session",
            DurationSeconds=900,
            ExternalId="ext-id-xyz",
        )
        mock_session_cls.assert_called_once_with(
            aws_access_key_id="ASIA_TEMP_KEY",
            aws_secret_access_key="TEMP_SECRET",
            aws_session_token="TEMP_TOKEN",
            region_name="us-west-2",
        )
        assert engine.role_arn == "arn:aws:iam::123456789012:role/TuffAuditRole"
        assert engine.external_id == "ext-id-xyz"

    @patch("aws_engine.boto3.Session")
    @patch("aws_engine.boto3.client")
    def test_init_with_role_arn_without_external_id(self, mock_boto_client, mock_session_cls):
        mock_sts = MagicMock()
        mock_sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "ASIA_TEMP",
                "SecretAccessKey": "TEMP_SEC",
                "SessionToken": "TEMP_TOK",
            }
        }
        mock_boto_client.return_value = mock_sts

        AWSEngine(
            region="eu-west-1",
            role_arn="arn:aws:iam::123456789012:role/NoExtRole",
        )
        assume_kwargs = mock_sts.assume_role.call_args.kwargs
        assert "ExternalId" not in assume_kwargs
        assert assume_kwargs["RoleArn"] == "arn:aws:iam::123456789012:role/NoExtRole"


class TestCostHelpers:
    """Test pricing and instance rightsizing helper functions."""

    def test_monthly_ec2_cost_known_type(self):
        # t3.micro is 0.0104 * 730 = 7.592 -> 7.59
        cost = _monthly_ec2_cost("t3.micro")
        assert cost == 7.59

    def test_monthly_ec2_cost_unknown_fallback(self):
        # Fallback is _DEFAULT_EC2_HOURLY_USD (0.10) * 730 = 73.0
        cost = _monthly_ec2_cost("custom.unknown.type")
        assert cost == 73.0

    def test_monthly_rds_cost_known_class(self):
        # db.t3.micro is 0.017 * 730 = 12.41
        cost = _monthly_rds_cost("db.t3.micro")
        assert cost == 12.41

    def test_monthly_rds_cost_unknown_fallback(self):
        # Fallback is _DEFAULT_RDS_HOURLY_USD (0.05) * 730 = 36.5
        cost = _monthly_rds_cost("db.custom.unknown")
        assert cost == 36.5

    def test_monthly_ebs_cost_known_and_fallback(self):
        # gp3: 0.08 * 100 = 8.0
        assert _monthly_ebs_cost(100, "gp3") == 8.0
        # gp2: 0.10 * 100 = 10.0
        assert _monthly_ebs_cost(100, "gp2") == 10.0
        # Fallback: 0.08 * 50 = 4.0
        assert _monthly_ebs_cost(50, "custom_ebs") == 4.0

    def test_suggest_smaller_type_standard_ladder(self):
        assert suggest_smaller_type("t3.xlarge") == "t3.large"
        assert suggest_smaller_type("t3.large") == "t3.medium"
        assert suggest_smaller_type("t3.medium") == "t3.small"
        assert suggest_smaller_type("t3.small") == "t3.micro"
        assert suggest_smaller_type("t3.micro") == "t3.nano"
        assert suggest_smaller_type("t3.nano") == "t3.nano"

    def test_suggest_smaller_type_other_families(self):
        assert suggest_smaller_type("m5.2xlarge") == "m5.xlarge"
        assert suggest_smaller_type("c5.xlarge") == "c5.large"

    def test_suggest_smaller_type_malformed_input(self):
        assert suggest_smaller_type("invalidformat") == "t3.micro"
        assert suggest_smaller_type("t3.unknownsize") == "t3.micro"

    def test_instance_age_hours(self):
        now = datetime.now(timezone.utc)
        inst_with_time = {"LaunchTime": now - timedelta(hours=5)}
        age = AWSEngine._instance_age_hours(inst_with_time)
        assert age is not None
        assert 4.9 <= age <= 5.1

        inst_no_time = {}
        assert AWSEngine._instance_age_hours(inst_no_time) is None


class TestScanFunctions:
    """Test AWS engine resource scanning methods with mocked AWS clients."""

    @pytest.fixture
    def mock_engine(self):
        with patch("aws_engine.boto3.Session"):
            engine = AWSEngine()
            return engine

    def test_scan_zombie_ec2_finds_idle_instance(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_cw = MagicMock()

        launch_time = datetime.now(timezone.utc) - timedelta(days=5)
        instance = {
            "InstanceId": "i-0123456789abcdef0",
            "InstanceType": "t3.medium",
            "LaunchTime": launch_time,
            "Tags": [{"Key": "Name", "Value": "test-idle"}],
        }

        paginator = MagicMock()
        paginator.paginate.return_value = [{"Reservations": [{"Instances": [instance]}]}]
        mock_ec2.get_paginator.return_value = paginator

        # Low CPU and low network metrics
        def mock_metric_stats(**kwargs):
            mname = kwargs.get("MetricName")
            if mname == "CPUUtilization":
                return {"Datapoints": [{"Average": 2.0}, {"Average": 3.0}]}
            elif mname in ("NetworkIn", "NetworkOut"):
                return {"Datapoints": [{"Average": 100.0}]}
            return {"Datapoints": []}

        mock_cw.get_metric_statistics.side_effect = mock_metric_stats

        def client_side_effect(service, **kwargs):
            if service == "ec2":
                return mock_ec2
            if service == "cloudwatch":
                return mock_cw
            return MagicMock()

        mock_engine.client = MagicMock(side_effect=client_side_effect)

        findings = mock_engine.scan_zombie_ec2()
        assert len(findings) == 1
        finding = findings[0]
        assert finding["resource_id"] == "i-0123456789abcdef0"
        assert finding["resource_type"] == "EC2"
        assert finding["issue"] == "Idle Instance"
        assert finding["estimated_monthly_cost"] > 0

    def test_scan_zombie_ec2_skips_active_instance(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_cw = MagicMock()

        launch_time = datetime.now(timezone.utc) - timedelta(days=5)
        instance = {
            "InstanceId": "i-active12345",
            "InstanceType": "t3.medium",
            "LaunchTime": launch_time,
            "Tags": [],
        }

        paginator = MagicMock()
        paginator.paginate.return_value = [{"Reservations": [{"Instances": [instance]}]}]
        mock_ec2.get_paginator.return_value = paginator

        # High CPU (active)
        mock_cw.get_metric_statistics.return_value = {"Datapoints": [{"Average": 45.0}]}

        def client_side_effect(service, **kwargs):
            if service == "ec2":
                return mock_ec2
            if service == "cloudwatch":
                return mock_cw
            return MagicMock()

        mock_engine.client = MagicMock(side_effect=client_side_effect)

        findings = mock_engine.scan_zombie_ec2()
        assert len(findings) == 0

    def test_scan_stopped_ec2(self, mock_engine):
        mock_ec2 = MagicMock()
        stopped_time = datetime.now(timezone.utc) - timedelta(days=3)
        instance = {
            "InstanceId": "i-stopped123",
            "InstanceType": "t3.medium",
            "StateTransitionReason": f"User initiated ({stopped_time.strftime('%Y-%m-%d %H:%M:%S')} GMT)",
            "BlockDeviceMappings": [
                {"Ebs": {"VolumeId": "vol-12345"}}
            ],
            "Tags": [],
        }

        def get_paginator(name):
            if name == "describe_instances":
                p = MagicMock()
                p.paginate.return_value = [{"Reservations": [{"Instances": [instance]}]}]
                return p
            elif name == "describe_volumes":
                p = MagicMock()
                p.paginate.return_value = [{"Volumes": [{"VolumeId": "vol-12345", "Size": 100, "VolumeType": "gp3"}]}]
                return p
            return MagicMock()

        mock_ec2.get_paginator.side_effect = get_paginator
        mock_engine.client = MagicMock(return_value=mock_ec2)

        findings = mock_engine.scan_stopped_ec2()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "i-stopped123"
        assert findings[0]["issue"] == "Stopped Instance"
        assert findings[0]["estimated_monthly_cost"] == 8.0

    def test_scan_zombie_ebs(self, mock_engine):
        mock_ec2 = MagicMock()
        create_time = datetime.now(timezone.utc) - timedelta(days=10)
        volume = {
            "VolumeId": "vol-idle999",
            "Size": 50,
            "VolumeType": "gp3",
            "State": "available",
            "CreateTime": create_time,
            "Attachments": [],
            "Tags": [],
        }

        paginator = MagicMock()
        paginator.paginate.return_value = [{"Volumes": [volume]}]
        mock_ec2.get_paginator.return_value = paginator
        mock_engine.client = MagicMock(return_value=mock_ec2)

        findings = mock_engine.scan_zombie_ebs()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "vol-idle999"
        assert findings[0]["issue"] == "Unattached Volume"
        assert findings[0]["estimated_monthly_cost"] == 4.0

    def test_scan_public_s3(self, mock_engine):
        mock_s3 = MagicMock()
        mock_s3.list_buckets.return_value = {
            "Buckets": [{"Name": "public-bucket-test"}]
        }
        mock_s3.get_bucket_location.return_value = {"LocationConstraint": "us-east-1"}

        # Public access block disabled
        mock_s3.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            }
        }
        mock_engine.client = MagicMock(return_value=mock_s3)

        findings = mock_engine.scan_public_s3()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "public-bucket-test"
        assert findings[0]["issue"] == "Public Access Block Disabled"
        assert findings[0]["severity"] == "critical"

    def test_scan_rds_idle(self, mock_engine):
        mock_rds = MagicMock()
        mock_cw = MagicMock()

        instance = {
            "DBInstanceIdentifier": "prod-db-idle",
            "DBInstanceClass": "db.t3.small",
            "DBInstanceStatus": "available",
            "Engine": "postgres",
        }
        paginator = MagicMock()
        paginator.paginate.return_value = [{"DBInstances": [instance]}]
        mock_rds.get_paginator.return_value = paginator

        # 0 database connections
        mock_cw.get_metric_statistics.return_value = {"Datapoints": [{"Maximum": 0.0}]}

        def client_side_effect(service, **kwargs):
            if service == "rds":
                return mock_rds
            if service == "cloudwatch":
                return mock_cw
            return MagicMock()

        mock_engine.client = MagicMock(side_effect=client_side_effect)

        findings = mock_engine.scan_rds()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "prod-db-idle"
        assert findings[0]["issue"] == "Idle Database Instance"
        assert findings[0]["estimated_monthly_cost"] > 0

    def test_scan_vpc_unused(self, mock_engine):
        mock_ec2 = MagicMock()
        vpc = {"VpcId": "vpc-test123", "IsDefault": False}
        paginator = MagicMock()
        paginator.paginate.return_value = [{"Vpcs": [vpc]}]
        mock_ec2.get_paginator.return_value = paginator

        # Mock inventory returning empty dependencies
        mock_engine._vpc_dependency_inventory = MagicMock(return_value={
            "eni_count": 0,
            "nat_gateway_count": 0,
            "subnet_count": 0,
            "internet_gateway_count": 0,
            "endpoint_count": 0,
            "peering_count": 0,
            "hard_blockers": [],
            "cleanup_items": [],
        })
        mock_engine.client = MagicMock(return_value=mock_ec2)

        findings = mock_engine.scan_vpc()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "vpc-test123"
        assert findings[0]["issue"] == "Unused VPC"
        assert findings[0]["severity"] == "medium"

    def test_scan_scaling_candidates(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_cw = MagicMock()

        instance = {
            "InstanceId": "i-oversized123",
            "InstanceType": "t3.xlarge",
            "State": {"Name": "running"},
        }

        mock_engine._running_instances = MagicMock(return_value=[instance])

        # Avg CPU utilization is 6% (below 10%)
        mock_cw.get_metric_statistics.return_value = {"Datapoints": [{"Average": 6.0}]}

        def client_side_effect(service, **kwargs):
            if service == "ec2":
                return mock_ec2
            if service == "cloudwatch":
                return mock_cw
            return MagicMock()

        mock_engine.client = MagicMock(side_effect=client_side_effect)

        findings = mock_engine.scan_scaling_candidates()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "i-oversized123"
        assert findings[0]["issue"] == "Scaling Candidate"
        assert "t3.large" in findings[0]["recommendation"]

    def test_execute_full_scan_aggregates_and_deduplicates(self, mock_engine):
        mock_engine.scan_zombie_ec2 = MagicMock(return_value=[
            {"resource_id": "i-1", "resource_type": "EC2", "issue": "Idle Instance"}
        ])
        mock_engine.scan_stopped_ec2 = MagicMock(return_value=[])
        mock_engine.scan_zombie_ebs = MagicMock(return_value=[])
        mock_engine.scan_public_s3 = MagicMock(return_value=[
            {"resource_id": "bucket-1", "resource_type": "S3_Bucket", "issue": "Public Access Block Disabled"}
        ])
        mock_engine.scan_rds = MagicMock(return_value=[])
        mock_engine.scan_vpc = MagicMock(return_value=[])
        mock_engine.scan_scaling_candidates = MagicMock(return_value=[])

        findings = mock_engine.execute_full_scan(include_global=True)
        assert len(findings) == 2
        mock_engine.scan_public_s3.assert_called_once()

        # Without global
        mock_engine.scan_public_s3.reset_mock()
        findings_no_global = mock_engine.execute_full_scan(include_global=False)
        assert len(findings_no_global) == 1
        mock_engine.scan_public_s3.assert_not_called()

    def test_deduplicate_helper(self):
        items = [
            {"resource_id": "i-1", "resource_type": "EC2", "issue": "Scaling Candidate", "val": 10},
            {"resource_id": "i-1", "resource_type": "EC2", "issue": "Idle Instance", "val": 20},
            {"resource_id": "r-2", "resource_type": "RDS", "issue": "Idle Database Instance", "val": 30},
        ]
        deduped = AWSEngine._deduplicate(items)
        assert len(deduped) == 2
        # For i-1, "Idle Instance" (priority 3) should win over "Scaling Candidate" (priority 1)
        i1_finding = [f for f in deduped if f["resource_id"] == "i-1"][0]
        assert i1_finding["issue"] == "Idle Instance"
        assert i1_finding["val"] == 20


class TestAWSEngineAssertions:
    """Test safety assertion methods used for remediation validation."""

    @pytest.fixture
    def mock_engine(self):
        with patch("aws_engine.boto3.Session"):
            return AWSEngine()

    def test_assert_volume_deletable(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_ec2.describe_volumes.return_value = {
            "Volumes": [{"VolumeId": "vol-1", "State": "available", "Attachments": []}]
        }
        mock_engine.client = MagicMock(return_value=mock_ec2)

        # Should pass without exception
        mock_engine.assert_volume_deletable("vol-1")

        # In-use volume should raise RuntimeError
        mock_ec2.describe_volumes.return_value = {
            "Volumes": [{"VolumeId": "vol-1", "State": "in-use", "Attachments": [{"InstanceId": "i-1"}]}]
        }
        with pytest.raises(RuntimeError, match="Detach it in AWS before Tuff can delete it"):
            mock_engine.assert_volume_deletable("vol-1")

    def test_assert_instance_exists_and_terminable(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "running"}}]}]
        }
        mock_ec2.describe_instance_attribute.return_value = {
            "DisableApiTermination": {"Value": False}
        }
        mock_engine.client = MagicMock(return_value=mock_ec2)

        inst = mock_engine.assert_instance_exists("i-1")
        assert inst["InstanceId"] == "i-1"

        # Running instance is terminable
        mock_engine.assert_instance_terminable("i-1")

        # Terminated instance is not terminable
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "terminated"}}]}]
        }
        with pytest.raises(RuntimeError, match="already terminated"):
            mock_engine.assert_instance_terminable("i-1")

    def test_assert_instance_stoppable(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "stopped"}}]}]
        }
        mock_engine.client = MagicMock(return_value=mock_ec2)

        with pytest.raises(RuntimeError, match="cannot be stopped right now"):
            mock_engine.assert_instance_stoppable("i-1")

        # Running instance passes
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "running"}}]}]
        }
        mock_engine.assert_instance_stoppable("i-1")

    def test_assert_rds_stoppable(self, mock_engine):
        mock_rds = MagicMock()
        mock_rds.describe_db_instances.return_value = {
            "DBInstances": [{"DBInstanceIdentifier": "db-1", "DBInstanceStatus": "available", "Engine": "postgres"}]
        }
        mock_engine.client = MagicMock(return_value=mock_rds)

        # Available RDS is stoppable
        mock_engine.assert_rds_stoppable("db-1")

        # Stopped RDS raises RuntimeError
        mock_rds.describe_db_instances.return_value = {
            "DBInstances": [{"DBInstanceIdentifier": "db-1", "DBInstanceStatus": "stopped", "Engine": "postgres"}]
        }
        with pytest.raises(RuntimeError, match="Wait until it is available, then retry"):
            mock_engine.assert_rds_stoppable("db-1")

        # RDS not found raises RuntimeError
        mock_rds.describe_db_instances.return_value = {"DBInstances": []}
        with pytest.raises(RuntimeError, match="not found"):
            mock_engine.assert_rds_stoppable("db-missing")

        # Aurora RDS raises RuntimeError
        mock_rds.describe_db_instances.return_value = {
            "DBInstances": [{"DBInstanceIdentifier": "db-aurora", "DBInstanceStatus": "available", "Engine": "aurora-postgresql"}]
        }
        with pytest.raises(RuntimeError, match="Aurora"):
            mock_engine.assert_rds_stoppable("db-aurora")

    def test_assert_instance_exists_not_found(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {"Reservations": []}
        mock_engine.client = MagicMock(return_value=mock_ec2)

        with pytest.raises(RuntimeError, match="not found"):
            mock_engine.assert_instance_exists("i-missing")

    def test_assert_instance_terminable_protection_enabled(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "running"}}]}]
        }
        mock_ec2.describe_instance_attribute.return_value = {
            "DisableApiTermination": {"Value": True}
        }
        mock_engine.client = MagicMock(return_value=mock_ec2)

        with pytest.raises(RuntimeError, match="termination protection enabled"):
            mock_engine.assert_instance_terminable("i-1")

    def test_delete_vpc_safely_validations(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_engine.client = MagicMock(return_value=mock_ec2)

        # VPC not found
        mock_ec2.describe_vpcs.return_value = {"Vpcs": []}
        with pytest.raises(RuntimeError, match="not found"):
            mock_engine.delete_vpc_safely("vpc-missing")

        # Refuse to delete default VPC
        mock_ec2.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-def", "IsDefault": True}]}
        with pytest.raises(RuntimeError, match="Refusing to delete default VPC"):
            mock_engine.delete_vpc_safely("vpc-def")

        # Hard blockers present
        mock_ec2.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-custom", "IsDefault": False}]}
        mock_engine._vpc_dependency_inventory = MagicMock(return_value={
            "hard_blockers": ["1 active NAT gateway(s)"],
            "internet_gateway_ids": [],
            "egress_only_igw_ids": [],
            "route_tables": [],
            "non_default_acl_ids": [],
            "non_default_sg_ids": [],
            "subnet_ids": [],
        })
        with pytest.raises(RuntimeError, match="blocking dependencies"):
            mock_engine.delete_vpc_safely("vpc-custom")

        # Success case
        mock_engine._vpc_dependency_inventory = MagicMock(return_value={
            "hard_blockers": [],
            "internet_gateway_ids": ["igw-1"],
            "egress_only_igw_ids": ["eigw-1"],
            "route_tables": [{"RouteTableId": "rt-1", "Associations": []}],
            "non_default_acl_ids": ["acl-1"],
            "non_default_sg_ids": ["sg-1"],
            "subnet_ids": ["subnet-1"],
        })
        msg = mock_engine.delete_vpc_safely("vpc-custom")
        assert "Ordered VPC cleanup complete" in msg
        mock_ec2.delete_vpc.assert_called_once_with(VpcId="vpc-custom")


class TestExtendedScannersAndRemediation:
    """Test extended FinOps scanners, pre-delete snapshots, artifact generation, and CloudTrail IAM."""

    @pytest.fixture
    def mock_engine(self):
        with patch("aws_engine.boto3.Session"):
            return AWSEngine(region="us-east-1")

    def test_scan_nat_gateways_flags_idle_and_skips_active_or_brand_new(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_cw = MagicMock()
        now = datetime.now(timezone.utc)

        mock_ec2.describe_nat_gateways.side_effect = [
            {
                "NatGateways": [
                    {
                        "NatGatewayId": "nat-idle",
                        "State": "available",
                        "VpcId": "vpc-1",
                        "SubnetId": "subnet-1",
                        "CreateTime": now - timedelta(days=10),
                    },
                    {
                        "NatGatewayId": "nat-active",
                        "State": "available",
                        "VpcId": "vpc-1",
                        "SubnetId": "subnet-2",
                        "CreateTime": now - timedelta(days=10),
                    },
                ],
                "NextToken": "page-2",
            },
            {
                "NatGateways": [
                    {
                        "NatGatewayId": "nat-new",
                        "State": "available",
                        "VpcId": "vpc-1",
                        "SubnetId": "subnet-3",
                        "CreateTime": now - timedelta(hours=2),
                    },
                    {
                        "NatGatewayId": "nat-deleting",
                        "State": "deleting",
                    },
                ]
            },
        ]

        def cw_stats(**kwargs):
            nat_id = kwargs["Dimensions"][0]["Value"]
            if nat_id == "nat-idle":
                return {"Datapoints": [{"Sum": 0.0}]}
            if nat_id == "nat-active":
                return {"Datapoints": [{"Sum": 1024.0}]}
            return {"Datapoints": []}

        mock_cw.get_metric_statistics.side_effect = cw_stats
        mock_engine.client = MagicMock(
            side_effect=lambda svc: mock_ec2 if svc == "ec2" else mock_cw
        )

        findings = mock_engine.scan_nat_gateways()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "nat-idle"
        assert findings[0]["resource_type"] == "nat_gateway"
        assert findings[0]["issue"] == "Idle NAT Gateway"
        assert findings[0]["estimated_monthly_savings"] == 32.40

    def test_scan_elastic_ips(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_ec2.describe_addresses.return_value = {
            "Addresses": [
                {"AllocationId": "eipalloc-attached", "AssociationId": "eipassoc-1", "PublicIp": "1.2.3.4"},
                {"AllocationId": "eipalloc-idle", "PublicIp": "5.6.7.8", "Domain": "vpc"},
            ]
        }
        mock_engine.client = MagicMock(return_value=mock_ec2)

        findings = mock_engine.scan_elastic_ips()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "eipalloc-idle"
        assert findings[0]["resource_type"] == "elastic_ip"
        assert findings[0]["issue"] == "Unattached Elastic IP"
        assert findings[0]["estimated_monthly_savings"] == 3.65

    def test_scan_aged_snapshots(self, mock_engine):
        mock_ec2 = MagicMock()
        now = datetime.now(timezone.utc)
        mock_ec2.describe_snapshots.side_effect = [
            {
                "Snapshots": [
                    {
                        "SnapshotId": "snap-old",
                        "StartTime": now - timedelta(days=120),
                        "VolumeSize": 100,
                        "VolumeId": "vol-1",
                    }
                ],
                "NextToken": "p2",
            },
            {
                "Snapshots": [
                    {
                        "SnapshotId": "snap-recent",
                        "StartTime": now - timedelta(days=15),
                        "VolumeSize": 50,
                        "VolumeId": "vol-2",
                    }
                ]
            },
        ]
        mock_engine.client = MagicMock(return_value=mock_ec2)

        findings = mock_engine.scan_aged_snapshots(min_age_days=90)
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "snap-old"
        assert findings[0]["resource_type"] == "ebs_snapshot"
        assert findings[0]["actionable"] is False
        assert findings[0]["remediation_mode"] == "manual_review"
        assert findings[0]["estimated_monthly_cost"] == 5.0

    def test_scan_idle_load_balancers(self, mock_engine):
        mock_elbv2 = MagicMock()
        mock_cw = MagicMock()
        now = datetime.now(timezone.utc)

        mock_elbv2.describe_load_balancers.side_effect = [
            {
                "LoadBalancers": [
                    {
                        "LoadBalancerName": "idle-alb",
                        "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/idle-alb/1234",
                        "Type": "application",
                        "State": {"Code": "active"},
                        "CreatedTime": now - timedelta(days=20),
                        "DNSName": "idle-alb.elb.amazonaws.com",
                    },
                    {
                        "LoadBalancerName": "busy-nlb",
                        "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/busy-nlb/5678",
                        "Type": "network",
                        "State": {"Code": "active"},
                        "CreatedTime": now - timedelta(days=20),
                    },
                ],
                "NextMarker": "m2",
            },
            {
                "LoadBalancers": [
                    {
                        "LoadBalancerName": "brand-new-alb",
                        "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/brand-new-alb/9999",
                        "Type": "application",
                        "State": {"Code": "active"},
                        "CreatedTime": now - timedelta(hours=3),
                    }
                ]
            },
        ]

        def cw_stats(**kwargs):
            dim_val = kwargs["Dimensions"][0]["Value"]
            if "idle-alb" in dim_val:
                return {"Datapoints": [{"Sum": 0.0}]}
            if "busy-nlb" in dim_val:
                return {"Datapoints": [{"Sum": 420.0}]}
            return {"Datapoints": []}

        mock_cw.get_metric_statistics.side_effect = cw_stats
        mock_engine.client = MagicMock(
            side_effect=lambda svc: mock_elbv2 if svc == "elbv2" else mock_cw
        )

        findings = mock_engine.scan_idle_load_balancers()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "idle-alb"
        assert findings[0]["resource_type"] == "load_balancer"
        assert findings[0]["issue"] == "Idle Load Balancer"
        assert findings[0]["actionable"] is False

    def test_scan_cloudwatch_logs(self, mock_engine):
        mock_logs = MagicMock()
        mock_logs.describe_log_groups.side_effect = [
            {
                "logGroups": [
                    {"logGroupName": "/aws/lambda/no-retention", "storedBytes": 2 * (1024 ** 3)},
                    {"logGroupName": "/aws/lambda/has-retention", "retentionInDays": 14, "storedBytes": 1024 ** 3},
                ],
                "nextToken": "tok-2",
            },
            {
                "logGroups": [
                    {"logGroupName": "/aws/lambda/empty-group", "storedBytes": 0},
                ]
            },
        ]
        mock_engine.client = MagicMock(return_value=mock_logs)

        findings = mock_engine.scan_cloudwatch_logs()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "/aws/lambda/no-retention"
        assert findings[0]["resource_type"] == "cloudwatch_log_group"
        assert findings[0]["issue"] == "Unbounded Log Retention"
        assert findings[0]["actionable"] is True
        assert findings[0]["estimated_monthly_cost"] == 0.06

    def test_snapshot_volume_before_delete(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_ec2.create_snapshot.return_value = {"SnapshotId": "snap-pre-delete-01"}
        mock_engine.client = MagicMock(return_value=mock_ec2)

        snap_id = mock_engine.snapshot_volume_before_delete("vol-0abc123")
        assert snap_id == "snap-pre-delete-01"
        call_kwargs = mock_ec2.create_snapshot.call_args.kwargs
        assert call_kwargs["VolumeId"] == "vol-0abc123"
        tags = call_kwargs["TagSpecifications"][0]["Tags"]
        assert {"Key": "CreatedBy", "Value": "tuff"} in tags
        assert {"Key": "SourceVolumeId", "Value": "vol-0abc123"} in tags

        with pytest.raises(ValueError, match="must not be empty"):
            mock_engine.snapshot_volume_before_delete("")

    def test_generate_remediation_artifacts_across_types(self):
        ec2_scale = generate_remediation_artifacts({
            "resource_id": "i-1",
            "resource_type": "EC2",
            "issue": "Scaling Candidate",
            "region": "us-west-2",
            "metrics": {"current_instance_type": "t3.large", "suggested_type": "t3.medium"},
        })
        assert "modify-instance-attribute" in ec2_scale["cli_command"]
        assert "t3.medium" in ec2_scale["terraform_diff"]
        assert ec2_scale["reversible"] is True

        ebs = generate_remediation_artifacts({
            "resource_id": "vol-1",
            "resource_type": "EBS_Volume",
            "issue": "Unattached Volume",
            "region": "us-east-1",
        })
        assert "create-snapshot" in ebs["cli_command"]
        assert "delete-volume" in ebs["cli_command"]
        assert ebs["reversible"] is False

        nat = generate_remediation_artifacts({
            "resource_id": "nat-1",
            "resource_type": "nat_gateway",
            "issue": "Idle NAT Gateway",
            "region": "us-east-1",
        })
        assert "delete-nat-gateway" in nat["cli_command"]

        eip = generate_remediation_artifacts({
            "resource_id": "eipalloc-1",
            "resource_type": "elastic_ip",
            "issue": "Unattached Elastic IP",
            "region": "us-east-1",
        })
        assert "release-address --allocation-id eipalloc-1" in eip["cli_command"]

        logs = generate_remediation_artifacts({
            "resource_id": "/aws/lambda/fn",
            "resource_type": "cloudwatch_log_group",
            "issue": "Unbounded Log Retention",
            "region": "us-east-1",
        })
        assert "put-retention-policy" in logs["cli_command"]
        assert "retention_in_days = 30" in logs["terraform_diff"]

        vpc_blocked = generate_remediation_artifacts({
            "resource_id": "vpc-def",
            "resource_type": "VPC",
            "issue": "Unused VPC",
            "region": "us-east-1",
            "metrics": {"is_default": True},
        })
        assert "describe-network-interfaces" in vpc_blocked["cli_command"]

    def test_generate_least_privilege_policy_from_cloudtrail_with_access_analyzer(self, mock_engine):
        mock_ct = MagicMock()
        mock_ct.lookup_events.return_value = {
            "Events": [
                {
                    "EventSource": "ec2.amazonaws.com",
                    "EventName": "DescribeInstances",
                    "CloudTrailEvent": json.dumps({
                        "eventSource": "ec2.amazonaws.com",
                        "eventName": "DescribeInstances",
                    }),
                },
                {
                    "EventSource": "s3.amazonaws.com",
                    "EventName": "ListBuckets",
                    "CloudTrailEvent": "not-json",
                },
            ]
        }
        mock_aa = MagicMock()
        mock_aa.validate_policy.return_value = {"findings": []}

        mock_engine.client = MagicMock(
            side_effect=lambda svc: mock_ct if svc == "cloudtrail" else mock_aa
        )

        result = mock_engine.generate_least_privilege_policy_from_cloudtrail(
            principal_name="deploy-bot", lookback_days=14
        )

        assert result["principal"] == "deploy-bot"
        assert result["events_analyzed"] == 2
        assert result["actions_count"] == 2
        assert result["validation_status"] == "VALID"
        assert result["policy"]["Statement"][0]["Action"] == [
            "ec2:DescribeInstances",
            "s3:ListBuckets",
        ]
        mock_aa.validate_policy.assert_called_once()

    def test_generate_least_privilege_policy_access_analyzer_fallback(self, mock_engine):
        mock_ct = MagicMock()
        mock_ct.lookup_events.return_value = {
            "Events": [
                {
                    "EventSource": "rds.amazonaws.com",
                    "EventName": "DescribeDBInstances",
                }
            ]
        }
        mock_aa = MagicMock()
        mock_aa.validate_policy.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "Denied"}},
            "ValidatePolicy",
        )

        mock_engine.client = MagicMock(
            side_effect=lambda svc: mock_ct if svc == "cloudtrail" else mock_aa
        )

        result = mock_engine.generate_least_privilege_policy_from_cloudtrail("audit-role")
        assert result["validation_status"] == "UNAVAILABLE"
        assert result["actions_count"] == 1
        assert result["policy"]["Statement"][0]["Action"] == ["rds:DescribeDBInstances"]


class TestSecurityGroupAndAIEndpointScanners:
    """Test security group exposure scanning/remediation, AI endpoint scanning, and artifacts."""

    @pytest.fixture
    def mock_engine(self):
        with patch("aws_engine.boto3.Session"):
            return AWSEngine(region="us-east-1")

    def test_scan_open_security_groups_flags_ssh_rdp_all_traffic_and_ignores_restricted(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_ec2.describe_security_groups.side_effect = [
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-ssh-open",
                        "GroupName": "bastion-ssh",
                        "VpcId": "vpc-111",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ],
                    },
                    {
                        "GroupId": "sg-rdp-ipv6",
                        "GroupName": "win-rdp",
                        "VpcId": "vpc-111",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 3389,
                                "ToPort": 3389,
                                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                            }
                        ],
                    },
                    {
                        "GroupId": "sg-restricted-internal",
                        "GroupName": "internal-only",
                        "VpcId": "vpc-111",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                            },
                            {
                                "IpProtocol": "-1",
                                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                            },
                        ],
                    },
                ],
                "NextToken": "page-2",
            },
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-all-traffic",
                        "GroupName": "wide-open",
                        "VpcId": "vpc-222",
                        "IpPermissions": [
                            {
                                "IpProtocol": "-1",
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ],
                    },
                    {
                        "GroupId": "sg-https-public",
                        "GroupName": "web-public",
                        "VpcId": "vpc-222",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 443,
                                "ToPort": 443,
                                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            }
                        ],
                    },
                ]
            },
        ]
        mock_engine.client = MagicMock(return_value=mock_ec2)

        findings = mock_engine.scan_open_security_groups()
        assert len(findings) == 3

        by_id = {f["resource_id"]: f for f in findings}
        assert "sg-restricted-internal" not in by_id
        assert "sg-https-public" not in by_id

        ssh_finding = by_id["sg-ssh-open"]
        assert ssh_finding["resource_type"] == "security_group"
        assert ssh_finding["issue"] == "Open Security Group Ingress"
        assert ssh_finding["severity"] == "high"
        assert ssh_finding["actionable"] is True
        assert ssh_finding["remediation_mode"] == "revoke_sg_ingress"
        assert ssh_finding["metrics"]["primary_protocol"] == "tcp"
        assert ssh_finding["metrics"]["primary_port"] == 22
        assert ssh_finding["metrics"]["primary_cidr"] == "0.0.0.0/0"

        rdp_finding = by_id["sg-rdp-ipv6"]
        assert rdp_finding["severity"] == "high"
        assert rdp_finding["metrics"]["primary_port"] == 3389
        assert rdp_finding["metrics"]["primary_cidr"] == "::/0"

        all_finding = by_id["sg-all-traffic"]
        assert all_finding["severity"] == "critical"
        assert all_finding["metrics"]["primary_protocol"] == "-1"
        assert all_finding["metrics"]["primary_cidr"] == "0.0.0.0/0"

    def test_revoke_security_group_ingress_explicit_and_autodiscovery_and_errors(self, mock_engine):
        mock_ec2 = MagicMock()
        mock_engine.client = MagicMock(return_value=mock_ec2)

        # 1. Explicit IPv4 rule revocation
        msg_v4 = mock_engine.revoke_security_group_ingress(
            "sg-111", protocol="tcp", port=22, cidr="0.0.0.0/0"
        )
        assert "sg-111" in msg_v4
        assert "port 22" in msg_v4
        mock_ec2.revoke_security_group_ingress.assert_called_once_with(
            GroupId="sg-111",
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
            ],
        )

        # 2. Explicit IPv6 rule revocation
        mock_ec2.reset_mock()
        msg_v6 = mock_engine.revoke_security_group_ingress(
            "sg-222", protocol="tcp", port=3389, cidr="::/0"
        )
        assert "sg-222" in msg_v6
        mock_ec2.revoke_security_group_ingress.assert_called_once_with(
            GroupId="sg-222",
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
            ],
        )

        # 3. Auto-discovery revocation of exposed rules
        mock_ec2.reset_mock()
        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-auto",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.0.0.0/8"}],
                        },
                        {
                            "IpProtocol": "-1",
                            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                        },
                    ],
                }
            ]
        }
        msg_auto = mock_engine.revoke_security_group_ingress("sg-auto")
        assert "Revoked 2 exposed public ingress rule(s)" in msg_auto
        mock_ec2.describe_security_groups.assert_called_once_with(GroupIds=["sg-auto"])
        mock_ec2.revoke_security_group_ingress.assert_called_once_with(
            GroupId="sg-auto",
            IpPermissions=[
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]},
            ],
        )

        # 4. RuntimeError when no exposed rules exist
        mock_ec2.reset_mock()
        mock_ec2.describe_security_groups.return_value = {
            "SecurityGroups": [
                {
                    "GroupId": "sg-safe",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                        }
                    ],
                }
            ]
        }
        with pytest.raises(RuntimeError, match="No exposed public SSH/RDP/all-traffic ingress rules"):
            mock_engine.revoke_security_group_ingress("sg-safe")
        mock_ec2.revoke_security_group_ingress.assert_not_called()

        # 5. Empty group_id raises ValueError
        with pytest.raises(ValueError, match="group_id must not be empty"):
            mock_engine.revoke_security_group_ingress("")

    def test_scan_idle_ai_endpoints_sagemaker_and_bedrock(self, mock_engine):
        mock_sm = MagicMock()
        mock_cw = MagicMock()
        mock_bedrock = MagicMock()
        now = datetime.now(timezone.utc)

        mock_sm.list_endpoints.return_value = {
            "Endpoints": [
                {"EndpointName": "idle-gpu-ep", "CreationTime": now - timedelta(days=5)},
                {"EndpointName": "idle-cpu-ep", "CreationTime": now - timedelta(days=5)},
                {"EndpointName": "active-ep", "CreationTime": now - timedelta(days=5)},
                {"EndpointName": "brand-new-ep", "CreationTime": now - timedelta(hours=2)},
            ]
        }

        def sm_describe(EndpointName):
            if EndpointName == "idle-gpu-ep":
                return {
                    "EndpointArn": "arn:aws:sagemaker:us-east-1:123456789012:endpoint/idle-gpu-ep",
                    "CreationTime": now - timedelta(days=5),
                    "ProductionVariants": [
                        {"InstanceType": "ml.g5.xlarge", "CurrentInstanceCount": 1}
                    ],
                }
            if EndpointName == "idle-cpu-ep":
                return {
                    "EndpointArn": "arn:aws:sagemaker:us-east-1:123456789012:endpoint/idle-cpu-ep",
                    "CreationTime": now - timedelta(days=5),
                    "ProductionVariants": [
                        {"InstanceType": "ml.m5.large", "CurrentInstanceCount": 2}
                    ],
                }
            if EndpointName == "active-ep":
                return {
                    "CreationTime": now - timedelta(days=5),
                    "ProductionVariants": [
                        {"InstanceType": "ml.m5.large", "CurrentInstanceCount": 1}
                    ],
                }
            return {"CreationTime": now - timedelta(hours=2), "ProductionVariants": []}

        mock_sm.describe_endpoint.side_effect = sm_describe

        def cw_stats(**kwargs):
            ep_name = kwargs["Dimensions"][0]["Value"]
            if ep_name == "active-ep":
                return {"Datapoints": [{"Sum": 42.0}]}
            return {"Datapoints": [{"Sum": 0.0}]}

        mock_cw.get_metric_statistics.side_effect = cw_stats

        mock_bedrock.list_provisioned_model_throughputs.return_value = {
            "provisionedModelSummaries": [
                {
                    "provisionedModelName": "claude-prov-1",
                    "provisionedModelArn": "arn:aws:bedrock:us-east-1:123456789012:provisioned-model/abc123",
                    "modelArn": "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-v2",
                    "modelUnits": 2,
                    "commitmentDuration": "OneMonth",
                    "status": "InService",
                },
                {
                    "provisionedModelName": "failed-prov",
                    "status": "Failed",
                },
            ]
        }

        def client_side_effect(svc):
            if svc == "sagemaker":
                return mock_sm
            if svc == "cloudwatch":
                return mock_cw
            if svc == "bedrock":
                return mock_bedrock
            return MagicMock()

        mock_engine.client = MagicMock(side_effect=client_side_effect)

        findings = mock_engine.scan_idle_ai_endpoints()
        assert len(findings) == 3

        by_id = {f["resource_id"]: f for f in findings}
        assert "active-ep" not in by_id
        assert "brand-new-ep" not in by_id
        assert "failed-prov" not in by_id

        gpu_ep = by_id["idle-gpu-ep"]
        assert gpu_ep["resource_type"] == "sagemaker_endpoint"
        assert gpu_ep["issue"] == "Idle AI Endpoint"
        assert gpu_ep["estimated_monthly_cost"] == 730.0
        assert gpu_ep["actionable"] is False

        cpu_ep = by_id["idle-cpu-ep"]
        assert cpu_ep["resource_type"] == "sagemaker_endpoint"
        # 2 instances * $90.0 CPU estimate = $180.0
        assert cpu_ep["estimated_monthly_cost"] == 180.0

        bedrock_f = by_id["claude-prov-1"]
        assert bedrock_f["resource_type"] == "bedrock_provisioned_model"
        assert bedrock_f["issue"] == "Idle AI Endpoint"
        assert bedrock_f["estimated_monthly_cost"] == 500.0
        assert bedrock_f["metrics"]["model_units"] == 2
        assert bedrock_f["actionable"] is False

    def test_scan_idle_ai_endpoints_bedrock_client_error_graceful_fallback(self, mock_engine):
        mock_sm = MagicMock()
        mock_cw = MagicMock()
        mock_bedrock = MagicMock()
        now = datetime.now(timezone.utc)

        mock_sm.list_endpoints.return_value = {
            "Endpoints": [{"EndpointName": "idle-ep", "CreationTime": now - timedelta(days=3)}]
        }
        mock_sm.describe_endpoint.return_value = {
            "CreationTime": now - timedelta(days=3),
            "ProductionVariants": [{"InstanceType": "ml.g4dn.xlarge", "CurrentInstanceCount": 1}],
        }
        mock_cw.get_metric_statistics.return_value = {"Datapoints": []}
        mock_bedrock.list_provisioned_model_throughputs.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "Bedrock not available"}},
            "ListProvisionedModelThroughputs",
        )

        def client_side_effect(svc):
            if svc == "sagemaker":
                return mock_sm
            if svc == "cloudwatch":
                return mock_cw
            if svc == "bedrock":
                return mock_bedrock
            return MagicMock()

        mock_engine.client = MagicMock(side_effect=client_side_effect)

        findings = mock_engine.scan_idle_ai_endpoints()
        assert len(findings) == 1
        assert findings[0]["resource_id"] == "idle-ep"
        assert findings[0]["estimated_monthly_cost"] == 730.0

    def test_generate_remediation_artifacts_for_sg_sagemaker_and_bedrock(self):
        sg_ipv4 = generate_remediation_artifacts({
            "resource_id": "sg-0abc123",
            "resource_type": "security_group",
            "issue": "Open Security Group Ingress",
            "region": "us-west-2",
            "metrics": {
                "primary_protocol": "tcp",
                "primary_port": 22,
                "primary_cidr": "0.0.0.0/0",
            },
        })
        assert "aws ec2 revoke-security-group-ingress --group-id sg-0abc123" in sg_ipv4["cli_command"]
        assert "--protocol tcp --port 22 --cidr 0.0.0.0/0" in sg_ipv4["cli_command"]
        assert 'resource "aws_security_group"' in sg_ipv4["terraform_diff"]
        assert sg_ipv4["reversible"] is True

        sg_ipv6 = generate_remediation_artifacts({
            "resource_id": "sg-0ipv6",
            "resource_type": "security_group",
            "issue": "Open Security Group Ingress",
            "region": "us-east-1",
            "metrics": {
                "primary_protocol": "tcp",
                "primary_port": 3389,
                "primary_cidr": "::/0",
            },
        })
        assert "--ip-permissions" in sg_ipv6["cli_command"]
        assert "::/0" in sg_ipv6["cli_command"]
        assert "ipv6_cidr_blocks" in sg_ipv6["terraform_diff"]

        sg_all = generate_remediation_artifacts({
            "resource_id": "sg-0all",
            "resource_type": "security_group",
            "issue": "Open Security Group Ingress",
            "region": "eu-west-1",
            "metrics": {
                "primary_protocol": "-1",
                "primary_port": None,
                "primary_cidr": "0.0.0.0/0",
            },
        })
        assert "--protocol -1 --cidr 0.0.0.0/0" in sg_all["cli_command"]

        sm = generate_remediation_artifacts({
            "resource_id": "llm-endpoint-1",
            "resource_type": "sagemaker_endpoint",
            "issue": "Idle AI Endpoint",
            "region": "us-east-1",
        })
        assert "aws sagemaker delete-endpoint --endpoint-name llm-endpoint-1" in sm["cli_command"]
        assert 'resource "aws_sagemaker_endpoint"' in sm["terraform_diff"]
        assert sm["reversible"] is False

        bedrock = generate_remediation_artifacts({
            "resource_id": "prov-claude",
            "resource_type": "bedrock_provisioned_model",
            "issue": "Idle AI Endpoint",
            "region": "us-east-1",
            "metrics": {
                "provisioned_model_arn": "arn:aws:bedrock:us-east-1:123456789012:provisioned-model/xyz"
            },
        })
        assert "aws bedrock delete-provisioned-model-throughput" in bedrock["cli_command"]
        assert "arn:aws:bedrock:us-east-1:123456789012:provisioned-model/xyz" in bedrock["cli_command"]
        assert 'resource "aws_bedrock_provisioned_model_throughput"' in bedrock["terraform_diff"]
        assert bedrock["reversible"] is False


