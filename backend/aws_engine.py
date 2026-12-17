import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger(__name__)

# CloudWatch window used for every utilisation judgement. Two weeks is long
# enough to survive a quiet weekend without flagging healthy resources.
LOOKBACK_DAYS = 14

# Thresholds that decide whether a resource is wasteful.
IDLE_CPU_PERCENT = 5.0
IDLE_NETWORK_BYTES_PER_SEC = 1000
RIGHTSIZE_CPU_PERCENT = 10.0
MIN_VOLUME_AGE_DAYS = 7
# Fresh instances often have no CloudWatch datapoints yet; skip those briefly
# so we do not flag brand-new hosts. After this grace period, missing metrics
# still surface as a finding so running EC2 is not silently invisible.
MIN_INSTANCE_METRICS_AGE_HOURS = 24
# Stopped instances still bill for attached EBS; ignore very recent stops.
MIN_STOPPED_AGE_DAYS = 1

# On-demand USD/hour for the instance families Tuff commonly encounters
# (us-east-1 list prices). These are estimates used for ranking and for the
# savings figures shown in the UI; they are not billing-accurate and do not
# account for Savings Plans, Reserved Instances or regional variation.
_EC2_HOURLY_USD = {
    "t3.nano": 0.0052, "t3.micro": 0.0104, "t3.small": 0.0208, "t3.medium": 0.0416,
    "t3.large": 0.0832, "t3.xlarge": 0.1664, "t3.2xlarge": 0.3328,
    "t2.nano": 0.0058, "t2.micro": 0.0116, "t2.small": 0.023, "t2.medium": 0.0464,
    "t2.large": 0.0928, "t2.xlarge": 0.1856,
    "m5.large": 0.096, "m5.xlarge": 0.192, "m5.2xlarge": 0.384, "m5.4xlarge": 0.768,
    "c5.large": 0.085, "c5.xlarge": 0.17, "c5.2xlarge": 0.34, "c5.4xlarge": 0.68,
    "r5.large": 0.126, "r5.xlarge": 0.252, "r5.2xlarge": 0.504,
}
_DEFAULT_EC2_HOURLY_USD = 0.10

_RDS_HOURLY_USD = {
    "db.t3.micro": 0.017, "db.t3.small": 0.034, "db.t3.medium": 0.068,
    "db.t3.large": 0.136, "db.m5.large": 0.171, "db.m5.xlarge": 0.342,
    "db.r5.large": 0.24, "db.r5.xlarge": 0.48,
}
_DEFAULT_RDS_HOURLY_USD = 0.05

_EBS_MONTHLY_USD_PER_GB = {"gp3": 0.08, "gp2": 0.10, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015}
_DEFAULT_EBS_MONTHLY_USD_PER_GB = 0.08

_HOURS_PER_MONTH = 730

# Bounded timeouts and retries keep a single unreachable region from
# hanging the whole scan request.
_BOTO_CONFIG = Config(
    connect_timeout=10,
    read_timeout=30,
    retries={"max_attempts": 3, "mode": "standard"},
)


def _monthly_ec2_cost(instance_type: str) -> float:
    return round(_EC2_HOURLY_USD.get(instance_type, _DEFAULT_EC2_HOURLY_USD) * _HOURS_PER_MONTH, 2)


def _monthly_rds_cost(instance_class: str) -> float:
    return round(_RDS_HOURLY_USD.get(instance_class, _DEFAULT_RDS_HOURLY_USD) * _HOURS_PER_MONTH, 2)


def _monthly_ebs_cost(size_gb: int, volume_type: str) -> float:
    rate = _EBS_MONTHLY_USD_PER_GB.get(volume_type, _DEFAULT_EBS_MONTHLY_USD_PER_GB)
    return round(size_gb * rate, 2)


def _monthly_sagemaker_cost(instance_type: str) -> float:
    """Return estimated monthly USD for a SageMaker endpoint instance type."""
    itype = (instance_type or "").lower()
    family = itype.removeprefix("ml.").split(".", 1)[0]
    if any(family.startswith(prefix) for prefix in ("g4", "g5", "p3", "p4", "inf")):
        return 730.0
    return 90.0


def suggest_smaller_type(instance_type: str) -> str:
    """Pick the next size down within the same family.

    Returning a same-family type matters because ``modify-instance-attribute``
    fails when the target type is incompatible with the instance's
    virtualisation or network settings.
    """
    ladder = ["nano", "micro", "small", "medium", "large", "xlarge", "2xlarge", "4xlarge", "8xlarge"]
    if "." not in instance_type:
        return "t3.micro"
    family, size = instance_type.split(".", 1)
    if size not in ladder:
        return "t3.micro"
    index = ladder.index(size)
    if index == 0:
        return instance_type
    return f"{family}.{ladder[index - 1]}"


def generate_remediation_artifacts(finding: dict) -> dict:
    """Generate deterministic AWS CLI and Terraform remediation artifacts for a finding.

    Supports both ``AWSEngine`` scanner dicts (``resource_id``, ``resource_type``,
    ``issue``) and normalized API finding dicts (``id``, ``type``, ``region``,
    ``metrics``).
    """
    resource_id = str(finding.get("resource_id") or finding.get("id") or "<resource-id>")
    raw_type = str(finding.get("resource_type") or finding.get("type") or "").strip()
    rtype = raw_type.lower()
    issue = str(finding.get("issue") or "").strip()
    issue_lower = issue.lower()
    region = str(finding.get("region") or "us-east-1")
    metrics = finding.get("metrics") or {}
    remediation_mode = str(
        finding.get("remediation_mode") or metrics.get("remediation_mode") or ""
    ).lower()
    tf_name = re.sub(r"[^a-zA-Z0-9_]", "_", resource_id).strip("_") or "target"

    if rtype == "ec2":
        if "scaling" in issue_lower or metrics.get("suggested_type"):
            current_type = (
                metrics.get("current_instance_type")
                or metrics.get("instance_type")
                or "<current_type>"
            )
            suggested_type = metrics.get("suggested_type") or "<smaller_type>"
            return {
                "cli_command": (
                    f"aws ec2 stop-instances --instance-ids {resource_id} --region {region} && "
                    f"aws ec2 modify-instance-attribute --instance-id {resource_id} "
                    f"--instance-type '{{\"Value\": \"{suggested_type}\"}}' --region {region} && "
                    f"aws ec2 start-instances --instance-ids {resource_id} --region {region}"
                ),
                "terraform_diff": (
                    f'resource "aws_instance" "{tf_name}" {{\n'
                    f'-  instance_type = "{current_type}"\n'
                    f'+  instance_type = "{suggested_type}"\n'
                    f"}}"
                ),
                "reversible": True,
                "summary": f"Rightsize EC2 instance {resource_id} from {current_type} to {suggested_type} in {region}.",
            }
        if "stopped" in issue_lower:
            return {
                "cli_command": f"aws ec2 terminate-instances --instance-ids {resource_id} --region {region}",
                "terraform_diff": (
                    f'- resource "aws_instance" "{tf_name}" {{\n'
                    f'-   id = "{resource_id}"\n'
                    f"- }}"
                ),
                "reversible": False,
                "summary": f"Terminate stopped EC2 instance {resource_id} in {region} to stop attached EBS charges.",
            }
        return {
            "cli_command": f"aws ec2 stop-instances --instance-ids {resource_id} --region {region}",
            "terraform_diff": (
                f'# Stop idle EC2 instance or decommission resource in Terraform\n'
                f'resource "aws_instance" "{tf_name}" {{\n'
                f'  # id = "{resource_id}"\n'
                f"+ # Operational action: stop instance before decommissioning\n"
                f"}}"
            ),
            "reversible": True,
            "summary": f"Stop idle EC2 instance {resource_id} in {region}.",
        }

    if rtype in ("ebs_volume", "ebs", "volume"):
        return {
            "cli_command": (
                f"aws ec2 create-snapshot --volume-id {resource_id} "
                f"--description 'tuff-pre-delete-{resource_id}' --region {region} && "
                f"aws ec2 delete-volume --volume-id {resource_id} --region {region}"
            ),
            "terraform_diff": (
                f'- resource "aws_ebs_volume" "{tf_name}" {{\n'
                f'-   id = "{resource_id}"\n'
                f"- }}"
            ),
            "reversible": False,
            "summary": f"Create a safety snapshot and delete unattached EBS volume {resource_id} in {region}.",
        }

    if rtype in ("s3_bucket", "s3"):
        return {
            "cli_command": (
                f"aws s3api put-public-access-block --bucket {resource_id} "
                "--public-access-block-configuration "
                "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
            ),
            "terraform_diff": (
                f'resource "aws_s3_bucket_public_access_block" "{tf_name}" {{\n'
                f'  bucket = "{resource_id}"\n'
                f"+ block_public_acls       = true\n"
                f"+ block_public_policy     = true\n"
                f"+ ignore_public_acls      = true\n"
                f"+ restrict_public_buckets = true\n"
                f"}}"
            ),
            "reversible": True,
            "summary": f"Enable all S3 Public Access Block controls on bucket {resource_id}.",
        }

    if rtype == "rds":
        return {
            "cli_command": f"aws rds stop-db-instance --db-instance-identifier {resource_id} --region {region}",
            "terraform_diff": (
                f"# Operational stop recommended first; remove resource if permanently retired\n"
                f'- resource "aws_db_instance" "{tf_name}" {{\n'
                f'-   identifier = "{resource_id}"\n'
                f"- }}"
            ),
            "reversible": True,
            "summary": f"Stop idle RDS database instance {resource_id} in {region}.",
        }

    if rtype == "vpc":
        is_default = bool(metrics.get("is_default"))
        if is_default or remediation_mode in ("informational", "blocked"):
            return {
                "cli_command": (
                    f"# Informational/blocked VPC ({resource_id}): inspect remaining dependencies first\n"
                    f"aws ec2 describe-network-interfaces --filters Name=vpc-id,Values={resource_id} --region {region}"
                ),
                "terraform_diff": f"# No automated Terraform diff: VPC {resource_id} is default or has blocking dependencies.",
                "reversible": True,
                "summary": f"Inspect VPC {resource_id} in {region}; automated deletion is blocked or skipped for default VPCs.",
            }
        return {
            "cli_command": f"aws ec2 delete-vpc --vpc-id {resource_id} --region {region}",
            "terraform_diff": (
                f'- resource "aws_vpc" "{tf_name}" {{\n'
                f'-   id = "{resource_id}"\n'
                f"- }}"
            ),
            "reversible": False,
            "summary": f"Delete unused custom VPC {resource_id} in {region}.",
        }

    if rtype in ("nat_gateway", "nat"):
        return {
            "cli_command": f"aws ec2 delete-nat-gateway --nat-gateway-id {resource_id} --region {region}",
            "terraform_diff": (
                f'- resource "aws_nat_gateway" "{tf_name}" {{\n'
                f'-   id = "{resource_id}"\n'
                f"- }}"
            ),
            "reversible": False,
            "summary": f"Delete idle NAT Gateway {resource_id} in {region}.",
        }

    if rtype in ("elastic_ip", "eip"):
        alloc_id = str(metrics.get("allocation_id") or resource_id)
        return {
            "cli_command": f"aws ec2 release-address --allocation-id {alloc_id} --region {region}",
            "terraform_diff": (
                f'- resource "aws_eip" "{tf_name}" {{\n'
                f'-   id = "{alloc_id}"\n'
                f"- }}"
            ),
            "reversible": False,
            "summary": f"Release unattached Elastic IP {alloc_id} in {region}.",
        }

    if rtype in ("ebs_snapshot", "snapshot"):
        return {
            "cli_command": (
                f"# Manual review recommended before deleting aged snapshot:\n"
                f"# aws ec2 delete-snapshot --snapshot-id {resource_id} --region {region}"
            ),
            "terraform_diff": (
                f"# Manual review required before removing aged snapshot {resource_id}\n"
                f'- resource "aws_ebs_snapshot" "{tf_name}" {{\n'
                f'-   id = "{resource_id}"\n'
                f"- }}"
            ),
            "reversible": False,
            "summary": f"Review retention requirements before deleting aged EBS snapshot {resource_id} in {region}.",
        }

    if rtype in ("load_balancer", "alb", "nlb", "elbv2"):
        lb_arn = str(metrics.get("load_balancer_arn") or resource_id)
        return {
            "cli_command": (
                f"# Manual review recommended before deleting idle load balancer:\n"
                f"# aws elbv2 delete-load-balancer --load-balancer-arn {lb_arn} --region {region}"
            ),
            "terraform_diff": (
                f"# Manual review required before removing idle load balancer {resource_id}\n"
                f'- resource "aws_lb" "{tf_name}" {{\n'
                f'-   name = "{resource_id}"\n'
                f"- }}"
            ),
            "reversible": False,
            "summary": f"Verify DNS/listeners before deleting idle load balancer {resource_id} in {region}.",
        }

    if rtype in ("cloudwatch_log_group", "log_group", "logs"):
        return {
            "cli_command": (
                f"aws logs put-retention-policy --log-group-name '{resource_id}' "
                f"--retention-in-days 30 --region {region}"
            ),
            "terraform_diff": (
                f'resource "aws_cloudwatch_log_group" "{tf_name}" {{\n'
                f'  name              = "{resource_id}"\n'
                f"+ retention_in_days = 30\n"
                f"}}"
            ),
            "reversible": True,
            "summary": f"Set 30-day retention policy on CloudWatch log group {resource_id} in {region}.",
        }

    if rtype in ("security_group", "sg"):
        exposed_rules = metrics.get("exposed_rules") or []
        first_rule = exposed_rules[0] if exposed_rules and isinstance(exposed_rules[0], dict) else {}
        protocol = str(metrics.get("primary_protocol") or first_rule.get("protocol") or "tcp")
        port = metrics.get("primary_port")
        if port is None:
            port = first_rule.get("from_port")
        if port is None and protocol != "-1":
            port = 22
        first_cidrs = first_rule.get("cidrs") or []
        cidr = str(metrics.get("primary_cidr") or (first_cidrs[0] if first_cidrs else "0.0.0.0/0"))

        if ":" in cidr:
            perm_entry: dict = {"IpProtocol": protocol, "Ipv6Ranges": [{"CidrIpv6": cidr}]}
            if protocol != "-1" and port is not None:
                perm_entry["FromPort"] = int(port)
                perm_entry["ToPort"] = int(port)
            cli_cmd = (
                f"aws ec2 revoke-security-group-ingress --group-id {resource_id} "
                f"--ip-permissions '{json.dumps([perm_entry])}' --region {region}"
            )
            cidr_attr = "ipv6_cidr_blocks"
        elif protocol == "-1" or port is None:
            cli_cmd = (
                f"aws ec2 revoke-security-group-ingress --group-id {resource_id} "
                f"--protocol {protocol} --cidr {cidr} --region {region}"
            )
            cidr_attr = "cidr_blocks"
        else:
            cli_cmd = (
                f"aws ec2 revoke-security-group-ingress --group-id {resource_id} "
                f"--protocol {protocol} --port {int(port)} --cidr {cidr} --region {region}"
            )
            cidr_attr = "cidr_blocks"

        port_lines = (
            f"-   from_port   = {int(port)}\n-   to_port     = {int(port)}\n"
            if protocol != "-1" and port is not None
            else "-   from_port   = 0\n-   to_port     = 0\n"
        )
        port_label = str(int(port)) if protocol != "-1" and port is not None else "all"
        return {
            "cli_command": cli_cmd,
            "terraform_diff": (
                f'resource "aws_security_group" "{tf_name}" {{\n'
                f'  # id = "{resource_id}"\n'
                f"- ingress {{\n"
                f"{port_lines}"
                f'-   protocol    = "{protocol}"\n'
                f'-   {cidr_attr} = ["{cidr}"]\n'
                f"- }}\n"
                f"+ # Restrict ingress to specific VPN or bastion CIDR blocks\n"
                f"}}"
            ),
            "reversible": True,
            "summary": f"Revoke public {cidr} ingress ({protocol}/{port_label}) on security group {resource_id} in {region}.",
        }

    if rtype in ("sagemaker_endpoint", "sagemaker"):
        return {
            "cli_command": (
                f"# Manual review recommended before deleting idle SageMaker endpoint:\n"
                f"# aws sagemaker delete-endpoint --endpoint-name {resource_id} --region {region}"
            ),
            "terraform_diff": (
                f"# Manual review required before removing idle SageMaker endpoint {resource_id}\n"
                f'- resource "aws_sagemaker_endpoint" "{tf_name}" {{\n'
                f'-   name = "{resource_id}"\n'
                f"- }}"
            ),
            "reversible": False,
            "summary": f"Review invocation traffic before deleting or scaling down SageMaker endpoint {resource_id} in {region}.",
        }

    if rtype in ("bedrock_provisioned_model", "bedrock"):
        model_id = str(metrics.get("provisioned_model_arn") or resource_id)
        return {
            "cli_command": (
                f"# Manual review recommended before deleting Bedrock provisioned throughput:\n"
                f"# aws bedrock delete-provisioned-model-throughput --provisioned-model-id {model_id} --region {region}"
            ),
            "terraform_diff": (
                f"# Manual review required before removing Bedrock provisioned throughput {resource_id}\n"
                f'- resource "aws_bedrock_provisioned_model_throughput" "{tf_name}" {{\n'
                f'-   provisioned_model_name = "{resource_id}"\n'
                f"- }}"
            ),
            "reversible": False,
            "summary": f"Review commitment status and utilization before deleting Bedrock provisioned throughput {resource_id} in {region}.",
        }

    return {
        "cli_command": f"# Manual remediation required for {raw_type or 'resource'} {resource_id} in {region}",
        "terraform_diff": f"# No automated Terraform diff available for {raw_type or 'resource'} {resource_id}",
        "reversible": True,
        "summary": f"Review {raw_type or 'resource'} {resource_id} in {region}.",
    }


class AWSEngine:
    def __init__(
        self,
        aws_access_key: Optional[str] = "",
        aws_secret_key: Optional[str] = "",
        region: str = "us-east-1",
        role_arn: str = "",
        external_id: str = "",
        session_name: str = "tuff-audit",
        *,
        region_name: Optional[str] = None,
    ):
        resolved_region = (region_name if region_name is not None else region) or "us-east-1"
        role_arn_clean = (role_arn or "").strip()
        external_id_clean = (external_id or "").strip()
        session_name_clean = (session_name or "").strip() or "tuff-audit"

        self._client_config = _BOTO_CONFIG
        self.region = resolved_region
        self.role_arn = role_arn_clean
        self.external_id = external_id_clean

        if role_arn_clean:
            sts_kwargs: dict = {"region_name": resolved_region, "config": _BOTO_CONFIG}
            if aws_access_key and aws_secret_key:
                sts_kwargs["aws_access_key_id"] = aws_access_key
                sts_kwargs["aws_secret_access_key"] = aws_secret_key
            sts_client = boto3.client("sts", **sts_kwargs)
            assume_kwargs: dict = {
                "RoleArn": role_arn_clean,
                "RoleSessionName": session_name_clean,
                "DurationSeconds": 900,
            }
            if external_id_clean:
                assume_kwargs["ExternalId"] = external_id_clean
            creds = sts_client.assume_role(**assume_kwargs)["Credentials"]
            self.session = boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=resolved_region,
            )
        else:
            session_kwargs: dict = {"region_name": resolved_region}
            if aws_access_key and aws_secret_key:
                session_kwargs["aws_access_key_id"] = aws_access_key
                session_kwargs["aws_secret_access_key"] = aws_secret_key
            self.session = boto3.Session(**session_kwargs)

    def client(self, service: str):
        return self.session.client(service, config=self._client_config)

    def _metric_averages(self, cw_client, namespace: str, metric_name: str, dimensions: list, statistic: str = "Average") -> list:
        stats = cw_client.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=dimensions,
            StartTime=datetime.now(timezone.utc) - timedelta(days=LOOKBACK_DAYS),
            EndTime=datetime.now(timezone.utc),
            Period=86400,
            Statistics=[statistic],
        )
        return [point[statistic] for point in stats.get("Datapoints", [])]

    def _instances_in_states(self, ec2_client, states: list) -> list:
        instances = []
        # Paginated: describe_instances truncates at 1000 reservations, so an
        # unpaginated call silently misses resources in larger accounts.
        for page in ec2_client.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "instance-state-name", "Values": states}]
        ):
            for reservation in page.get("Reservations", []):
                instances.extend(reservation.get("Instances", []))
        return instances

    def _running_instances(self, ec2_client) -> list:
        return self._instances_in_states(ec2_client, ["running"])

    def _attached_volume_monthly_cost(self, ec2_client, instances: list) -> dict:
        """Map instance_id -> estimated monthly EBS cost for attached volumes."""
        volume_ids = []
        volume_to_instances: dict = {}
        for instance in instances:
            iid = instance["InstanceId"]
            for mapping in instance.get("BlockDeviceMappings", []):
                volume_id = (mapping.get("Ebs") or {}).get("VolumeId")
                if not volume_id:
                    continue
                volume_ids.append(volume_id)
                volume_to_instances.setdefault(volume_id, set()).add(iid)

        costs = {instance["InstanceId"]: 0.0 for instance in instances}
        # describe_volumes accepts at most 200 ids per call.
        for i in range(0, len(volume_ids), 200):
            chunk = volume_ids[i : i + 200]
            try:
                for page in ec2_client.get_paginator("describe_volumes").paginate(VolumeIds=chunk):
                    for volume in page.get("Volumes", []):
                        monthly = _monthly_ebs_cost(volume["Size"], volume["VolumeType"])
                        for iid in volume_to_instances.get(volume["VolumeId"], ()):
                            costs[iid] = round(costs.get(iid, 0.0) + monthly, 2)
            except ClientError as e:
                logger.info("Could not price attached volumes in %s: %s", self.region, e)
                break
        return costs

    @staticmethod
    def _resource_age_hours(timestamp: Optional[datetime]) -> Optional[float]:
        if not timestamp:
            return None
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - timestamp).total_seconds() / 3600.0

    @staticmethod
    def _instance_age_hours(instance: dict) -> Optional[float]:
        return AWSEngine._resource_age_hours(instance.get("LaunchTime"))

    def scan_zombie_ec2(self) -> list:
        ec2_client = self.client('ec2')
        cw_client = self.client('cloudwatch')
        findings = []

        running = self._running_instances(ec2_client)
        if running:
            logger.info(
                "EC2 idle scan in %s: evaluating %s running instance(s)",
                self.region,
                len(running),
            )

        for instance in running:
            instance_id = instance['InstanceId']
            instance_type = instance['InstanceType']
            age_hours = self._instance_age_hours(instance)

            averages = self._metric_averages(
                cw_client, 'AWS/EC2', 'CPUUtilization', [{'Name': 'InstanceId', 'Value': instance_id}]
            )
            if not averages:
                # Brand-new hosts often have no datapoints yet — skip briefly.
                # After the grace window, still report them so a running EC2
                # cannot disappear entirely from the dashboard.
                if age_hours is not None and age_hours < MIN_INSTANCE_METRICS_AGE_HOURS:
                    logger.info(
                        "Skipping %s in %s: no CloudWatch CPU data yet (age=%.1fh)",
                        instance_id,
                        self.region,
                        age_hours,
                    )
                    continue

                findings.append({
                    "resource_type": "EC2",
                    "resource_id": instance_id,
                    "issue": "Unmonitored Instance",
                    "severity": "low",
                    "metrics": {
                        "instance_type": instance_type,
                        "state": "running",
                        "cpu_datapoints": 0,
                        "observation_days": LOOKBACK_DAYS,
                        "age_hours": round(age_hours, 1) if age_hours is not None else None,
                        "actionable": True,
                        "blocking_dependencies": [],
                    },
                    "region": self.region,
                    "estimated_monthly_cost": _monthly_ec2_cost(instance_type),
                    "recommendation": (
                        "This instance is running but CloudWatch has no CPU utilization "
                        "datapoints yet (or metrics are unavailable). Confirm the region, "
                        "IAM cloudwatch:GetMetricStatistics permission, and whether the "
                        "instance is still needed."
                    ),
                    "actionable": True,
                })
                continue

            net_in_avgs = self._metric_averages(
                cw_client, 'AWS/EC2', 'NetworkIn', [{'Name': 'InstanceId', 'Value': instance_id}]
            ) or [0]

            max_avg_cpu = max(averages)
            max_net_in = max(net_in_avgs)

            if max_avg_cpu < IDLE_CPU_PERCENT and max_net_in < IDLE_NETWORK_BYTES_PER_SEC:
                findings.append({
                    "resource_type": "EC2",
                    "resource_id": instance_id,
                    "issue": "Idle Instance",
                    "severity": "medium",
                    "metrics": {
                        "cpu_avg": round(sum(averages) / len(averages), 2),
                        "max_cpu_observed": round(max_avg_cpu, 2),
                        "network_in_bytes_sec": round(max_net_in, 2),
                        "instance_type": instance_type,
                        "observation_days": LOOKBACK_DAYS,
                        "actionable": True,
                        "blocking_dependencies": [],
                    },
                    "region": self.region,
                    "estimated_monthly_cost": _monthly_ec2_cost(instance_type),
                    "recommendation": "Consider stopping or downsizing this instance to save costs. Memory usage should also be verified if CloudWatch Agent is installed.",
                    "actionable": True,
                })
        return findings

    def scan_stopped_ec2(self) -> list:
        """Flag stopped instances that still accrue attached EBS charges."""
        ec2_client = self.client("ec2")
        findings = []
        stopped = self._instances_in_states(ec2_client, ["stopped"])
        if not stopped:
            return findings

        logger.info(
            "EC2 stopped scan in %s: evaluating %s stopped instance(s)",
            self.region,
            len(stopped),
        )
        ebs_costs = self._attached_volume_monthly_cost(ec2_client, stopped)

        for instance in stopped:
            instance_id = instance["InstanceId"]
            instance_type = instance["InstanceType"]
            age_hours = self._instance_age_hours(instance)
            # LaunchTime is creation time, not stop time; still useful to avoid
            # flagging instances that were just created and never started.
            if age_hours is not None and age_hours < (MIN_STOPPED_AGE_DAYS * 24):
                continue

            ebs_monthly = ebs_costs.get(instance_id, 0.0)
            findings.append({
                "resource_type": "EC2",
                "resource_id": instance_id,
                "issue": "Stopped Instance",
                "severity": "medium" if ebs_monthly > 0 else "low",
                "metrics": {
                    "instance_type": instance_type,
                    "state": "stopped",
                    "attached_ebs_monthly_usd": ebs_monthly,
                    "actionable": True,
                    "blocking_dependencies": [],
                },
                "region": self.region,
                # Compute is not billed while stopped; attached EBS still is.
                "estimated_monthly_cost": ebs_monthly,
                "recommendation": (
                    "This instance is stopped but attached EBS volumes still incur charges. "
                    "Snapshot and terminate it if the workload is retired, or start it if "
                    "it is still needed."
                ),
                "actionable": True,
            })
        return findings

    def scan_zombie_ebs(self) -> list:
        ec2_client = self.client('ec2')
        findings = []

        for page in ec2_client.get_paginator('describe_volumes').paginate(
            Filters=[{'Name': 'status', 'Values': ['available']}]
        ):
            for volume in page.get('Volumes', []):
                volume_id = volume['VolumeId']
                size_gb = volume['Size']
                volume_type = volume['VolumeType']
                create_time = volume.get('CreateTime')

                if create_time and (datetime.now(timezone.utc) - create_time).days < MIN_VOLUME_AGE_DAYS:
                    continue

                findings.append({
                    "resource_type": "EBS_Volume",
                    "resource_id": volume_id,
                    "issue": "Unattached Volume",
                    "severity": "high",
                    "metrics": {
                        "size_gb": size_gb,
                        "volume_type": volume_type,
                        "actionable": True,
                        "blocking_dependencies": [],
                    },
                    "region": self.region,
                    "estimated_monthly_cost": _monthly_ebs_cost(size_gb, volume_type),
                    "recommendation": "Snapshot data if needed, then delete this orphaned volume immediately.",
                    "actionable": True,
                })
        return findings

    def scan_public_s3(self) -> list:
        """Flag buckets with incomplete Public Access Block settings.

        S3 bucket listing is account-global (not tied to the engine's region).
        Call this once per analyze request — not from every regional scan —
        so a Mumbai-only scan still surfaces exposed buckets without
        duplicating findings on an all-regions run.
        """
        s3_client = self.client('s3')
        findings = []

        buckets_response = s3_client.list_buckets()
        for bucket in buckets_response.get('Buckets', []):
            bucket_name = bucket['Name']

            try:
                pab = s3_client.get_public_access_block(Bucket=bucket_name)
                config = pab.get('PublicAccessBlockConfiguration', {})

                is_exposed = not all([
                    config.get('BlockPublicAcls', False),
                    config.get('IgnorePublicAcls', False),
                    config.get('BlockPublicPolicy', False),
                    config.get('RestrictPublicBuckets', False)
                ])
            except ClientError as e:
                code = e.response.get('Error', {}).get('Code', '')
                if code == 'NoSuchPublicAccessBlockConfiguration':
                    is_exposed = True
                else:
                    # AccessDenied and friends are logged rather than silently
                    # dropped, so a too-narrow IAM policy is diagnosable.
                    logger.info("Skipping bucket %s: %s", bucket_name, code or e)
                    continue

            if is_exposed:
                bucket_region = "global"
                try:
                    loc = s3_client.get_bucket_location(Bucket=bucket_name)
                    # us-east-1 returns LocationConstraint null.
                    bucket_region = loc.get("LocationConstraint") or "us-east-1"
                except ClientError as e:
                    logger.info("Could not resolve region for bucket %s: %s", bucket_name, e)

                findings.append({
                    "resource_type": "S3_Bucket",
                    "resource_id": bucket_name,
                    "issue": "Public Access Block Disabled",
                    "severity": "critical",
                    "metrics": {
                        "public_sharing_risk": "High",
                        "actionable": True,
                        "blocking_dependencies": [],
                    },
                    "region": bucket_region,
                    "estimated_monthly_cost": 0,
                    "recommendation": "Enable Public Access Block configuration to secure bucket contents.",
                    "actionable": True,
                })

        return findings

    def _vpc_dependency_inventory(self, ec2_client, vpc_id: str) -> dict:
        """Collect what would block or need cleanup before DeleteVpc."""

        def _ids(items, key):
            return [item[key] for item in items if item.get(key)]

        def _safe(label, fn):
            try:
                return fn()
            except ClientError as e:
                logger.info("VPC %s: could not list %s: %s", vpc_id, label, e)
                return []

        enis = _safe(
            "network interfaces",
            lambda: ec2_client.describe_network_interfaces(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            ).get("NetworkInterfaces", []),
        )
        nat_gateways = _safe(
            "NAT gateways",
            lambda: [
                g
                for g in ec2_client.describe_nat_gateways(
                    Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
                ).get("NatGateways", [])
                if g.get("State") not in ("deleted", "deleting")
            ],
        )
        subnets = _safe(
            "subnets",
            lambda: ec2_client.describe_subnets(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            ).get("Subnets", []),
        )
        igws = _safe(
            "internet gateways",
            lambda: ec2_client.describe_internet_gateways(
                Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
            ).get("InternetGateways", []),
        )
        egress_igws = _safe(
            "egress-only internet gateways",
            lambda: ec2_client.describe_egress_only_internet_gateways(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            ).get("EgressOnlyInternetGateways", []),
        )
        route_tables = _safe(
            "route tables",
            lambda: ec2_client.describe_route_tables(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            ).get("RouteTables", []),
        )
        security_groups = _safe(
            "security groups",
            lambda: ec2_client.describe_security_groups(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            ).get("SecurityGroups", []),
        )
        network_acls = _safe(
            "network ACLs",
            lambda: ec2_client.describe_network_acls(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            ).get("NetworkAcls", []),
        )
        endpoints = _safe(
            "VPC endpoints",
            lambda: ec2_client.describe_vpc_endpoints(
                Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
            ).get("VpcEndpoints", []),
        )
        peerings_raw = _safe(
            "VPC peering connections (requester)",
            lambda: ec2_client.describe_vpc_peering_connections(
                Filters=[{"Name": "requester-vpc-info.vpc-id", "Values": [vpc_id]}]
            ).get("VpcPeeringConnections", []),
        ) + _safe(
            "VPC peering connections (accepter)",
            lambda: ec2_client.describe_vpc_peering_connections(
                Filters=[{"Name": "accepter-vpc-info.vpc-id", "Values": [vpc_id]}]
            ).get("VpcPeeringConnections", []),
        )
        peerings_by_id = {}
        for p in peerings_raw:
            if p.get("Status", {}).get("Code") in ("deleted", "deleting", "rejected", "failed"):
                continue
            peerings_by_id[p["VpcPeeringConnectionId"]] = p
        peerings = list(peerings_by_id.values())
        vpn_gateways = _safe(
            "VPN gateways",
            lambda: [
                g
                for g in ec2_client.describe_vpn_gateways(
                    Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}]
                ).get("VpnGateways", [])
                if g.get("State") not in ("deleted", "deleting")
            ],
        )

        custom_route_tables = [
            rt for rt in route_tables if not any(a.get("Main") for a in rt.get("Associations", []))
        ]
        non_default_sgs = [sg for sg in security_groups if sg.get("GroupName") != "default"]
        non_default_acls = [acl for acl in network_acls if not acl.get("IsDefault")]

        # Hard blockers: Tuff will not auto-remove these (active use / attachments).
        hard_blockers = []
        if enis:
            hard_blockers.append(f"{len(enis)} network interface(s)")
        if nat_gateways:
            hard_blockers.append(f"{len(nat_gateways)} NAT gateway(s)")
        if endpoints:
            hard_blockers.append(f"{len(endpoints)} VPC endpoint(s)")
        if peerings:
            hard_blockers.append(f"{len(peerings)} VPC peering connection(s)")
        if vpn_gateways:
            hard_blockers.append(f"{len(vpn_gateways)} VPN gateway(s)")

        # Removable scaffolding that an ordered teardown can clear.
        cleanup_items = []
        if igws:
            cleanup_items.append(f"{len(igws)} internet gateway(s)")
        if egress_igws:
            cleanup_items.append(f"{len(egress_igws)} egress-only internet gateway(s)")
        if subnets:
            cleanup_items.append(f"{len(subnets)} subnet(s)")
        if custom_route_tables:
            cleanup_items.append(f"{len(custom_route_tables)} custom route table(s)")
        if non_default_sgs:
            cleanup_items.append(f"{len(non_default_sgs)} custom security group(s)")
        if non_default_acls:
            cleanup_items.append(f"{len(non_default_acls)} custom network ACL(s)")

        return {
            "eni_count": len(enis),
            "nat_gateway_count": len(nat_gateways),
            "subnet_count": len(subnets),
            "internet_gateway_count": len(igws),
            "endpoint_count": len(endpoints),
            "peering_count": len(peerings),
            "vpn_gateway_count": len(vpn_gateways),
            "hard_blockers": hard_blockers,
            "cleanup_items": cleanup_items,
            "subnet_ids": _ids(subnets, "SubnetId"),
            "internet_gateway_ids": _ids(igws, "InternetGatewayId"),
            "egress_only_igw_ids": _ids(egress_igws, "EgressOnlyInternetGatewayId"),
            "custom_route_table_ids": _ids(custom_route_tables, "RouteTableId"),
            "non_default_sg_ids": _ids(non_default_sgs, "GroupId"),
            "non_default_acl_ids": _ids(non_default_acls, "NetworkAclId"),
            "route_tables": route_tables,
        }

    def scan_vpc(self) -> list:
        ec2_client = self.client("ec2")
        vpc_findings = []

        for page in ec2_client.get_paginator("describe_vpcs").paginate():
            for v in page.get("Vpcs", []):
                vpc_id = v["VpcId"]
                is_default = bool(v.get("IsDefault", False))
                inventory = self._vpc_dependency_inventory(ec2_client, vpc_id)

                # Only surface VPCs with no live network attachments / NATs —
                # those with ENIs are in active use.
                if inventory["eni_count"] > 0 or inventory["nat_gateway_count"] > 0:
                    continue

                hard_blockers = list(inventory["hard_blockers"])
                cleanup_items = list(inventory["cleanup_items"])

                if is_default:
                    actionable = False
                    remediation_mode = "informational"
                    recommendation = (
                        "This is the account's default VPC. Tuff will not delete it — "
                        "some AWS services and console flows expect it to exist. "
                        "Dismiss this finding unless you intentionally manage default VPCs yourself."
                    )
                    if cleanup_items:
                        recommendation += f" Structural resources present: {', '.join(cleanup_items)}."
                elif hard_blockers:
                    actionable = False
                    remediation_mode = "blocked"
                    recommendation = (
                        "This custom VPC has no ENIs/NATs but still has dependencies that "
                        f"block safe deletion: {', '.join(hard_blockers)}. "
                        "Remove those in AWS (or the console) before Tuff can delete the VPC."
                    )
                else:
                    actionable = True
                    remediation_mode = "safe_delete"
                    if cleanup_items:
                        recommendation = (
                            "This custom VPC has no active workloads. Approving will run an "
                            f"ordered cleanup ({', '.join(cleanup_items)}) then delete the VPC."
                        )
                    else:
                        recommendation = (
                            "This custom VPC has no remaining dependencies. "
                            "Approving will delete the VPC."
                        )

                vpc_findings.append({
                    "resource_type": "VPC",
                    "resource_id": vpc_id,
                    "issue": "Unused VPC",
                    "severity": "low" if is_default or not actionable else "medium",
                    "metrics": {
                        "eni_count": inventory["eni_count"],
                        "nat_gateway_count": inventory["nat_gateway_count"],
                        "subnet_count": inventory["subnet_count"],
                        "internet_gateway_count": inventory["internet_gateway_count"],
                        "endpoint_count": inventory["endpoint_count"],
                        "peering_count": inventory["peering_count"],
                        "is_default": is_default,
                        "actionable": actionable,
                        "remediation_mode": remediation_mode,
                        "blocking_dependencies": hard_blockers,
                        "cleanup_items": cleanup_items,
                    },
                    "region": self.region,
                    "recommendation": recommendation,
                    "estimated_monthly_cost": 0,
                    "actionable": actionable,
                })
        return vpc_findings

    def delete_vpc_safely(self, vpc_id: str) -> str:
        """Ordered teardown for a custom VPC that passed the safe-delete checks."""
        ec2 = self.client("ec2")

        vpcs = ec2.describe_vpcs(VpcIds=[vpc_id]).get("Vpcs", [])
        if not vpcs:
            raise RuntimeError(f"VPC {vpc_id} was not found.")
        if vpcs[0].get("IsDefault"):
            raise RuntimeError(
                f"Refusing to delete default VPC {vpc_id}. Remove it manually in AWS if required."
            )

        inventory = self._vpc_dependency_inventory(ec2, vpc_id)
        if inventory["hard_blockers"]:
            raise RuntimeError(
                f"VPC {vpc_id} still has blocking dependencies: "
                + ", ".join(inventory["hard_blockers"])
            )

        steps = []

        for igw_id in inventory["internet_gateway_ids"]:
            ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
            ec2.delete_internet_gateway(InternetGatewayId=igw_id)
            steps.append(f"deleted IGW {igw_id}")

        for eigw_id in inventory["egress_only_igw_ids"]:
            ec2.delete_egress_only_internet_gateway(EgressOnlyInternetGatewayId=eigw_id)
            steps.append(f"deleted egress-only IGW {eigw_id}")

        for rt in inventory["route_tables"]:
            if any(a.get("Main") for a in rt.get("Associations", [])):
                continue
            for assoc in rt.get("Associations", []):
                assoc_id = assoc.get("RouteTableAssociationId")
                if assoc_id and not assoc.get("Main"):
                    ec2.disassociate_route_table(AssociationId=assoc_id)
            ec2.delete_route_table(RouteTableId=rt["RouteTableId"])
            steps.append(f"deleted route table {rt['RouteTableId']}")

        for acl_id in inventory["non_default_acl_ids"]:
            ec2.delete_network_acl(NetworkAclId=acl_id)
            steps.append(f"deleted network ACL {acl_id}")

        for sg_id in inventory["non_default_sg_ids"]:
            ec2.delete_security_group(GroupId=sg_id)
            steps.append(f"deleted security group {sg_id}")

        for subnet_id in inventory["subnet_ids"]:
            ec2.delete_subnet(SubnetId=subnet_id)
            steps.append(f"deleted subnet {subnet_id}")

        ec2.delete_vpc(VpcId=vpc_id)
        steps.append(f"deleted VPC {vpc_id}")
        return "Ordered VPC cleanup complete: " + "; ".join(steps)

    def assert_volume_deletable(self, volume_id: str) -> None:
        volume = self.client("ec2").describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
        state = volume.get("State")
        attachments = volume.get("Attachments") or []
        if state != "available" or attachments:
            raise RuntimeError(
                f"Volume {volume_id} is '{state}' with {len(attachments)} attachment(s). "
                "Detach it in AWS before Tuff can delete it."
            )

    def assert_instance_exists(self, instance_id: str) -> dict:
        reservations = self.client("ec2").describe_instances(InstanceIds=[instance_id]).get(
            "Reservations", []
        )
        instances = [i for r in reservations for i in r.get("Instances", [])]
        if not instances:
            raise RuntimeError(f"Instance {instance_id} was not found.")
        return instances[0]

    def assert_instance_terminable(self, instance_id: str) -> None:
        instance = self.assert_instance_exists(instance_id)
        attrs = self.client("ec2").describe_instance_attribute(
            InstanceId=instance_id, Attribute="disableApiTermination"
        )
        if attrs.get("DisableApiTermination", {}).get("Value"):
            raise RuntimeError(
                f"Instance {instance_id} has termination protection enabled. "
                "Disable it in the AWS console, then retry."
            )
        state = instance.get("State", {}).get("Name")
        if state in ("shutting-down", "terminated"):
            raise RuntimeError(f"Instance {instance_id} is already {state}.")

    def assert_instance_stoppable(self, instance_id: str) -> None:
        instance = self.assert_instance_exists(instance_id)
        state = instance.get("State", {}).get("Name")
        if state not in ("running", "pending"):
            raise RuntimeError(
                f"Instance {instance_id} is '{state}', so it cannot be stopped right now."
            )

    def assert_rds_stoppable(self, db_id: str) -> None:
        pages = self.client("rds").describe_db_instances(DBInstanceIdentifier=db_id)
        databases = pages.get("DBInstances") or []
        if not databases:
            raise RuntimeError(f"RDS instance {db_id} was not found.")
        db = databases[0]
        engine = (db.get("Engine") or "").lower()
        status = db.get("DBInstanceStatus")
        if "aurora" in engine:
            raise RuntimeError(
                f"RDS {db_id} uses Aurora ({engine}). Stop this via the Aurora cluster "
                "in AWS — Tuff will not stop Aurora instances directly."
            )
        if status != "available":
            raise RuntimeError(
                f"RDS {db_id} is '{status}', not 'available'. Wait until it is available, then retry."
            )
        if db.get("DeletionProtection"):
            # Stop is still allowed with deletion protection; just note it in logs.
            logger.info("RDS %s has deletion protection enabled (stop still allowed)", db_id)

    def scan_rds(self) -> list:
        rds_client = self.client('rds')
        cw_client = self.client('cloudwatch')
        rds_findings = []

        for page in rds_client.get_paginator('describe_db_instances').paginate():
            for db in page.get('DBInstances', []):
                db_id = db['DBInstanceIdentifier']

                if db['DBInstanceStatus'] != 'available':
                    continue

                connection_peaks = self._metric_averages(
                    cw_client, 'AWS/RDS', 'DatabaseConnections',
                    [{'Name': 'DBInstanceIdentifier', 'Value': db_id}], statistic='Maximum'
                )
                # Without datapoints there is no evidence the database is idle.
                # Treating "no metrics" as "zero connections" flagged healthy
                # databases whose metrics had not been published yet.
                if not connection_peaks:
                    continue

                if max(connection_peaks) == 0:
                    instance_class = db['DBInstanceClass']
                    engine = db.get("Engine") or ""
                    is_aurora = "aurora" in engine.lower()
                    deletion_protection = bool(db.get("DeletionProtection"))
                    blockers = []
                    if is_aurora:
                        blockers.append("Aurora engines must be stopped via the cluster in AWS")
                    actionable = not is_aurora
                    recommendation = (
                        "Snapshot the database, then stop or delete it if the workload is genuinely retired."
                    )
                    if is_aurora:
                        recommendation = (
                            "This Aurora database looks idle, but Tuff will not stop it directly. "
                            "Stop or delete the Aurora cluster in the AWS console."
                        )
                    elif deletion_protection:
                        recommendation += (
                            " Deletion protection is enabled — Tuff can still stop it, but "
                            "termination from AWS requires disabling protection first."
                        )
                    rds_findings.append({
                        "resource_type": "RDS",
                        "resource_id": db_id,
                        "issue": "Idle Database Instance",
                        "severity": "high",
                        "metrics": {
                            "engine": engine,
                            "instance_class": instance_class,
                            "max_connections_observed": max(connection_peaks),
                            "observation_days": LOOKBACK_DAYS,
                            "multi_az": db.get('MultiAZ', False),
                            "deletion_protection": deletion_protection,
                            "actionable": actionable,
                            "blocking_dependencies": blockers,
                        },
                        "region": self.region,
                        "recommendation": recommendation,
                        "estimated_monthly_cost": _monthly_rds_cost(instance_class),
                        "actionable": actionable,
                    })
        return rds_findings

    def scan_scaling_candidates(self) -> list:
        ec2_client = self.client('ec2')
        cw_client = self.client('cloudwatch')
        findings = []

        for instance in self._running_instances(ec2_client):
            instance_id = instance['InstanceId']
            current_type = instance['InstanceType']

            averages = self._metric_averages(
                cw_client, 'AWS/EC2', 'CPUUtilization', [{'Name': 'InstanceId', 'Value': instance_id}]
            )
            if not averages:
                continue

            avg_cpu = sum(averages) / len(averages)
            if avg_cpu >= RIGHTSIZE_CPU_PERCENT or 'nano' in current_type or 'micro' in current_type:
                continue

            suggested_type = suggest_smaller_type(current_type)
            if suggested_type == current_type:
                continue

            current_cost = _monthly_ec2_cost(current_type)
            findings.append({
                "resource_type": "EC2",
                "resource_id": instance_id,
                "issue": "Scaling Candidate",
                "severity": "medium",
                "metrics": {
                    "average_cpu": round(avg_cpu, 2),
                    "cpu_avg": round(avg_cpu, 2),
                    "current_instance_type": current_type,
                    "instance_type": current_type,
                    "suggested_type": suggested_type,
                    "observation_days": LOOKBACK_DAYS,
                    "actionable": True,
                    "blocking_dependencies": [],
                },
                "region": self.region,
                "estimated_monthly_cost": current_cost,
                "estimated_monthly_savings": round(max(0.0, current_cost - _monthly_ec2_cost(suggested_type)), 2),
                "recommendation": f"Resize this instance to {suggested_type} to optimize costs. WARNING: Manually verify Memory utilization before downsizing to prevent OOM errors.",
                "actionable": True,
            })
        return findings

    def scan_nat_gateways(self) -> list:
        """Flag available NAT Gateways that processed zero bytes over 14 days."""
        ec2_client = self.client("ec2")
        cw_client = self.client("cloudwatch")
        findings = []

        nat_gateways = []
        next_token = None
        while True:
            kwargs = {"NextToken": next_token} if next_token else {}
            resp = ec2_client.describe_nat_gateways(**kwargs)
            nat_gateways.extend(resp.get("NatGateways", []))
            next_token = resp.get("NextToken") if isinstance(resp, dict) else None
            if not isinstance(next_token, str) or not next_token:
                break

        for gw in nat_gateways:
            if gw.get("State") != "available":
                continue
            nat_id = gw["NatGatewayId"]
            dims = [{"Name": "NatGatewayId", "Value": nat_id}]
            out_pts = self._metric_averages(
                cw_client, "AWS/NATGateway", "BytesOutToDestination", dims, statistic="Sum"
            )
            in_pts = self._metric_averages(
                cw_client, "AWS/NATGateway", "BytesInFromSource", dims, statistic="Sum"
            )

            if not out_pts and not in_pts:
                age_hours = self._resource_age_hours(gw.get("CreateTime"))
                if age_hours is not None and age_hours < MIN_INSTANCE_METRICS_AGE_HOURS:
                    continue
                bytes_out = 0.0
                bytes_in = 0.0
            else:
                bytes_out = float(sum(out_pts))
                bytes_in = float(sum(in_pts))
                if bytes_out != 0.0 or bytes_in != 0.0:
                    continue

            details = (
                f"NAT Gateway {nat_id} is available but transferred 0 bytes "
                f"over the last {LOOKBACK_DAYS} days."
            )
            findings.append({
                "resource_id": nat_id,
                "resource_type": "nat_gateway",
                "issue": "Idle NAT Gateway",
                "severity": "high",
                "region": self.region,
                "details": details,
                "recommendation": "Delete this idle NAT Gateway (and release its Elastic IP if unused) to save ~$32.40/month.",
                "estimated_monthly_cost": 32.40,
                "estimated_monthly_savings": 32.40,
                "actionable": True,
                "remediation_mode": "safe_delete",
                "metrics": {
                    "bytes_out_to_destination": bytes_out,
                    "bytes_in_from_source": bytes_in,
                    "vpc_id": gw.get("VpcId"),
                    "subnet_id": gw.get("SubnetId"),
                    "observation_days": LOOKBACK_DAYS,
                    "actionable": True,
                    "remediation_mode": "safe_delete",
                    "blocking_dependencies": [],
                },
            })
        return findings

    def scan_elastic_ips(self) -> list:
        """Flag unattached Elastic IP addresses accruing idle IPv4 charges."""
        ec2_client = self.client("ec2")
        findings = []
        resp = ec2_client.describe_addresses()
        for addr in resp.get("Addresses", []):
            if addr.get("AssociationId"):
                continue
            resource_id = addr.get("AllocationId") or addr.get("PublicIp")
            if not resource_id:
                continue
            public_ip = addr.get("PublicIp", "")
            details = f"Elastic IP {public_ip or resource_id} has no active AssociationId."
            findings.append({
                "resource_id": resource_id,
                "resource_type": "elastic_ip",
                "issue": "Unattached Elastic IP",
                "severity": "medium",
                "region": self.region,
                "details": details,
                "recommendation": "Release this unattached Elastic IP to eliminate idle public IPv4 charges (~$3.65/month).",
                "estimated_monthly_cost": 3.65,
                "estimated_monthly_savings": 3.65,
                "actionable": True,
                "remediation_mode": "safe_delete",
                "metrics": {
                    "PublicIp": public_ip,
                    "allocation_id": addr.get("AllocationId"),
                    "domain": addr.get("Domain", "vpc"),
                    "actionable": True,
                    "remediation_mode": "safe_delete",
                    "blocking_dependencies": [],
                },
            })
        return findings

    def scan_aged_snapshots(self, min_age_days: int = 90) -> list:
        """Flag owned EBS snapshots older than ``min_age_days`` for manual review."""
        ec2_client = self.client("ec2")
        findings = []

        snapshots = []
        next_token = None
        while True:
            kwargs: dict = {"OwnerIds": ["self"]}
            if next_token:
                kwargs["NextToken"] = next_token
            resp = ec2_client.describe_snapshots(**kwargs)
            snapshots.extend(resp.get("Snapshots", []))
            next_token = resp.get("NextToken") if isinstance(resp, dict) else None
            if not isinstance(next_token, str) or not next_token:
                break

        now = datetime.now(timezone.utc)
        for snap in snapshots:
            start_time = snap.get("StartTime")
            if not start_time:
                continue
            if start_time.tzinfo is None:
                start_time = start_time.replace(tzinfo=timezone.utc)
            age_days = (now - start_time).days
            if age_days < min_age_days:
                continue

            snap_id = snap["SnapshotId"]
            volume_size = snap.get("VolumeSize") or 1
            cost = round(volume_size * 0.05, 2)
            details = (
                f"EBS snapshot {snap_id} is {age_days} days old "
                f"({volume_size} GB, source volume {snap.get('VolumeId', 'unknown')})."
            )
            findings.append({
                "resource_id": snap_id,
                "resource_type": "ebs_snapshot",
                "issue": "Aged EBS Snapshot",
                "severity": "medium",
                "region": self.region,
                "details": details,
                "recommendation": "Verify AMI/compliance retention needs before deleting this aged snapshot.",
                "estimated_monthly_cost": cost,
                "estimated_monthly_savings": cost,
                "actionable": False,
                "remediation_mode": "manual_review",
                "metrics": {
                    "age_days": age_days,
                    "volume_size_gb": volume_size,
                    "volume_id": snap.get("VolumeId"),
                    "actionable": False,
                    "remediation_mode": "manual_review",
                    "blocking_dependencies": [],
                },
            })
        return findings

    def scan_idle_load_balancers(self) -> list:
        """Flag active ALB/NLB instances with zero traffic over 14 days."""
        elbv2_client = self.client("elbv2")
        cw_client = self.client("cloudwatch")
        findings = []

        load_balancers = []
        marker = None
        while True:
            kwargs = {"Marker": marker} if marker else {}
            resp = elbv2_client.describe_load_balancers(**kwargs)
            load_balancers.extend(resp.get("LoadBalancers", []))
            marker = resp.get("NextMarker") if isinstance(resp, dict) else None
            if not isinstance(marker, str) or not marker:
                break

        for lb in load_balancers:
            lb_type = (lb.get("Type") or "").lower()
            if lb_type not in ("application", "network"):
                continue
            state_code = ((lb.get("State") or {}).get("Code") or "").lower()
            if state_code != "active":
                continue

            lb_arn = lb.get("LoadBalancerArn", "")
            lb_name = lb.get("LoadBalancerName") or lb_arn
            dim_value = lb_arn.split(":loadbalancer/", 1)[-1] if ":loadbalancer/" in lb_arn else lb_name
            namespace = "AWS/ApplicationELB" if lb_type == "application" else "AWS/NetworkELB"
            metric_name = "RequestCount" if lb_type == "application" else "ActiveFlowCount"

            pts = self._metric_averages(
                cw_client,
                namespace,
                metric_name,
                [{"Name": "LoadBalancer", "Value": dim_value}],
                statistic="Sum",
            )
            if not pts:
                age_hours = self._resource_age_hours(lb.get("CreatedTime"))
                if age_hours is not None and age_hours < MIN_INSTANCE_METRICS_AGE_HOURS:
                    continue
                traffic_sum = 0.0
            else:
                traffic_sum = float(sum(pts))
                if traffic_sum > 0.0:
                    continue

            details = (
                f"{lb_type.upper()} load balancer {lb_name} recorded 0 {metric_name} "
                f"over the last {LOOKBACK_DAYS} days."
            )
            findings.append({
                "resource_id": lb_name,
                "resource_type": "load_balancer",
                "issue": "Idle Load Balancer",
                "severity": "high",
                "region": self.region,
                "details": details,
                "recommendation": "Review Route53/DNS aliases and target groups before deleting this idle load balancer.",
                "estimated_monthly_cost": 16.20,
                "estimated_monthly_savings": 16.20,
                "actionable": False,
                "remediation_mode": "manual_review",
                "metrics": {
                    "lb_type": lb_type,
                    "load_balancer_arn": lb_arn,
                    "dns_name": lb.get("DNSName"),
                    "metric_name": metric_name,
                    "traffic_sum": traffic_sum,
                    "observation_days": LOOKBACK_DAYS,
                    "actionable": False,
                    "remediation_mode": "manual_review",
                    "blocking_dependencies": [],
                },
            })
        return findings

    def scan_cloudwatch_logs(self) -> list:
        """Flag CloudWatch log groups with no retention policy and stored bytes."""
        logs_client = self.client("logs")
        findings = []

        log_groups = []
        next_token = None
        while True:
            kwargs = {"nextToken": next_token} if next_token else {}
            resp = logs_client.describe_log_groups(**kwargs)
            log_groups.extend(resp.get("logGroups", []))
            next_token = resp.get("nextToken") if isinstance(resp, dict) else None
            if not isinstance(next_token, str) or not next_token:
                break

        for lg in log_groups:
            if lg.get("retentionInDays") is not None:
                continue
            stored_bytes = lg.get("storedBytes") or 0
            if stored_bytes <= 0:
                continue

            lg_name = lg["logGroupName"]
            gb = stored_bytes / (1024 ** 3)
            cost = round(max(gb * 0.03, 0.01), 2)
            savings = round(cost * 0.7, 2)
            details = (
                f"Log group {lg_name} has unbounded retention ('Never Expire') "
                f"with {round(gb, 3)} GB stored."
            )
            findings.append({
                "resource_id": lg_name,
                "resource_type": "cloudwatch_log_group",
                "issue": "Unbounded Log Retention",
                "severity": "low",
                "region": self.region,
                "details": details,
                "recommendation": "Apply a 30-day retention policy to prevent unbounded CloudWatch Logs storage costs.",
                "estimated_monthly_cost": cost,
                "estimated_monthly_savings": savings,
                "actionable": True,
                "remediation_mode": "set_retention",
                "metrics": {
                    "stored_bytes": stored_bytes,
                    "stored_gb": round(gb, 4),
                    "retention_in_days": None,
                    "actionable": True,
                    "remediation_mode": "set_retention",
                    "blocking_dependencies": [],
                },
            })
        return findings

    @staticmethod
    def _extract_exposed_sg_permissions(ip_permissions: list) -> list:
        """Identify public (0.0.0.0/0 or ::/0) SSH, RDP, or all-traffic ingress rules."""
        exposed = []
        for perm in ip_permissions or []:
            proto = str(perm.get("IpProtocol", ""))
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")

            is_sensitive = proto == "-1"
            if not is_sensitive and from_port is not None and to_port is not None:
                try:
                    fp = int(from_port)
                    tp = int(to_port)
                    is_sensitive = (fp <= 22 <= tp) or (fp <= 3389 <= tp)
                except (TypeError, ValueError):
                    is_sensitive = False
            if not is_sensitive:
                continue

            ipv4_public = [
                r.get("CidrIp")
                for r in perm.get("IpRanges", [])
                if r.get("CidrIp") == "0.0.0.0/0"
            ]
            ipv6_public = [
                r.get("CidrIpv6")
                for r in perm.get("Ipv6Ranges", [])
                if r.get("CidrIpv6") == "::/0"
            ]
            cidrs = []
            for c in ipv4_public + ipv6_public:
                if c not in cidrs:
                    cidrs.append(c)
            if not cidrs:
                continue

            exposed.append({
                "protocol": proto,
                "from_port": from_port,
                "to_port": to_port,
                "cidrs": cidrs,
                "ipv4_public": ipv4_public,
                "ipv6_public": ipv6_public,
            })
        return exposed

    def scan_open_security_groups(self) -> list:
        """Flag security groups exposing SSH, RDP, or all traffic to 0.0.0.0/0 or ::/0."""
        ec2_client = self.client("ec2")
        findings = []

        security_groups = []
        next_token = None
        while True:
            kwargs = {"NextToken": next_token} if next_token else {}
            resp = ec2_client.describe_security_groups(**kwargs)
            if isinstance(resp, dict):
                security_groups.extend(resp.get("SecurityGroups", []))
                next_token = resp.get("NextToken")
            else:
                next_token = None
            if not isinstance(next_token, str) or not next_token:
                break

        for sg in security_groups:
            sg_id = sg.get("GroupId")
            if not sg_id:
                continue

            raw_exposed = self._extract_exposed_sg_permissions(sg.get("IpPermissions", []))
            if not raw_exposed:
                continue

            exposed_rules = [
                {
                    "protocol": r["protocol"],
                    "from_port": r["from_port"],
                    "to_port": r["to_port"],
                    "cidrs": r["cidrs"],
                }
                for r in raw_exposed
            ]
            primary = exposed_rules[0]
            group_name = sg.get("GroupName")
            has_all_traffic = any(r["protocol"] == "-1" for r in exposed_rules)
            severity = "critical" if has_all_traffic else "high"

            rule_summaries = []
            for r in exposed_rules:
                if r["protocol"] == "-1":
                    port_desc = "all traffic"
                elif r["from_port"] == r["to_port"]:
                    port_desc = f"{r['protocol']}:{r['from_port']}"
                else:
                    port_desc = f"{r['protocol']}:{r['from_port']}-{r['to_port']}"
                rule_summaries.append(f"{port_desc} from {', '.join(r['cidrs'])}")

            sg_label = f"{sg_id} ({group_name})" if group_name else sg_id
            details = f"Security group {sg_label} allows public ingress: {'; '.join(rule_summaries)}."

            findings.append({
                "resource_id": sg_id,
                "resource_type": "security_group",
                "issue": "Open Security Group Ingress",
                "severity": severity,
                "region": self.region,
                "details": details,
                "recommendation": "Restrict public 0.0.0.0/0 or ::/0 ingress on sensitive ports (SSH/RDP/all-traffic) to known VPN or bastion CIDRs.",
                "estimated_monthly_cost": 0,
                "estimated_monthly_savings": 0,
                "actionable": True,
                "remediation_mode": "revoke_sg_ingress",
                "metrics": {
                    "group_name": group_name,
                    "vpc_id": sg.get("VpcId"),
                    "exposed_rules": exposed_rules,
                    "primary_protocol": primary["protocol"],
                    "primary_port": primary["from_port"],
                    "primary_cidr": primary["cidrs"][0],
                    "actionable": True,
                    "remediation_mode": "revoke_sg_ingress",
                    "blocking_dependencies": [],
                },
            })
        return findings

    def revoke_security_group_ingress(
        self,
        group_id: str,
        protocol: str = "",
        port: Optional[int] = None,
        cidr: str = "",
    ) -> str:
        """Revoke overly permissive public ingress rules from a security group.

        When ``protocol`` and ``cidr`` are provided, revokes that specific rule;
        otherwise inspects the group and revokes all public ``0.0.0.0/0`` and
        ``::/0`` SSH, RDP, or all-traffic ingress rules.

        Raises:
            ValueError: If ``group_id`` is empty.
            RuntimeError: If the security group is not found or has no exposed rules.
        """
        if not group_id or not str(group_id).strip():
            raise ValueError("group_id must not be empty")

        ec2_client = self.client("ec2")
        proto_clean = str(protocol or "").strip()
        cidr_clean = str(cidr or "").strip()

        if proto_clean and cidr_clean:
            perm: dict = {"IpProtocol": proto_clean}
            if proto_clean != "-1" and port is not None:
                perm["FromPort"] = int(port)
                perm["ToPort"] = int(port)
            if ":" in cidr_clean:
                perm["Ipv6Ranges"] = [{"CidrIpv6": cidr_clean}]
            else:
                perm["IpRanges"] = [{"CidrIp": cidr_clean}]

            ec2_client.revoke_security_group_ingress(
                GroupId=group_id,
                IpPermissions=[perm],
            )
            port_desc = f"port {port}" if proto_clean != "-1" and port is not None else "all ports"
            return (
                f"Revoked public ingress rule ({proto_clean}, {port_desc}, {cidr_clean}) "
                f"from security group {group_id}."
            )

        resp = ec2_client.describe_security_groups(GroupIds=[group_id])
        groups = resp.get("SecurityGroups", []) if isinstance(resp, dict) else []
        if not groups:
            raise RuntimeError(f"Security group {group_id} not found.")

        raw_exposed = self._extract_exposed_sg_permissions(groups[0].get("IpPermissions", []))
        to_revoke = []
        for rule in raw_exposed:
            perm_revoke: dict = {"IpProtocol": rule["protocol"]}
            if (
                rule["protocol"] != "-1"
                and rule["from_port"] is not None
                and rule["to_port"] is not None
            ):
                perm_revoke["FromPort"] = rule["from_port"]
                perm_revoke["ToPort"] = rule["to_port"]
            if rule["ipv4_public"]:
                perm_revoke["IpRanges"] = [{"CidrIp": c} for c in dict.fromkeys(rule["ipv4_public"])]
            if rule["ipv6_public"]:
                perm_revoke["Ipv6Ranges"] = [{"CidrIpv6": c} for c in dict.fromkeys(rule["ipv6_public"])]
            to_revoke.append(perm_revoke)

        if not to_revoke:
            raise RuntimeError(
                f"No exposed public SSH/RDP/all-traffic ingress rules found on security group {group_id}."
            )

        ec2_client.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=to_revoke,
        )
        return f"Revoked {len(to_revoke)} exposed public ingress rule(s) from security group {group_id}."

    def scan_idle_ai_endpoints(self) -> list:
        """Flag idle SageMaker real-time endpoints and active Bedrock provisioned throughputs."""
        sm = self.client("sagemaker")
        cw = self.client("cloudwatch")
        findings = []

        endpoints = []
        next_token = None
        while True:
            kwargs: dict = {"StatusEquals": "InService"}
            if next_token:
                kwargs["NextToken"] = next_token
            resp = sm.list_endpoints(**kwargs)
            if isinstance(resp, dict):
                endpoints.extend(resp.get("Endpoints", []))
                next_token = resp.get("NextToken")
            else:
                next_token = None
            if not isinstance(next_token, str) or not next_token:
                break

        for ep in endpoints:
            endpoint_name = ep.get("EndpointName")
            if not endpoint_name:
                continue

            ep_desc = sm.describe_endpoint(EndpointName=endpoint_name)
            if not isinstance(ep_desc, dict):
                ep_desc = {}

            creation_time = ep_desc.get("CreationTime") or ep.get("CreationTime")
            age_hours = self._resource_age_hours(creation_time) if isinstance(creation_time, datetime) else None
            if age_hours is not None and age_hours < MIN_INSTANCE_METRICS_AGE_HOURS:
                continue

            inv_pts = self._metric_averages(
                cw,
                "AWS/SageMaker",
                "Invocations",
                [{"Name": "EndpointName", "Value": endpoint_name}],
                statistic="Sum",
            )
            total_invocations = float(sum(inv_pts)) if inv_pts else 0.0
            if total_invocations > 0.0:
                continue

            variants = ep_desc.get("ProductionVariants") or []
            if variants:
                total_cost = 0.0
                total_count = 0
                primary_type = variants[0].get("InstanceType") or "ml.m5.large"
                for variant in variants:
                    v_type = variant.get("InstanceType") or "ml.m5.large"
                    v_count = max(int(variant.get("CurrentInstanceCount") or 1), 1)
                    total_cost += _monthly_sagemaker_cost(v_type) * v_count
                    total_count += v_count
                cost = round(total_cost, 2)
            else:
                primary_type = "ml.m5.large"
                total_count = 1
                cost = _monthly_sagemaker_cost(primary_type)

            details = (
                f"SageMaker endpoint {endpoint_name} ({primary_type} x{total_count}) "
                f"recorded 0 Invocations over the last {LOOKBACK_DAYS} days."
            )
            findings.append({
                "resource_id": endpoint_name,
                "resource_type": "sagemaker_endpoint",
                "issue": "Idle AI Endpoint",
                "severity": "high",
                "region": self.region,
                "details": details,
                "recommendation": "Delete or scale down idle SageMaker real-time endpoint to serverless inference.",
                "estimated_monthly_cost": cost,
                "estimated_monthly_savings": cost,
                "actionable": False,
                "remediation_mode": "manual_review",
                "metrics": {
                    "instance_type": primary_type,
                    "instance_count": total_count,
                    "invocations": total_invocations,
                    "endpoint_arn": ep_desc.get("EndpointArn") or ep.get("EndpointArn"),
                    "observation_days": LOOKBACK_DAYS,
                    "actionable": False,
                    "remediation_mode": "manual_review",
                    "blocking_dependencies": [],
                },
            })

        try:
            bedrock = self.client("bedrock")
            summaries = []
            next_token = None
            while True:
                kwargs = {"nextToken": next_token} if next_token else {}
                resp = bedrock.list_provisioned_model_throughputs(**kwargs)
                if isinstance(resp, dict):
                    summaries.extend(resp.get("provisionedModelSummaries", []))
                    next_token = resp.get("nextToken")
                else:
                    next_token = None
                if not isinstance(next_token, str) or not next_token:
                    break

            for item in summaries:
                if item.get("status") != "InService":
                    continue
                model_name = item.get("provisionedModelName") or item.get("provisionedModelArn")
                if not model_name:
                    continue
                model_units = item.get("modelUnits") or 1
                details = (
                    f"Bedrock provisioned model throughput {model_name} ({model_units} model unit(s)) "
                    "is InService; review utilization and commitment status."
                )
                findings.append({
                    "resource_id": model_name,
                    "resource_type": "bedrock_provisioned_model",
                    "issue": "Idle AI Endpoint",
                    "severity": "high",
                    "region": self.region,
                    "details": details,
                    "recommendation": "Review Bedrock provisioned throughput utilization and delete or downgrade unused provisioned capacity.",
                    "estimated_monthly_cost": 500.0,
                    "estimated_monthly_savings": 500.0,
                    "actionable": False,
                    "remediation_mode": "manual_review",
                    "metrics": {
                        "provisioned_model_arn": item.get("provisionedModelArn"),
                        "model_arn": item.get("modelArn"),
                        "model_units": model_units,
                        "commitment_duration": item.get("commitmentDuration"),
                        "status": item.get("status"),
                        "actionable": False,
                        "remediation_mode": "manual_review",
                        "blocking_dependencies": [],
                    },
                })
        except (ClientError, BotoCoreError, Exception) as e:
            logger.info("Bedrock provisioned throughput scan skipped in %s: %s", self.region, e)

        return findings

    def snapshot_volume_before_delete(self, volume_id: str) -> str:
        """Create a tagged pre-deletion safety snapshot for an EBS volume."""
        if not volume_id:
            raise ValueError("volume_id must not be empty")
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        snap_name = f"tuff-pre-delete-{volume_id}-{timestamp}"
        resp = self.client("ec2").create_snapshot(
            VolumeId=volume_id,
            Description=f"Tuff pre-deletion safety snapshot for {volume_id}",
            TagSpecifications=[
                {
                    "ResourceType": "snapshot",
                    "Tags": [
                        {"Key": "Name", "Value": snap_name},
                        {"Key": "CreatedBy", "Value": "tuff"},
                        {"Key": "SourceVolumeId", "Value": volume_id},
                    ],
                }
            ],
        )
        return resp.get("SnapshotId", "")

    def set_log_group_retention(self, log_group_name: str, retention_days: int = 30) -> str:
        """Apply a retention policy (in days) to a CloudWatch log group."""
        if not log_group_name:
            raise ValueError("log_group_name must not be empty")
        if retention_days <= 0:
            raise ValueError("retention_days must be positive")
        self.client("logs").put_retention_policy(
            logGroupName=log_group_name,
            retentionInDays=retention_days,
        )
        return f"Set retention policy to {retention_days} days on log group {log_group_name}."

    def release_elastic_ip(self, allocation_id: str) -> str:
        """Release an unattached Elastic IP address by AllocationId."""
        if not allocation_id:
            raise ValueError("allocation_id must not be empty")
        self.client("ec2").release_address(AllocationId=allocation_id)
        return f"Released Elastic IP {allocation_id}."

    def delete_nat_gateway(self, nat_gateway_id: str) -> str:
        """Delete an idle NAT Gateway by NatGatewayId."""
        if not nat_gateway_id:
            raise ValueError("nat_gateway_id must not be empty")
        self.client("ec2").delete_nat_gateway(NatGatewayId=nat_gateway_id)
        return f"Initiated deletion of NAT Gateway {nat_gateway_id}."

    def generate_least_privilege_policy_from_cloudtrail(
        self, principal_name: str, lookback_days: int = 30
    ) -> dict:
        """Synthesize a least-privilege IAM policy from CloudTrail events and validate it."""
        cloudtrail = self.client("cloudtrail")
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(days=lookback_days)

        events = []
        next_token = None
        for _ in range(3):
            kwargs: dict = {
                "StartTime": start_time,
                "EndTime": end_time,
                "MaxResults": 50,
            }
            if principal_name:
                kwargs["LookupAttributes"] = [
                    {"AttributeKey": "Username", "AttributeValue": principal_name}
                ]
            if next_token:
                kwargs["NextToken"] = next_token

            resp = cloudtrail.lookup_events(**kwargs)
            batch = resp.get("Events", [])
            events.extend(batch)
            next_token = resp.get("NextToken") if isinstance(resp, dict) else None
            if not isinstance(next_token, str) or not next_token or len(events) >= 150:
                break

        events = events[:150]
        actions = set()
        for ev in events:
            raw_ct = ev.get("CloudTrailEvent")
            ct_payload = {}
            if isinstance(raw_ct, str) and raw_ct.strip():
                try:
                    ct_payload = json.loads(raw_ct)
                except (ValueError, TypeError):
                    ct_payload = {}

            event_source = ct_payload.get("eventSource") or ev.get("EventSource") or ""
            event_name = ct_payload.get("eventName") or ev.get("EventName") or ""
            if event_source and event_name:
                service_prefix = event_source.split(".", 1)[0].lower()
                if service_prefix:
                    actions.add(f"{service_prefix}:{event_name}")

        sorted_actions = sorted(actions)
        statements = []
        if sorted_actions:
            statements.append({
                "Sid": "TuffCloudTrailLeastPrivilege",
                "Effect": "Allow",
                "Action": sorted_actions,
                "Resource": "*",
            })

        policy = {
            "Version": "2012-10-17",
            "Statement": statements,
        }

        validation_findings: list = []
        validation_status = "VALID"
        try:
            aa_client = self.client("accessanalyzer")
            val_resp = aa_client.validate_policy(
                policyDocument=json.dumps(policy),
                policyType="IDENTITY_POLICY",
            )
            validation_findings = val_resp.get("findings", [])
            if any(f.get("findingType") == "ERROR" for f in validation_findings):
                validation_status = "ERROR"
            elif validation_findings:
                validation_status = "WARNINGS"
            else:
                validation_status = "VALID"
        except (ClientError, BotoCoreError) as e:
            logger.info("Access Analyzer validate_policy unavailable: %s", e)
            validation_status = "UNAVAILABLE"

        return {
            "principal": principal_name,
            "events_analyzed": len(events),
            "actions_count": len(sorted_actions),
            "policy": policy,
            "validation_status": validation_status,
            "validation_findings": validation_findings,
        }

    def execute_full_scan(self, include_global: bool = False) -> list:
        """Run regional scanners, tolerating individual failures.

        Each scanner is isolated so that one denied IAM permission (for example
        no ``rds:DescribeDBInstances``) degrades that one check instead of
        wiping out the entire region's results.

        Account-global checks (S3) are opt-in via ``include_global`` so the
        analyze API can run them once per request rather than once per region.
        """
        scanners = [
            ("EC2 idle", self.scan_zombie_ec2),
            ("EC2 stopped", self.scan_stopped_ec2),
            ("EBS unattached", self.scan_zombie_ebs),
            ("VPC unused", self.scan_vpc),
            ("RDS idle", self.scan_rds),
            ("EC2 rightsizing", self.scan_scaling_candidates),
            ("NAT gateways", self.scan_nat_gateways),
            ("Elastic IPs", self.scan_elastic_ips),
            ("Aged EBS snapshots", self.scan_aged_snapshots),
            ("Idle load balancers", self.scan_idle_load_balancers),
            ("CloudWatch log retention", self.scan_cloudwatch_logs),
            ("Security group exposure", self.scan_open_security_groups),
            ("AI endpoints idle", self.scan_idle_ai_endpoints),
        ]
        if include_global:
            scanners.append(("S3 exposure", self.scan_public_s3))

        all_findings = []
        failures = []
        for label, scanner in scanners:
            try:
                all_findings.extend(scanner())
            except (ClientError, BotoCoreError) as e:
                logger.warning("%s scan failed in %s: %s", label, self.region, e)
                failures.append(label)
            except Exception as e:
                logger.exception("%s scan raised unexpectedly in %s: %s", label, self.region, e)
                failures.append(label)

        if failures and len(failures) == len(scanners):
            raise RuntimeError(
                f"Every check failed in {self.region}. Verify the credentials and IAM permissions."
            )

        self.last_failed_scanners = failures
        return self._deduplicate(all_findings)

    @staticmethod
    def _deduplicate(findings: list) -> list:
        """Collapse overlapping findings for the same resource.

        An under-used instance trips both the idle and the rightsizing check.
        Emitting both meant the dashboard listed the same instance twice and
        counted its savings twice, so only the more actionable one is kept:
        a genuinely idle instance should be stopped, not resized.
        """
        by_resource: dict = {}
        priority = {
            "Idle Instance": 3,
            "Stopped Instance": 2,
            "Scaling Candidate": 1,
            "Unmonitored Instance": 0,
        }

        for finding in findings:
            key = (finding["resource_id"], finding["resource_type"])
            existing = by_resource.get(key)
            if existing is None:
                by_resource[key] = finding
                continue
            if priority.get(finding["issue"], 0) > priority.get(existing["issue"], 0):
                by_resource[key] = finding

        return list(by_resource.values())


if __name__ == "__main__":
    import os
    from dotenv import load_dotenv
    load_dotenv()
    
    KEY = os.getenv("TEST_AWS_ACCESS_KEY")
    SECRET = os.getenv("TEST_AWS_SECRET_KEY")

    if KEY and SECRET:
        print("🚀 Testing AWSEngine scanning mechanisms...")
        engine = AWSEngine(aws_access_key=KEY, aws_secret_key=SECRET)
        report = engine.execute_full_scan(include_global=True)
        print(f"📊 Scan Complete. Found {len(report)} items needing attention.")
        import json
        print(json.dumps(report, indent=2))
    else:
        print("ℹ️ Set TEST_AWS_ACCESS_KEY and TEST_AWS_SECRET_KEY in your .env file to run a localized scan test.")
