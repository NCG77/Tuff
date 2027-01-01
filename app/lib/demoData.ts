import type {
  AlertConfig,
  Finding,
  ScanDriftSummary,
  TriggeredAlert,
} from "@/app/lib/types";

export interface DemoAccountSnapshot {
  findings: Finding[];
  driftSummary: ScanDriftSummary;
  alertConfigs: AlertConfig[];
  triggeredAlerts: TriggeredAlert[];
}

/**
 * Curated client-side demo dataset so new users can inspect Tuff findings,
 * KPI savings totals, remediation diffs, and drift summaries without AWS credentials.
 * Never persisted to backend databases or billed against user AI quotas.
 */
export const DEMO_FINDINGS: readonly Finding[] = [
  {
    uid: "demo:i-0a84c91f2e7b1102a:EC2 Idle Instance:us-east-1",
    id: "i-0a84c91f2e7b1102a",
    type: "EC2 Idle Instance",
    inst: "m5.2xlarge",
    region: "us-east-1",
    cur: "$280.32/mo",
    save: "$280.32/mo",
    cpu: "1.4%",
    severity: "high",
    priority: "high",
    actionable: true,
    reversible: true,
    explanation:
      "EC2 instance i-0a84c91f2e7b1102a (m5.2xlarge) averaged 1.4% CPU utilization and under 2 MB/day network I/O over the past 14 days.",
    business_impact:
      "Idle compute capacity is costing approximately $280.32/month ($3,363.84/year) with no active application traffic.",
    recommended_action:
      "Stop the instance during non-business hours or rightsize to a smaller instance family after confirming no scheduled batch jobs rely on it.",
    cli_command:
      "aws ec2 stop-instances --region us-east-1 --instance-ids i-0a84c91f2e7b1102a",
    terraform_diff: `resource "aws_instance" "analytics_worker" {\n-  instance_type = "m5.2xlarge"\n+  instance_type = "t3.medium"\n}`,
    metrics: {
      instance_type: "m5.2xlarge",
      suggested_type: "t3.medium",
      actionable: true,
    },
  },
  {
    uid: "demo:sg-09f4c21a771b004e1:Security Group Open SSH/RDP:eu-west-2",
    id: "sg-09f4c21a771b004e1",
    type: "Security Group Open Ingress",
    inst: "vpc-0b441f8e (port 22)",
    region: "eu-west-2",
    cur: "$0.00/mo",
    save: "$0.00/mo",
    cpu: "N/A",
    severity: "critical",
    priority: "high",
    actionable: true,
    reversible: true,
    explanation:
      "Security group sg-09f4c21a771b004e1 allows unrestricted TCP port 22 (SSH) ingress from 0.0.0.0/0.",
    business_impact:
      "Publicly exposed administrative ports increase the risk of automated brute-force attacks and unauthorized lateral movement.",
    recommended_action:
      "Revoke the 0.0.0.0/0 ingress rule on port 22 and migrate administrative access to AWS Systems Manager Session Manager or a restricted VPN CIDR.",
    cli_command:
      "aws ec2 revoke-security-group-ingress --region eu-west-2 --group-id sg-09f4c21a771b004e1 --protocol tcp --port 22 --cidr 0.0.0.0/0",
    terraform_diff: `resource "aws_vpc_security_group_ingress_rule" "ssh" {\n   security_group_id = "sg-09f4c21a771b004e1"\n-  cidr_ipv4         = "0.0.0.0/0"\n+  cidr_ipv4         = "10.0.0.0/8"\n   from_port         = 22\n   to_port           = 22\n   ip_protocol       = "tcp"\n}`,
    metrics: {
      actionable: true,
    },
  },
  {
    uid: "demo:acme-demo-public-exports:S3 Public Bucket:us-west-2",
    id: "acme-demo-public-exports",
    type: "S3 Public Bucket",
    inst: "S3 Standard",
    region: "us-west-2",
    cur: "$18.40/mo",
    save: "$0.00/mo",
    cpu: "N/A",
    severity: "critical",
    priority: "high",
    actionable: true,
    reversible: true,
    explanation:
      "S3 bucket acme-demo-public-exports has Block Public Access disabled and allows public read ACL evaluation.",
    business_impact:
      "Customer or internal export artifacts stored in this bucket may be readable from the public internet.",
    recommended_action:
      "Enable all four S3 Block Public Access settings on the bucket and enforce bucket-owner-enforced object ownership.",
    cli_command:
      "aws s3api put-public-access-block --bucket acme-demo-public-exports --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
    terraform_diff: `resource "aws_s3_bucket_public_access_block" "exports" {\n  bucket                  = "acme-demo-public-exports"\n  block_public_acls       = true\n  block_public_policy     = true\n  ignore_public_acls      = true\n  restrict_public_buckets = true\n}`,
    metrics: {
      actionable: true,
    },
  },
  {
    uid: "demo:db-staging-orders-01:RDS Idle Database:ap-northeast-1",
    id: "db-staging-orders-01",
    type: "RDS Idle Database",
    inst: "db.r6g.large (PostgreSQL)",
    region: "ap-northeast-1",
    cur: "$214.60/mo",
    save: "$214.60/mo",
    cpu: "0.8%",
    severity: "high",
    priority: "high",
    actionable: true,
    reversible: true,
    explanation:
      "RDS instance db-staging-orders-01 recorded zero active database connections and 0.8% average CPU over the last 7 days.",
    business_impact:
      "Running an unused staging database continuously wastes $214.60/month in compute and licensing overhead.",
    recommended_action:
      "Stop the RDS instance until the staging environment is needed, or snapshot and tear down ephemeral environments automatically.",
    cli_command:
      "aws rds stop-db-instance --region ap-northeast-1 --db-instance-identifier db-staging-orders-01",
    terraform_diff: `# Stop idle staging RDS instance outside active QA windows\n# aws_db_instance.staging_orders -> schedule stop or downsize to db.t4g.small`,
    metrics: {
      actionable: true,
    },
  },
  {
    uid: "demo:vol-0d71a43f91c22e801:Unattached EBS Volume:us-west-1",
    id: "vol-0d71a43f91c22e801",
    type: "Unattached EBS Volume",
    inst: "gp2 · 500 GiB",
    region: "us-west-1",
    cur: "$50.00/mo",
    save: "$50.00/mo",
    cpu: "N/A",
    severity: "medium",
    priority: "medium",
    actionable: true,
    reversible: false,
    explanation:
      "EBS volume vol-0d71a43f91c22e801 (500 GiB gp2) has been in the 'available' (unattached) state for 42 days.",
    business_impact:
      "Orphaned block storage continues accruing $50.00/month with no attached compute instance.",
    recommended_action:
      "Create a final EBS snapshot for archival if needed, then delete the unattached volume.",
    cli_command:
      "aws ec2 delete-volume --region us-west-1 --volume-id vol-0d71a43f91c22e801",
    terraform_diff: `- resource "aws_ebs_volume" "orphaned_data" {\n-   availability_zone = "us-west-1a"\n-   size              = 500\n-   type              = "gp2"\n- }`,
    metrics: {
      actionable: true,
    },
  },
  {
    uid: "demo:nat-0c52e81b4a90d312f:Idle NAT Gateway:ap-southeast-2",
    id: "nat-0c52e81b4a90d312f",
    type: "Idle NAT Gateway",
    inst: "NAT Gateway",
    region: "ap-southeast-2",
    cur: "$32.85/mo",
    save: "$32.85/mo",
    cpu: "N/A",
    severity: "medium",
    priority: "medium",
    actionable: true,
    reversible: false,
    explanation:
      "NAT Gateway nat-0c52e81b4a90d312f processed 0 bytes outbound and 0 active connections over the last 14 days.",
    business_impact:
      "Unused NAT Gateways incur fixed hourly charges of ~$32.85/month each even with zero traffic.",
    recommended_action:
      "Verify no private subnet route tables depend on this gateway, then delete the NAT Gateway and release its Elastic IP.",
    cli_command:
      "aws ec2 delete-nat-gateway --region ap-southeast-2 --nat-gateway-id nat-0c52e81b4a90d312f",
    terraform_diff: `- resource "aws_nat_gateway" "unused_private_az2" {\n-   allocation_id = "eipalloc-0123456789abcdef0"\n-   subnet_id     = "subnet-0987654321fedcba0"\n- }`,
    metrics: {
      actionable: true,
    },
  },
  {
    uid: "demo:i-0f12b74c66d8e9012:EC2 Scaling Opportunity:ca-central-1",
    id: "i-0f12b74c66d8e9012",
    type: "EC2 Scaling Opportunity",
    inst: "c6i.xlarge",
    region: "ca-central-1",
    cur: "$124.10/mo",
    save: "$62.05/mo",
    cpu: "8.2%",
    severity: "medium",
    priority: "medium",
    actionable: true,
    reversible: true,
    explanation:
      "EC2 instance i-0f12b74c66d8e9012 (c6i.xlarge) has peak CPU below 18% and average CPU at 8.2% over 14 days.",
    business_impact:
      "Over-provisioned compute sizing adds $62.05/month in avoidable EC2 spend.",
    recommended_action:
      "Downsize instance type from c6i.xlarge to c6i.large during a planned maintenance window.",
    cli_command:
      "aws ec2 modify-instance-attribute --region ca-central-1 --instance-id i-0f12b74c66d8e9012 --instance-type '{\"Value\":\"c6i.large\"}'",
    terraform_diff: `resource "aws_instance" "api_node" {\n-  instance_type = "c6i.xlarge"\n+  instance_type = "c6i.large"\n}`,
    metrics: {
      instance_type: "c6i.xlarge",
      suggested_type: "c6i.large",
      actionable: true,
    },
  },
];

export const DEMO_DRIFT_SUMMARY: ScanDriftSummary = {
  has_comparison: true,
  latest_scan_id: "demo-scan-latest",
  previous_scan_id: "demo-scan-prev",
  latest_timestamp: "2026-06-05T14:30:00Z",
  previous_timestamp: "2026-05-29T14:30:00Z",
  new_findings_count: 2,
  resolved_findings_count: 1,
  new_security_drift_count: 1,
  latest_monthly_waste: 639.82,
  previous_monthly_waste: 557.0,
  waste_delta: 82.82,
  new_findings: [
    {
      id: "sg-09f4c21a771b004e1",
      type: "Security Group Open Ingress",
      region: "eu-west-2",
      severity: "critical",
      save: "$0.00/mo",
    },
    {
      id: "nat-0c52e81b4a90d312f",
      type: "Idle NAT Gateway",
      region: "ap-southeast-2",
      severity: "medium",
      save: "$32.85/mo",
    },
  ],
  resolved_findings: [
    {
      id: "vol-08ab23e1f41099c3d",
      type: "Unattached EBS Volume",
      region: "us-east-1",
      severity: "medium",
      save: "$24.00/mo",
    },
  ],
  new_security_drift: [
    {
      id: "sg-09f4c21a771b004e1",
      type: "Security Group Open Ingress",
      region: "eu-west-2",
      severity: "critical",
      save: "$0.00/mo",
    },
  ],
};

export const DEMO_ALERT_CONFIGS: readonly AlertConfig[] = [
  {
    id: "demo-alert-ec2-cpu",
    resourceType: "EC2",
    metric: "cpu",
    threshold: 5,
    thresholdType: "below",
    created_at: "2026-05-20T10:00:00Z",
  },
  {
    id: "demo-alert-rds-save",
    resourceType: "RDS",
    metric: "save",
    threshold: 150,
    thresholdType: "above",
    created_at: "2026-05-22T15:15:00Z",
  },
];

export const DEMO_TRIGGERED_ALERTS: readonly TriggeredAlert[] = [
  {
    id: "demo-trig-1",
    configId: "demo-alert-ec2-cpu",
    resourceId: "i-0a84c91f2e7b1102a",
    resourceType: "EC2 Idle Instance",
    metric: "cpu",
    value: 1.4,
    threshold: 5,
    condition: "below",
    timestamp: "2026-06-05T14:30:00Z",
  },
  {
    id: "demo-trig-2",
    configId: "demo-alert-rds-save",
    resourceId: "db-staging-orders-01",
    resourceType: "RDS Idle Database",
    metric: "save",
    value: 214.6,
    threshold: 150,
    condition: "above",
    timestamp: "2026-06-05T14:30:00Z",
  },
];

export function getDemoAccountSnapshot(): DemoAccountSnapshot {
  return {
    findings: DEMO_FINDINGS.map((finding) => ({
      ...finding,
      metrics: finding.metrics ? { ...finding.metrics } : undefined,
    })),
    driftSummary: {
      ...DEMO_DRIFT_SUMMARY,
      new_findings: DEMO_DRIFT_SUMMARY.new_findings.map((item) => ({ ...item })),
      resolved_findings: DEMO_DRIFT_SUMMARY.resolved_findings.map((item) => ({ ...item })),
      new_security_drift: DEMO_DRIFT_SUMMARY.new_security_drift?.map((item) => ({ ...item })),
    },
    alertConfigs: DEMO_ALERT_CONFIGS.map((cfg) => ({ ...cfg })),
    triggeredAlerts: DEMO_TRIGGERED_ALERTS.map((alert) => ({ ...alert })),
  };
}
