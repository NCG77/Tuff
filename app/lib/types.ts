export type DashboardTab = "all" | "cost" | "security" | "logs" | "alerts" | "help";

export interface Finding {
  /**
   * Unique key for this finding. One AWS resource can raise several findings
   * (an under-used instance is both idle and a rightsizing candidate), so the
   * resource id alone is not enough to track approve/dismiss state.
   */
  uid: string;
  /** The AWS resource id, used for display and for remediation calls. */
  id: string;
  type: string;
  inst: string;
  region: string;
  cur: string;
  save: string;
  cpu: string;
  severity?: string;
  explanation?: string;
  business_impact?: string;
  recommended_action?: string;
  priority?: string;
  requires_upgrade?: boolean;
  /** False when Tuff must not offer Approve (e.g. default VPC). */
  actionable?: boolean;
  /** Human-readable blockers that prevent safe remediation. */
  blocking_dependencies?: string[];
  remediation_mode?: string;
  cli_command?: string;
  terraform_diff?: string;
  reversible?: boolean;
  metrics?: {
    suggested_type?: string;
    instance_type?: string;
    actionable?: boolean;
    blocking_dependencies?: string[];
    cleanup_items?: string[];
    remediation_mode?: string;
    is_default?: boolean;
    [key: string]: unknown;
  };
}

/** Saved cross-account IAM role connection returned by `/api/aws/onboarding` and `/api/aws/connection`. */
export interface AwsConnectionItem {
  id?: number | string;
  role_arn: string;
  region: string;
  account_alias?: string | null;
  external_id?: string;
  is_default?: boolean;
  webhook_configured?: boolean;
  webhook_topic_arn?: string | null;
  webhook_created_at?: string | null;
}

/** Server-provisioned AWS onboarding payload including `ExternalId`, CloudFormation, and Terraform HCL metadata. */
export interface AwsOnboardingData {
  external_id: string;
  tuff_aws_account_id: string;
  onboarding_configured?: boolean;
  cloudformation_template: string;
  terraform_module?: string;
  quick_create_url: string;
  connections: AwsConnectionItem[];
}

/** Outbound Slack, Discord, or Email notification channel registered via `/api/integrations/notifications`. */
export interface NotificationChannel {
  id: string | number;
  channel_type: "slack" | "discord" | "email";
  webhook_url_preview?: string;
  /** @deprecated Backend no longer returns raw webhook URLs; use `webhook_url_preview`. */
  webhook_url?: string;
  enabled: boolean;
  connection_id?: number | string | null;
  role_arn?: string | null;
  created_at?: string;
}

/** Self-serve scheduled scan entry managed via `/api/schedules`. */
export interface ScanSchedule {
  id: number | string;
  connection_id?: number | null;
  cadence: "daily" | "weekly" | string;
  regions: string[];
  use_ai?: boolean;
  send_digest?: boolean;
  enabled?: boolean;
  last_run_at?: string | null;
  next_run_at?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
}

/** Preflight confirmation returned by `POST /api/execute/confirm`. */
export interface ExecuteConfirmation {
  confirmation_token: string;
  resource_id?: string;
  region?: string;
  action_type?: string;
  target_type?: string | null;
  is_destructive: boolean;
  snapshot_available?: boolean;
  warning?: string;
  rollback_note?: string;
  expires_at?: string;
  dry_run_artifacts?: {
    cli_command?: string;
    terraform_diff?: string;
    [key: string]: unknown;
  };
}

/** Asynchronous remediation job returned by `POST /api/execute` (202) and `GET /api/execute/jobs/{id}`. */
export interface RemediationJob {
  job_id: string;
  status: string;
  message?: string;
  resource_id?: string;
  region?: string;
  action_type?: string;
  target_type?: string | null;
  created_at?: string;
  updated_at?: string;
}

/** Per-account rollup item returned by `GET /api/portfolio/summary` (Agency tier). */
export interface PortfolioAccountSummary {
  connection_id?: number | string;
  account_alias?: string | null;
  role_arn?: string;
  region?: string;
  findings_count?: number;
  monthly_waste?: number;
  security_drift_count?: number;
  last_scan_at?: string | null;
  last_scan_status?: string | null;
}

/** Cross-account portfolio summary returned by `GET /api/portfolio/summary` (Agency tier). */
export interface PortfolioSummary {
  accounts_count: number;
  total_findings: number;
  total_monthly_waste: number;
  total_security_drift: number;
  accounts: PortfolioAccountSummary[];
}

/** Single finding returned by AWS IAM Access Analyzer `validate_policy`. */
export interface AccessAnalyzerValidationFinding {
  findingType?: string;
  issueCode?: string;
  findingDetails?: string;
  learnMoreLink?: string;
  [key: string]: unknown;
}

/** CloudTrail-synthesized least-privilege IAM policy and Access Analyzer validation result from `/api/iam/least-privilege`. */
export interface LeastPrivilegeResult {
  principal: string;
  events_analyzed: number;
  actions_count: number;
  policy: Record<string, unknown>;
  validation_status: string;
  validation_findings: AccessAnalyzerValidationFinding[];
}

/** Plan-level feature and quota entitlements returned by `/api/user/sync` and `/api/me/bootstrap`. */
export interface TierEntitlements {
  max_aws_accounts: number;
  ai_explanations_per_month: number;
  github_pr: boolean;
  audit_reports: boolean;
  cloudtrail_iam: boolean;
  drift_history?: boolean;
  alerts?: boolean;
  scheduled_scans?: boolean;
  notifications?: boolean;
  destructive_remediation?: boolean;
  white_label_reports?: boolean;
  portfolio_rollup?: boolean;
}

/** Individual finding summary entry inside a scan-over-scan drift comparison. */
export interface ScanDriftFindingItem {
  id?: string;
  resource_id?: string;
  type?: string;
  res_type?: string;
  issue?: string;
  region?: string;
  severity?: string;
  save?: string | number;
  [key: string]: unknown;
}

/** Scan-over-scan security drift and monthly waste delta from `/api/scans/drift`. */
export interface ScanDriftSummary {
  has_comparison: boolean;
  latest_scan_id: string | null;
  previous_scan_id: string | null;
  latest_timestamp: string | null;
  previous_timestamp: string | null;
  new_findings_count: number;
  resolved_findings_count: number;
  new_security_drift_count: number;
  latest_monthly_waste: number;
  previous_monthly_waste: number;
  waste_delta: number;
  new_findings: ScanDriftFindingItem[];
  resolved_findings: ScanDriftFindingItem[];
  new_security_drift?: ScanDriftFindingItem[];
}

export type DriftSummary = ScanDriftSummary;

export const ALERT_RESOURCE_TYPES = [
  { value: "EC2", label: "EC2 Instances" },
  { value: "Volume", label: "EBS Volumes" },
  { value: "S3", label: "S3 Buckets" },
  { value: "VPC", label: "VPCs" },
  { value: "RDS", label: "RDS Databases" },
  { value: "NAT", label: "NAT Gateways" },
  { value: "Elastic IP", label: "Elastic IPs" },
  { value: "Snapshot", label: "Aged Snapshots" },
  { value: "Load Balancer", label: "Load Balancers" },
  { value: "Log", label: "CloudWatch Logs" },
  { value: "Security Group", label: "Security Groups" },
  { value: "AI Endpoint", label: "AI Endpoints (SageMaker / Bedrock)" },
] as const;

export interface AlertConfig {
  id: string;
  resourceType: string;
  metric: string;
  threshold: number;
  thresholdType: string;
  connection_id?: number | string | null;
  role_arn?: string | null;
  created_at?: string;
}

export interface TriggeredAlert {
  id: string | number;
  configId: string;
  resourceId: string;
  resourceType: string;
  metric: string;
  value: number;
  threshold: number;
  condition: string;
  connection_id?: number | string | null;
  role_arn?: string | null;
  timestamp: string;
}

export interface ActionRecord {
  id: string;
  resourceId: string;
  action: string;
  type: string;
  timestamp: string;
  reason?: string | null;
  expires_at?: string | null;
  connection_id?: number | string | null;
  role_arn?: string | null;
}

/** Backend action-log entry shape returned by `/api/action-logs`. */
export interface ActionLog {
  id: string;
  resource_id: string;
  action: string;
  type: string;
  timestamp: string;
  reason?: string | null;
  expires_at?: string | null;
  connection_id?: number | string | null;
  role_arn?: string | null;
}

/** Active suppression computed from the latest ActionLog entry per (user, connection, resource_id, resource_type). */
export interface SuppressionRecord {
  id?: string;
  resource_id: string;
  resource_type: string;
  action: "Dismissed" | "Snoozed";
  reason?: string | null;
  expires_at?: string | null;
  timestamp?: string | null;
  connection_id?: number | null;
}

/** Post-action toast payload allowing immediate one-click Undo of a dismiss or snooze. */
export interface UndoToastState {
  resourceId: string;
  resourceType: string;
  action: "Dismissed" | "Snoozed";
  durationDays?: 7 | 30 | 90;
  expiresAt?: string | null;
  reason?: string | null;
}

/** Infrastructure scan log entry returned by `GET /api/logs/infrastructure`. */
export interface InfrastructureLogItem {
  scan_id: string;
  region: string;
  findings_count: number;
  status: string;
  timestamp: string;
  error?: string | null;
}

/** Execution audit log entry returned by `GET /api/logs/execution`. */
export interface ExecutionLogItem {
  id: string | number;
  resource_id: string;
  action_type: string;
  status: string;
  result?: string | Record<string, unknown> | null;
  timestamp: string;
}

/** Dry-run remediation preview artifact returned by `POST /api/execute` when `dry_run=true`. */
export interface DryRunArtifact {
  uid: string;
  resourceId: string;
  actionType: string;
  message: string;
  cli_command?: string;
  terraform_diff?: string;
  timestamp: string;
}
