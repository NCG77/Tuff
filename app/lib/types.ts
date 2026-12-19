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
}

/** Server-provisioned AWS onboarding payload including `ExternalId` and CloudFormation Quick-Create metadata. */
export interface AwsOnboardingData {
  external_id: string;
  tuff_aws_account_id: string;
  onboarding_configured?: boolean;
  cloudformation_template: string;
  quick_create_url: string;
  connections: AwsConnectionItem[];
}

/** Outbound Slack or Discord webhook notification channel registered via `/api/integrations/notifications`. */
export interface NotificationChannel {
  id: string | number;
  channel_type: "slack" | "discord" | "email" | string;
  webhook_url: string;
  enabled: boolean;
  created_at?: string;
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
}

/** Individual finding summary entry inside a scan-over-scan drift comparison. */
export interface ScanDriftFindingItem {
  id?: string;
  resource_id?: string;
  type?: string;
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
}

export interface AlertConfig {
  id: string;
  resourceType: string;
  metric: string;
  threshold: number;
  thresholdType: string;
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
  timestamp: string;
}

export interface ActionRecord {
  id: string;
  resourceId: string;
  action: string;
  type: string;
  timestamp: string;
}
