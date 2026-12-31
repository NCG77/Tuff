import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import styles from "@/app/src/main_page/page.module.css";
import TabFilters from "@/app/components/TabFilters";
import CodeDrawer, { generateTerraformFallback } from "@/app/components/CodeDrawer";
import ReportBuilderModal from "@/app/components/ReportBuilderModal";
import DriftDrawer from "@/app/components/DriftDrawer";
import { useAuth } from "@/app/context/AuthContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatCurrency } from "@/app/lib/format";
import {
  getDevSessionKeys,
  getPreferredRegion,
  loadAwsConnection,
} from "@/app/lib/credentials";
import type {
  DashboardTab,
  DryRunArtifact,
  ExecuteConfirmation,
  Finding,
  LeastPrivilegeResult,
  RemediationJob,
  ScanDriftSummary,
  TierEntitlements,
} from "@/app/lib/types";

export interface ApproveOptions {
  actionTypeOverride?: string;
  targetTypeOverride?: string;
  dryRun?: boolean;
  confirmationToken?: string;
  confirmResourceId?: string;
}

interface FindingsPanelProps {
  findings: Finding[];
  dismissed: Set<string>;
  approved: Set<string>;
  selectedFinding: Finding | null;
  activeTab: DashboardTab;
  onSelectFinding: (finding: Finding | null) => void;
  onApprove: (
    uid: string,
    actionTypeOverride?: string,
    targetTypeOverride?: string,
    dryRun?: boolean,
    confirmationToken?: string,
    confirmResourceId?: string,
  ) => void;
  onDismiss: (uid: string, finding: Finding) => void;
  setActiveTab: (tab: DashboardTab) => void;
  onScanAgain?: () => void;
  onUpgradeClick?: () => void;
  driftSummary?: ScanDriftSummary | null;
  entitlements?: TierEntitlements | null;
  defaultAccountAlias?: string;
  dryRunArtifacts?: Record<string, DryRunArtifact>;
  activeJobs?: Record<string, RemediationJob>;
  defaultActionForFinding?: (finding: Finding) => string;
  onDriftItemSnoozed?: (payload: {
    resourceId: string;
    resourceType: string;
    action: string;
    reason?: string;
    expiresAt: string;
  }) => void;
}

const COST_TYPE_MARKERS = [
  "ec2",
  "volume",
  "rds",
  "scaling",
  "vpc",
  "nat",
  "elastic ip",
  "elastic_ip",
  "snapshot",
  "load balancer",
  "load_balancer",
  "log",
  "log_group",
  "sagemaker",
  "bedrock",
  "ai endpoint",
  "ai_endpoint",
];
const SECURITY_TYPE_MARKERS = ["s3", "iam", "security group", "security_group"];

function isSecurityGroupFinding(finding: Finding): boolean {
  const lower = finding.type.toLowerCase();
  return lower.includes("security group") || lower.includes("security_group");
}

function isCostFinding(finding: Finding): boolean {
  const lower = finding.type.toLowerCase();
  return COST_TYPE_MARKERS.some((t) => lower.includes(t));
}

function isSecurityFinding(finding: Finding): boolean {
  const lower = finding.type.toLowerCase();
  return SECURITY_TYPE_MARKERS.some((t) => lower.includes(t));
}

/** Human-readable description of what approving a finding will actually do. */
function actionSummary(finding: Finding): string {
  const type = finding.type;
  const lower = type.toLowerCase();
  if (lower.includes("security group") || lower.includes("security_group")) {
    return `revoke public 0.0.0.0/0 ingress rule(s) on security group ${finding.id}`;
  }
  if (
    lower.includes("sagemaker") ||
    lower.includes("bedrock") ||
    lower.includes("ai endpoint") ||
    lower.includes("ai_endpoint")
  ) {
    return `decommission idle AI endpoint ${finding.id}`;
  }
  if (lower.includes("nat")) return `delete idle NAT Gateway ${finding.id}`;
  if (lower.includes("elastic ip") || lower.includes("elastic_ip")) {
    return `release unattached Elastic IP ${finding.id}`;
  }
  if (lower.includes("snapshot")) return `delete aged EBS snapshot ${finding.id}`;
  if (lower.includes("load balancer") || lower.includes("load_balancer")) {
    return `decommission idle load balancer ${finding.id}`;
  }
  if (lower.includes("log")) {
    return `apply a 30-day retention policy to log group ${finding.id}`;
  }
  if (type.includes("Volume")) return `permanently delete volume ${finding.id}`;
  if (type.includes("S3")) return `block all public access on bucket ${finding.id}`;
  if (type.includes("Scaling"))
    return `stop ${finding.id}, resize it to ${finding.metrics?.suggested_type ?? "t3.micro"}, and start it again`;
  if (type.includes("RDS")) return `stop database ${finding.id}`;
  if (type.includes("VPC")) {
    const cleanup = (finding.metrics?.cleanup_items as string[] | undefined) || [];
    if (cleanup.length) {
      return `run ordered cleanup (${cleanup.join(", ")}) then delete VPC ${finding.id}`;
    }
    return `delete VPC ${finding.id}`;
  }
  if (type.includes("Stopped")) return `permanently terminate stopped instance ${finding.id}`;
  if (type.includes("Unmonitored")) return `stop instance ${finding.id} after you confirm it is unused`;
  return `stop instance ${finding.id}`;
}

const DESTRUCTIVE_TYPE_MARKERS = [
  "volume",
  "vpc",
  "stopped",
  "nat",
  "snapshot",
  "elastic ip",
  "elastic_ip",
  "load balancer",
  "load_balancer",
  "sagemaker",
  "bedrock",
  "ai endpoint",
  "ai_endpoint",
] as const;

const EMPTY_BLOCKERS: readonly string[] = [];
const VIRTUAL_ROW_ESTIMATE_PX = 68;
const VIRTUAL_ROW_OVERSCAN = 6;
const VIRTUAL_ROW_GAP = 8;
const INITIAL_VIEWPORT_RECT = { width: 1000, height: 600 } as const;

export function isDestructive(finding: Finding): boolean {
  if (finding.reversible === false) return true;
  const lower = finding.type.toLowerCase();
  return DESTRUCTIVE_TYPE_MARKERS.some((t) => lower.includes(t));
}

export function computeFindingCounts(visibleFindings: Finding[]): {
  costCount: number;
  securityCount: number;
  allCount: number;
} {
  let costCount = 0;
  let securityCount = 0;
  for (const finding of visibleFindings) {
    if (isCostFinding(finding)) costCount += 1;
    if (isSecurityFinding(finding)) securityCount += 1;
  }
  return {
    costCount,
    securityCount,
    allCount: visibleFindings.length,
  };
}

function isSnapshotFinding(finding: Finding): boolean {
  return finding.type.toLowerCase().includes("snapshot");
}

function isActionable(finding: Finding): boolean {
  if (finding.requires_upgrade) return false;
  if (finding.actionable === false) return false;
  if (finding.metrics?.actionable === false) return false;
  if (isSnapshotFinding(finding)) return false;
  return true;
}

function inferActionType(finding: Finding): string {
  const type = finding.type || "";
  const lower = type.toLowerCase();
  if (lower.includes("security group") || lower.includes("security_group")) {
    return "revoke_sg_ingress";
  }
  if (lower.includes("log")) return "set_log_retention";
  if (lower.includes("elastic ip") || lower.includes("elastic_ip")) return "release_eip";
  if (lower.includes("nat")) return "delete_nat_gateway";
  if (type.includes("Volume")) return "delete_volume";
  if (type.includes("S3")) return "secure_s3";
  if (type.includes("Scaling")) return "scale_instance";
  if (type.includes("RDS")) return "stop_rds";
  if (type.includes("VPC")) return "delete_vpc";
  if (type.includes("Stopped")) return "delete_instance";
  return "stop_instance";
}

function blockerLines(finding: Finding): string[] {
  const fromFinding = finding.blocking_dependencies || [];
  const fromMetrics = (finding.metrics?.blocking_dependencies as string[] | undefined) || [];
  return fromFinding.length ? fromFinding : fromMetrics;
}

function approveButtonLabel(finding: Finding): string {
  const lower = finding.type.toLowerCase();
  if (isSecurityGroupFinding(finding)) return "Revoke public rule";
  if (finding.type.includes("Scaling")) {
    return `Scale to ${finding.metrics?.suggested_type || "t3.micro"}`;
  }
  if (finding.type.includes("VPC")) return "Approve cleanup";
  if (lower.includes("log")) return "Set 30d retention";
  if (lower.includes("elastic ip") || lower.includes("elastic_ip")) return "Release EIP";
  if (lower.includes("nat")) return "Delete NAT";
  return "Approve";
}

function buildFallbackPrDiff(finding: Finding): string {
  if (finding.terraform_diff?.trim()) return finding.terraform_diff.trim();
  return generateTerraformFallback(finding);
}

type AuthUser = ReturnType<typeof useAuth>["user"];

export interface ConfirmationState {
  finding: Finding;
  actionType: string;
  targetType?: string;
  message: string;
  loading: boolean;
  error: string | null;
  preflight: ExecuteConfirmation | null;
}

export interface FindingRowProps {
  finding: Finding;
  activeJob?: RemediationJob;
  isApproved: boolean;
  canRunDestructive: boolean;
  onSelect: (finding: Finding) => void;
  onRequestApproval: (finding: Finding, actionType?: string, targetType?: string) => void;
  onDismiss: (uid: string, finding: Finding) => void;
}

export const FindingRow = memo(function FindingRow({
  finding,
  activeJob,
  isApproved,
  canRunDestructive,
  onSelect,
  onRequestApproval,
  onDismiss,
}: FindingRowProps) {
  const actionable = isActionable(finding);
  const destructive = actionable ? isDestructive(finding) : false;
  const snapshot = actionable ? false : isSnapshotFinding(finding);
  const blockers = actionable || snapshot ? EMPTY_BLOCKERS : blockerLines(finding);

  return (
    <div
      className={styles.findingRow}
      onClick={() => onSelect(finding)}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onSelect(finding);
        }
      }}
      aria-label={`${finding.type} on ${finding.id}`}
    >
      <div className={styles.findingIdWrapper}>
        <div className={styles.findingId}>{finding.id}</div>
        <div className={styles.findingInst}>{finding.inst}</div>
      </div>
      <div>
        <span className={styles.badge}>{finding.type}</span>
      </div>
      <div className={styles.findingRegion} data-label="Region">
        {finding.region}
      </div>
      <div className={styles.findingCost} data-label="Cost">
        {finding.cur}
      </div>
      <div className={styles.findingSave} data-label="Savings">
        {finding.save}
      </div>
      <div className={styles.findingCpu} data-label="CPU">
        {finding.cpu}
      </div>
      <div className={styles.actionButtons} onClick={(e) => e.stopPropagation()}>
        {activeJob ? (
          <span className={styles.executingStatus}>
            ⚙ {activeJob.status.toUpperCase()}…
          </span>
        ) : isApproved ? (
          <span className={styles.executingStatus}>⚙ EXECUTING...</span>
        ) : (
          <>
            {actionable ? (
              <button
                type="button"
                className={styles.approveBtn}
                onClick={() => onRequestApproval(finding)}
                title={
                  destructive && !canRunDestructive
                    ? "Requires Startup or Agency plan"
                    : `Tuff will ${actionSummary(finding)}`
                }
              >
                {approveButtonLabel(finding)}
                {destructive && !canRunDestructive ? " (Startup+)" : ""}
              </button>
            ) : (
              <span
                title={
                  snapshot
                    ? "Manual review only — verify AMI/backup dependencies before deleting snapshots"
                    : blockers.length
                      ? `Blocked: ${blockers.join(", ")}`
                      : "Informational only — Tuff will not change this resource"
                }
                className={styles.statusLabel}
              >
                {snapshot
                  ? "Manual review"
                  : finding.metrics?.is_default || finding.remediation_mode === "informational"
                    ? "Info only"
                    : "Blocked"}
              </span>
            )}
            {actionable && finding.type.includes("EC2") && (
              <select
                aria-label={`Choose another action for ${finding.id}`}
                className={styles.moreActionsSelect}
                defaultValue=""
                onChange={(e) => {
                  const val = e.target.value;
                  e.target.value = "";
                  if (!val) return;
                  if (val === "delete") {
                    onRequestApproval(finding, "delete_instance");
                  } else {
                    onRequestApproval(finding, "scale_instance", val);
                  }
                }}
              >
                <option value="">More actions…</option>
                <option value="t3.nano">Resize to t3.nano</option>
                <option value="t3.micro">Resize to t3.micro</option>
                <option value="t3.small">Resize to t3.small</option>
                <option value="t3.medium">Resize to t3.medium</option>
                <option value="t3.large">Resize to t3.large</option>
                <option value="delete">Terminate instance</option>
              </select>
            )}
            <button
              type="button"
              className={styles.dismissBtn}
              onClick={() => onDismiss(finding.uid, finding)}
              aria-label={`Dismiss finding for ${finding.id}`}
              title="Dismiss this finding"
            >
              ✕
            </button>
          </>
        )}
      </div>
    </div>
  );
});

export interface ConfirmationModalProps {
  confirmation: ConfirmationState;
  onClose: () => void;
  onConfirm: (
    uid: string,
    actionType: string,
    targetType: string | undefined,
    confirmationToken: string,
    confirmResourceId?: string,
  ) => void;
}

export const ConfirmationModal = memo(function ConfirmationModal({
  confirmation,
  onClose,
  onConfirm,
}: ConfirmationModalProps) {
  const [typedResourceId, setTypedResourceId] = useState("");

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const preflight = confirmation.preflight;
  const requiresTypedId = Boolean(preflight?.is_destructive);
  const matchesTypedId =
    !requiresTypedId || typedResourceId.trim() === confirmation.finding.id;
  const canProceed =
    !confirmation.loading &&
    !confirmation.error &&
    Boolean(preflight?.confirmation_token) &&
    matchesTypedId;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-title"
      className={styles.confirmOverlay}
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className={styles.confirmDialog}
      >
        <h3 id="confirm-title" className={styles.confirmTitle}>
          {requiresTypedId ? "Confirm Destructive Action" : "Confirm Remediation"}
        </h3>
        <p className={styles.confirmMessage}>{confirmation.message}</p>

        {confirmation.loading && (
          <p role="status" className={styles.statMuted}>
            Running read-only preflight check…
          </p>
        )}

        {confirmation.error && (
          <p role="alert" className={styles.awsError}>
            {confirmation.error}
          </p>
        )}

        {preflight && (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.65rem", marginBottom: "1rem" }}>
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              <span className={styles.badge}>
                {preflight.is_destructive ? "Destructive" : "Reversible"}
              </span>
              <span className={styles.badge}>
                {preflight.snapshot_available ? "Snapshot available" : "No automatic snapshot"}
              </span>
            </div>

            {preflight.warning && (
              <div className={`${styles.insightBox} ${styles.insightBoxDanger}`} style={{ margin: 0 }}>
                <div className={`${styles.insightLabel} ${styles.insightLabelDanger}`}>Warning</div>
                <p className={styles.insightText}>{preflight.warning}</p>
              </div>
            )}

            {preflight.rollback_note && (
              <div className={styles.insightBox} style={{ margin: 0 }}>
                <div className={styles.insightLabel}>Rollback Note</div>
                <p className={styles.insightText}>{preflight.rollback_note}</p>
              </div>
            )}

            {requiresTypedId && (
              <div className={styles.formGroup}>
                <label htmlFor="confirm-resource-id-input">
                  Type <code>{confirmation.finding.id}</code> to confirm
                </label>
                <input
                  id="confirm-resource-id-input"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  value={typedResourceId}
                  onChange={(e) => setTypedResourceId(e.target.value)}
                  placeholder={confirmation.finding.id}
                  className={styles.formInput}
                />
              </div>
            )}
          </div>
        )}

        <div className={styles.confirmActions}>
          <button
            type="button"
            onClick={onClose}
            className={styles.confirmCancelBtn}
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!canProceed}
            onClick={() => {
              if (!preflight?.confirmation_token) return;
              onConfirm(
                confirmation.finding.uid,
                confirmation.actionType,
                confirmation.targetType,
                preflight.confirmation_token,
                requiresTypedId ? typedResourceId.trim() : undefined,
              );
            }}
            className={styles.confirmProceedBtn}
          >
            {requiresTypedId ? "Confirm & Execute" : "Yes, continue"}
          </button>
        </div>
      </div>
    </div>
  );
});

export interface GithubPrDrawerProps {
  finding: Finding;
  user: AuthUser;
}

export const GithubPrDrawer = memo(function GithubPrDrawer({
  finding,
  user,
}: GithubPrDrawerProps) {
  const [prRepo, setPrRepo] = useState("");
  const [prBaseBranch, setPrBaseBranch] = useState("main");
  const [prFilePath, setPrFilePath] = useState("infra/main.tf");
  const [prTitle, setPrTitle] = useState(
    () => `chore(tuff): remediate ${finding.type} on ${finding.id}`,
  );
  const [prToken, setPrToken] = useState("");
  const [submittingPr, setSubmittingPr] = useState(false);
  const [prError, setPrError] = useState<string | null>(null);
  const [prSuccessUrl, setPrSuccessUrl] = useState<string | null>(null);
  const [prSuccessMsg, setPrSuccessMsg] = useState<string | null>(null);

  // Clear sensitive GitHub PAT when drawer closes or unmounts.
  useEffect(() => {
    return () => {
      setPrToken("");
    };
  }, []);

  const handleCreateGithubPr = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;

    if (!prRepo.trim() || !prFilePath.trim() || !prToken.trim()) {
      setPrError("Repository, file path, and GitHub token are required.");
      return;
    }

    setSubmittingPr(true);
    setPrError(null);
    setPrSuccessUrl(null);
    setPrSuccessMsg(null);

    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.githubPr, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          repo: prRepo.trim(),
          base_branch: prBaseBranch.trim() || "main",
          file_path: prFilePath.trim(),
          terraform_diff: buildFallbackPrDiff(finding),
          title: prTitle.trim() || `chore(tuff): remediate ${finding.id}`,
          github_token: prToken.trim(),
        }),
      });

      if (!res.ok) {
        setPrError(await extractErrorMessage(res, "Could not create GitHub Pull Request."));
        return;
      }

      const data = await res.json();
      const prLink = data.pr_url || data.html_url || data.url || null;
      setPrSuccessUrl(typeof prLink === "string" ? prLink : null);
      setPrSuccessMsg(data.message || "Pull Request created successfully.");
    } catch {
      setPrError(networkErrorMessage());
    } finally {
      setPrToken("");
      setSubmittingPr(false);
    }
  };

  return (
    <form onSubmit={handleCreateGithubPr} className={styles.prDrawerCard}>
      <p className={styles.prDrawerHint}>
        Tuff opens a Pull Request adding a safe proposal file at{" "}
        <code>.tuff/remediations/*.md</code> — it never mutates or corrupts your{" "}
        <code>.tf</code> source files directly. Your GitHub token is used only for this
        request, cleared immediately, and never stored.
      </p>

      {prError && (
        <p role="alert" className={styles.awsError}>
          {prError}
        </p>
      )}
      {prSuccessMsg && (
        <p role="status" className={styles.awsSuccess}>
          ✓ {prSuccessMsg}{" "}
          {prSuccessUrl && (
            <a
              href={prSuccessUrl}
              target="_blank"
              rel="noopener noreferrer"
              className={styles.prSuccessLink}
            >
              View PR ↗
            </a>
          )}
        </p>
      )}

      <div className={styles.prFormGrid}>
        <div className={styles.formGroup}>
          <label htmlFor="pr-repo">Repository (owner/repo)</label>
          <input
            id="pr-repo"
            type="text"
            placeholder="acme/infrastructure"
            value={prRepo}
            onChange={(e) => setPrRepo(e.target.value)}
            required
            className={styles.formInput}
          />
        </div>
        <div className={styles.formGroup}>
          <label htmlFor="pr-base-branch">Base Branch</label>
          <input
            id="pr-base-branch"
            type="text"
            placeholder="main"
            value={prBaseBranch}
            onChange={(e) => setPrBaseBranch(e.target.value)}
            required
            className={styles.formInput}
          />
        </div>
        <div className={styles.formGroup}>
          <label htmlFor="pr-file-path">Terraform File Path</label>
          <input
            id="pr-file-path"
            type="text"
            placeholder="infra/main.tf"
            value={prFilePath}
            onChange={(e) => setPrFilePath(e.target.value)}
            required
            className={styles.formInput}
          />
        </div>
        <div className={styles.formGroup}>
          <label htmlFor="pr-title">PR Title</label>
          <input
            id="pr-title"
            type="text"
            value={prTitle}
            onChange={(e) => setPrTitle(e.target.value)}
            required
            className={styles.formInput}
          />
        </div>
        <div className={styles.formGroup}>
          <label htmlFor="pr-github-token">GitHub Personal Access Token</label>
          <input
            id="pr-github-token"
            type="password"
            autoComplete="off"
            placeholder="ghp_..."
            value={prToken}
            onChange={(e) => setPrToken(e.target.value)}
            required
            className={styles.formInput}
          />
        </div>
      </div>

      <button
        type="submit"
        disabled={submittingPr}
        className={styles.awsPolicyBtn}
      >
        {submittingPr ? "Creating Pull Request…" : "Submit Fix Pull Request"}
      </button>
    </form>
  );
});

export interface CloudTrailIamModalProps {
  user: AuthUser;
  onClose: () => void;
}

export const CloudTrailIamModal = memo(function CloudTrailIamModal({
  user,
  onClose,
}: CloudTrailIamModalProps) {
  const [iamPrincipal, setIamPrincipal] = useState("");
  const [iamLookbackDays, setIamLookbackDays] = useState(30);
  const [generatingIam, setGeneratingIam] = useState(false);
  const [iamError, setIamError] = useState<string | null>(null);
  const [iamResult, setIamResult] = useState<LeastPrivilegeResult | null>(null);
  const [iamCopied, setIamCopied] = useState(false);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [onClose]);

  const handleGenerateLeastPrivilege = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    if (!iamPrincipal.trim()) {
      setIamError("Enter an IAM user or role name to analyze CloudTrail events.");
      return;
    }

    const conn = loadAwsConnection(user.uid);
    const devKeys = getDevSessionKeys();
    if (!conn && !devKeys) {
      setIamError("Connect an AWS account (IAM Role ARN or local dev keys) first.");
      return;
    }

    setGeneratingIam(true);
    setIamError(null);
    setIamResult(null);

    try {
      const token = await user.getIdToken();
      const payload: Record<string, unknown> = {
        principal_name: iamPrincipal.trim(),
        lookback_days: Math.max(1, Math.min(90, Number(iamLookbackDays) || 30)),
        region: conn?.region || devKeys?.region || getPreferredRegion(),
      };
      if (conn?.roleArn) {
        payload.role_arn = conn.roleArn;
      } else if (devKeys) {
        payload.aws_access_key = devKeys.accessKey;
        payload.aws_secret_key = devKeys.secretKey;
      }

      const res = await fetch(api.endpoints.iamLeastPrivilege, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        setIamError(
          await extractErrorMessage(res, "Could not synthesize least-privilege IAM policy."),
        );
        return;
      }

      const data = (await res.json()) as LeastPrivilegeResult;
      setIamResult(data);
    } catch {
      setIamError(networkErrorMessage());
    } finally {
      setGeneratingIam(false);
    }
  };

  const handleCopyIamPolicy = async () => {
    if (!iamResult?.policy) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(iamResult.policy, null, 2));
      setIamCopied(true);
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => setIamCopied(false), 2000);
    } catch {
      setIamError("Clipboard permission denied.");
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="iam-modal-title"
      className={styles.confirmOverlay}
      onClick={onClose}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className={styles.iamModalDialog}
      >
        <div className={styles.iamModalHeader}>
          <div>
            <h3 id="iam-modal-title" className={styles.iamModalTitle}>
              CloudTrail Least-Privilege IAM Generator
            </h3>
            <p className={styles.iamModalSubtitle}>
              Synthesize a scoped IAM policy from observed CloudTrail API events and
              validate it with AWS IAM Access Analyzer.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close CloudTrail IAM modal"
            className={styles.closeBtn}
          >
            ✕
          </button>
        </div>

        <form onSubmit={handleGenerateLeastPrivilege} className={styles.iamForm}>
          <div className={styles.formGroup}>
            <label htmlFor="iam-principal-name">IAM Principal Name</label>
            <input
              id="iam-principal-name"
              type="text"
              placeholder="e.g. tuff-scanner or deploy-bot"
              value={iamPrincipal}
              onChange={(e) => setIamPrincipal(e.target.value)}
              required
              className={styles.formInput}
            />
          </div>

          <div className={styles.formGroup}>
            <label htmlFor="iam-lookback-days">Lookback Days</label>
            <input
              id="iam-lookback-days"
              type="number"
              min={1}
              max={90}
              value={iamLookbackDays}
              onChange={(e) => setIamLookbackDays(Number(e.target.value) || 30)}
              className={styles.formInput}
            />
          </div>

          <button
            type="submit"
            disabled={generatingIam}
            className={styles.awsSubmitBtn}
          >
            {generatingIam ? "Analyzing CloudTrail…" : "Synthesize Policy"}
          </button>
        </form>

        {iamError && (
          <p role="alert" className={styles.awsError}>
            {iamError}
          </p>
        )}

        {iamResult && (
          <div className={styles.iamResultWrap}>
            <div className={styles.iamMetaRow}>
              <span className={styles.badge}>
                Events: {iamResult.events_analyzed}
              </span>
              <span className={styles.badge}>
                Actions: {iamResult.actions_count}
              </span>
              <span className={styles.badge}>
                Access Analyzer: {iamResult.validation_status}
              </span>
              <button
                type="button"
                onClick={handleCopyIamPolicy}
                className={styles.copyChipBtn}
              >
                {iamCopied ? "Copied ✓" : "Copy Policy JSON"}
              </button>
            </div>

            <pre className={styles.codePre}>
              {JSON.stringify(iamResult.policy, null, 2)}
            </pre>

            {Array.isArray(iamResult.validation_findings) &&
              iamResult.validation_findings.length > 0 && (
                <div className={styles.iamValidationWrap}>
                  <div className={styles.insightLabel}>
                    Access Analyzer Findings ({iamResult.validation_findings.length})
                  </div>
                  <ul className={styles.iamValidationList}>
                    {iamResult.validation_findings.map((vf, idx) => (
                      <li key={`${vf.issueCode || "finding"}-${idx}`} className={styles.iamValidationItem}>
                        <strong>{vf.findingType || "NOTICE"}</strong>
                        {vf.issueCode ? ` (${vf.issueCode})` : ""}:{" "}
                        {vf.findingDetails || "Review IAM policy statement."}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
          </div>
        )}
      </div>
    </div>
  );
});

export default function FindingsPanel({
  findings,
  dismissed,
  approved,
  selectedFinding,
  activeTab,
  onSelectFinding,
  onApprove,
  onDismiss,
  setActiveTab,
  onScanAgain,
  onUpgradeClick,
  driftSummary,
  entitlements,
  defaultAccountAlias,
  dryRunArtifacts,
  activeJobs,
  defaultActionForFinding,
  onDriftItemSnoozed,
}: FindingsPanelProps) {
  const { user } = useAuth();
  const [regionFilter, setRegionFilter] = useState<string>("all");

  // Feature entitlement gates (stay unlocked while entitlements are still loading)
  const canUseCloudTrailIam = entitlements?.cloudtrail_iam !== false;
  const canUseGithubPr = entitlements?.github_pr !== false;
  const canExportAudit = entitlements?.audit_reports !== false;
  const canRunDestructive = entitlements?.destructive_remediation !== false;

  const [confirmation, setConfirmation] = useState<ConfirmationState | null>(null);
  const [humanizedText, setHumanizedText] = useState<string | null>(null);
  const [isHumanizing, setIsHumanizing] = useState(false);
  const [toolbarError, setToolbarError] = useState<string | null>(null);
  const [showReportModal, setShowReportModal] = useState(false);
  const [showDriftDrawer, setShowDriftDrawer] = useState(false);
  const [showPrDrawer, setShowPrDrawer] = useState(false);
  const [showIamModal, setShowIamModal] = useState(false);

  const scrollContainerRef = useRef<HTMLDivElement>(null);

  const onDismissRef = useRef(onDismiss);
  useEffect(() => {
    onDismissRef.current = onDismiss;
  }, [onDismiss]);

  const handleDismiss = useCallback((uid: string, finding: Finding) => {
    onDismissRef.current(uid, finding);
  }, []);

  const handleSelectFinding = useCallback(
    (finding: Finding | null) => {
      setHumanizedText(null);
      setShowPrDrawer(false);
      onSelectFinding(finding);
    },
    [onSelectFinding],
  );

  const handleCloseConfirmation = useCallback(() => {
    setConfirmation(null);
  }, []);

  const handleConfirmRemediation = useCallback(
    (
      uid: string,
      actionType: string,
      targetType: string | undefined,
      confirmationToken: string,
      confirmResourceId?: string,
    ) => {
      onApprove(uid, actionType, targetType, false, confirmationToken, confirmResourceId);
      setConfirmation(null);
    },
    [onApprove],
  );

  const handleCloseIamModal = useCallback(() => {
    setShowIamModal(false);
  }, []);

  const handleHumanize = async () => {
    if (!selectedFinding || !user) return;
    setIsHumanizing(true);
    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.humanize, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({
          explanation: selectedFinding.explanation || "",
          business_impact: selectedFinding.business_impact || "",
          recommended_action: selectedFinding.recommended_action || "",
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setHumanizedText(data.humanized_text);
      } else {
        setHumanizedText(await extractErrorMessage(res, "Could not generate a plain-English summary."));
      }
    } catch {
      setHumanizedText(networkErrorMessage());
    } finally {
      setIsHumanizing(false);
    }
  };

  const requestConfirmationPreflight = useCallback(
    async (finding: Finding, actionType: string, targetType?: string) => {
      if (!user) {
        setToolbarError("Your session expired. Please sign in again.");
        return;
      }
      const conn = loadAwsConnection(user.uid);
      const devKeys = getDevSessionKeys();
      const region =
        finding.region && finding.region !== "global"
          ? finding.region
          : conn?.region || devKeys?.region || getPreferredRegion();

      const message =
        actionType === "delete_instance"
          ? `Terminate instance ${finding.id}? This is irreversible and all data on its instance store will be lost.`
          : `Tuff will ${actionSummary(finding)}. Review the preflight summary before executing.`;

      setConfirmation({
        finding,
        actionType,
        targetType,
        message,
        loading: true,
        error: null,
        preflight: null,
      });

      try {
        const token = await user.getIdToken();
        const payload: Record<string, unknown> = {
          resource_id: finding.id,
          region,
          action_type: actionType,
        };
        if (targetType) {
          payload.target_type = targetType;
        } else if (actionType === "scale_instance") {
          payload.target_type = finding.metrics?.suggested_type || "t3.micro";
        }
        if (conn?.roleArn) {
          payload.role_arn = conn.roleArn;
        } else if (devKeys) {
          payload.aws_access_key = devKeys.accessKey;
          payload.aws_secret_key = devKeys.secretKey;
        }

        const res = await fetch(api.endpoints.executeConfirm, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify(payload),
        });
        if (!res.ok) {
          const errMsg = await extractErrorMessage(res, "Could not prepare remediation preflight.");
          setConfirmation((prev) =>
            prev ? { ...prev, loading: false, error: errMsg } : prev,
          );
          return;
        }
        const data = (await res.json()) as ExecuteConfirmation;
        setConfirmation((prev) =>
          prev ? { ...prev, loading: false, preflight: data } : prev,
        );
      } catch {
        setConfirmation((prev) =>
          prev ? { ...prev, loading: false, error: networkErrorMessage() } : prev,
        );
      }
    },
    [user],
  );

  const [localFilterOverride, setLocalFilterOverride] = useState<{
    tab: DashboardTab;
    filter: "all" | "cost" | "security";
  } | null>(null);
  const effectiveTableFilter: "all" | "cost" | "security" =
    localFilterOverride && localFilterOverride.tab === activeTab
      ? localFilterOverride.filter
      : activeTab === "cost" || activeTab === "security"
        ? activeTab
        : "all";

  const visibleFindings = useMemo(
    () => findings.filter((f) => !dismissed.has(f.uid)),
    [findings, dismissed],
  );

  const filteredFindings = useMemo(
    () =>
      visibleFindings.filter((f) => {
        if (regionFilter !== "all" && f.region !== regionFilter && f.region !== "global") return false;
        if (effectiveTableFilter === "cost") return isCostFinding(f);
        if (effectiveTableFilter === "security") return isSecurityFinding(f);
        return true;
      }),
    [visibleFindings, regionFilter, effectiveTableFilter],
  );

  const availableRegions = useMemo(
    () => Array.from(new Set(findings.map((f) => f.region).filter((r) => r && r !== "global"))),
    [findings],
  );

  const { costCount, securityCount, allCount } = useMemo(
    () => computeFindingCounts(visibleFindings),
    [visibleFindings],
  );

  // eslint-disable-next-line react-hooks/incompatible-library
  const rowVirtualizer = useVirtualizer({
    count: filteredFindings.length,
    getScrollElement: () => scrollContainerRef.current,
    estimateSize: () => VIRTUAL_ROW_ESTIMATE_PX,
    overscan: VIRTUAL_ROW_OVERSCAN,
    gap: VIRTUAL_ROW_GAP,
    getItemKey: (index) => filteredFindings[index]?.uid ?? index,
    initialRect: INITIAL_VIEWPORT_RECT,
  });

  useEffect(() => {
    if (scrollContainerRef.current) {
      scrollContainerRef.current.scrollTop = 0;
    }
  }, [regionFilter, effectiveTableFilter]);

  const requestApproval = useCallback(
    (finding: Finding, actionType?: string, targetType?: string) => {
      if (!isActionable(finding) && !actionType) {
        return;
      }
      const resolvedAction =
        actionType || (defaultActionForFinding ? defaultActionForFinding(finding) : inferActionType(finding));
      const destructiveAction =
        resolvedAction === "delete_instance" ||
        resolvedAction === "delete_volume" ||
        resolvedAction === "delete_vpc" ||
        resolvedAction === "delete_rds" ||
        resolvedAction === "delete_nat_gateway" ||
        resolvedAction === "release_eip" ||
        isDestructive(finding);

      if (destructiveAction && !canRunDestructive) {
        setToolbarError("Destructive remediations require a Startup or Agency plan.");
        onUpgradeClick?.();
        return;
      }

      void requestConfirmationPreflight(finding, resolvedAction, targetType);
    },
    [defaultActionForFinding, canRunDestructive, onUpgradeClick, requestConfirmationPreflight],
  );

  return (
    <div className={`${styles.largeCard} ${styles.findingsCard}`}>
      <div className={`${styles.cardHeader} ${styles.findingsHeader}`}>
        <div className={styles.findingsTopRow}>
          <h3>Cloud Resources Requiring Action</h3>
          <div className={styles.findingsControls}>
            {availableRegions.length > 1 && (
              <select
                aria-label="Filter by region"
                value={regionFilter}
                onChange={(e) => setRegionFilter(e.target.value)}
                className={styles.regionSelect}
              >
                <option value="all">All Regions</option>
                {availableRegions.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              onClick={() => {
                if (!canUseCloudTrailIam) {
                  onUpgradeClick?.();
                  return;
                }
                setShowIamModal(true);
              }}
              className={styles.secondaryActionBtn}
              title={!canUseCloudTrailIam ? "Requires Startup or Agency plan" : undefined}
            >
              CloudTrail Least-Privilege IAM{!canUseCloudTrailIam ? " (Startup+)" : ""}
            </button>
            <button
              type="button"
              onClick={() => setShowReportModal(true)}
              className={styles.secondaryActionBtn}
              title={!canExportAudit ? "Requires Startup or Agency plan" : undefined}
            >
              Export Audit Report{!canExportAudit ? " (Startup+)" : ""}
            </button>
            {activeTab === "cost" && onScanAgain && (
              <button
                type="button"
                onClick={onScanAgain}
                className={styles.scanAgainBtn}
              >
                Scan Again
              </button>
            )}
          </div>
        </div>
        {toolbarError && (
          <p role="alert" className={styles.awsError}>
            {toolbarError}
          </p>
        )}
        {driftSummary?.has_comparison && (
          <div className={styles.driftBar} role="region" aria-label="Scan-over-scan drift summary">
            <span className={styles.driftLabel}>Scan-over-scan drift</span>
            <div className={styles.driftChips}>
              <span
                className={
                  driftSummary.new_findings_count > 0
                    ? `${styles.driftChip} ${styles.driftChipWarn}`
                    : styles.driftChip
                }
              >
                +{driftSummary.new_findings_count} new
              </span>
              <span
                className={
                  driftSummary.resolved_findings_count > 0
                    ? `${styles.driftChip} ${styles.driftChipSuccess}`
                    : styles.driftChip
                }
              >
                -{driftSummary.resolved_findings_count} resolved
              </span>
              <span
                className={
                  driftSummary.new_security_drift_count > 0
                    ? `${styles.driftChip} ${styles.driftChipDanger}`
                    : styles.driftChip
                }
              >
                {driftSummary.new_security_drift_count} security drift
              </span>
              <span
                className={
                  driftSummary.waste_delta > 0
                    ? `${styles.driftChip} ${styles.driftChipDanger}`
                    : driftSummary.waste_delta < 0
                      ? `${styles.driftChip} ${styles.driftChipSuccess}`
                      : styles.driftChip
                }
              >
                {driftSummary.waste_delta > 0 ? "+" : ""}
                {formatCurrency(driftSummary.waste_delta)}/mo waste
              </span>
              <button
                type="button"
                onClick={() => setShowDriftDrawer(true)}
                className={styles.copyChipBtn}
              >
                Inspect Drift
              </button>
            </div>
          </div>
        )}
        <TabFilters
          activeTab={effectiveTableFilter}
          setActiveTab={(next) => {
            if (next === "all" || next === "cost" || next === "security") {
              setLocalFilterOverride({ tab: activeTab, filter: next });
            } else {
              setActiveTab(next);
            }
          }}
          allCount={allCount}
          costCount={costCount}
          securityCount={securityCount}
        />
      </div>

      <div className={styles.queueCols}>
        <span className={styles.colLabel}>Resource ID</span>
        <span className={styles.colLabel}>Type</span>
        <span className={styles.colLabel}>Region</span>
        <span className={styles.colLabel}>Cost</span>
        <span className={styles.colLabel}>Savings</span>
        <span className={styles.colLabel}>CPU</span>
        <span className={styles.colLabel}>Action</span>
      </div>

      <div id="findings" ref={scrollContainerRef} className={styles.findingsContainer}>
        {findings.length === 0 ? (
          <div className={styles.emptyState}>
            No scan results yet. Connect an AWS account and run a scan to see findings here.
          </div>
        ) : filteredFindings.length === 0 ? (
          <div className={styles.emptyStateFiltered}>
            Nothing matches the current filter.
          </div>
        ) : (
          <div
            className={styles.virtualListInner}
            style={{ height: `${rowVirtualizer.getTotalSize()}px` }}
          >
            {rowVirtualizer.getVirtualItems().map((virtualRow) => {
              const finding = filteredFindings[virtualRow.index];
              if (!finding) return null;
              return (
                <div
                  key={virtualRow.key}
                  data-index={virtualRow.index}
                  ref={rowVirtualizer.measureElement}
                  className={styles.virtualRowItem}
                  style={{ transform: `translateY(${virtualRow.start}px)` }}
                >
                  <FindingRow
                    finding={finding}
                    activeJob={activeJobs?.[finding.uid]}
                    isApproved={approved.has(finding.uid)}
                    canRunDestructive={canRunDestructive}
                    onSelect={handleSelectFinding}
                    onRequestApproval={requestApproval}
                    onDismiss={handleDismiss}
                  />
                </div>
              );
            })}
          </div>
        )}
      </div>

      {selectedFinding && (
        <div className={styles.detailPanel}>
          <div className={styles.detailHeader}>
            <div>
              <h2 className={styles.detailTitle}>{selectedFinding.id}</h2>
              <p className={styles.detailType}>{selectedFinding.type}</p>
            </div>
            <button
              type="button"
              className={styles.closeBtn}
              onClick={() => handleSelectFinding(null)}
              aria-label="Close detail panel"
            >
              ✕
            </button>
          </div>

          <div className={styles.detailContent}>
            {selectedFinding.requires_upgrade && (
              <div className={`${styles.insightBox} ${styles.insightBoxAccent}`}>
                <div className={styles.insightLabel}>AI analysis not run</div>
                <p className={styles.insightText}>
                  You reached your free credit limit before Tuff could analyse this finding.
                </p>
                {onUpgradeClick && (
                  <button
                    type="button"
                    onClick={onUpgradeClick}
                    className={styles.upgradeInlineBtn}
                  >
                    Upgrade plan
                  </button>
                )}
              </div>
            )}

            <div className={styles.detailSection}>
              <h3 className={styles.sectionTitle}>Overview</h3>
              <div className={styles.detailGrid}>
                <div className={styles.detailItem}>
                  <span className={styles.detailLabel}>Resource Region</span>
                  <span className={styles.detailValue}>{selectedFinding.region}</span>
                </div>
                <div className={styles.detailItem}>
                  <span className={styles.detailLabel}>Instance / Resource Type</span>
                  <span className={styles.detailValue}>{selectedFinding.inst}</span>
                </div>
                <div className={styles.detailItem}>
                  <span className={styles.detailLabel}>Priority</span>
                  <span
                    className={`${styles.detailValue} ${styles[`priority${selectedFinding.priority || "medium"}`]}`}
                  >
                    {(selectedFinding.priority || "medium").toUpperCase()}
                  </span>
                </div>
              </div>
            </div>

            <div className={styles.detailSection}>
              <h3 className={styles.sectionTitle}>Cost &amp; Impact</h3>
              <div className={styles.detailGrid}>
                <div className={styles.detailItem}>
                  <span className={styles.detailLabel}>Estimated Monthly Cost</span>
                  <span className={styles.detailValue}>{selectedFinding.cur}</span>
                </div>
                <div className={styles.detailItem}>
                  <span className={styles.detailLabel}>Potential Monthly Savings</span>
                  <span className={`${styles.detailValue} ${styles.savingsValue}`}>
                    {selectedFinding.save}
                  </span>
                </div>
                <div className={styles.detailItem}>
                  <span className={styles.detailLabel}>CPU Utilization</span>
                  <span className={styles.detailValue}>{selectedFinding.cpu}</span>
                </div>
              </div>
              <p className={styles.detailEstimateNote}>
                Costs are on-demand list-price estimates and exclude Savings Plans, Reserved
                Instances and data transfer.
              </p>
            </div>

            <div className={styles.detailSection}>
              <div className={styles.detailSectionHeader}>
                <h3 className={styles.sectionTitle} style={{ margin: 0, borderBottom: "none", paddingBottom: 0 }}>
                  Analysis &amp; Insights
                </h3>
                <button
                  type="button"
                  onClick={handleHumanize}
                  disabled={isHumanizing}
                  className={styles.explainBtn}
                >
                  {isHumanizing ? "Explaining…" : "Explain simply"}
                </button>
              </div>

              {humanizedText && (
                <div className={`${styles.insightBox} ${styles.insightBoxSuccess}`}>
                  <div className={`${styles.insightLabel} ${styles.insightLabelSuccess}`}>
                    Plain English Summary
                  </div>
                  <p className={styles.insightText}>{humanizedText}</p>
                </div>
              )}

              {selectedFinding.explanation && (
                <div className={styles.insightBox}>
                  <div className={styles.insightLabel}>Issue Explanation</div>
                  <p className={styles.insightText}>{selectedFinding.explanation}</p>
                </div>
              )}

              {selectedFinding.business_impact && (
                <div className={styles.insightBox}>
                  <div className={styles.insightLabel}>Business Impact</div>
                  <p className={styles.insightText}>{selectedFinding.business_impact}</p>
                </div>
              )}

              {selectedFinding.recommended_action && (
                <div className={styles.insightBox}>
                  <div className={styles.insightLabel}>Recommended Action</div>
                  <p className={styles.insightText}>{selectedFinding.recommended_action}</p>
                </div>
              )}

              {blockerLines(selectedFinding).length > 0 && (
                <div className={`${styles.insightBox} ${styles.insightBoxDanger}`}>
                  <div className={`${styles.insightLabel} ${styles.insightLabelDanger}`}>
                    Blocking Dependencies
                  </div>
                  <ul className={`${styles.insightText} ${styles.insightList}`}>
                    {blockerLines(selectedFinding).map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}

              {!isActionable(selectedFinding) &&
                selectedFinding.type.includes("VPC") &&
                (selectedFinding.metrics?.is_default ||
                  selectedFinding.remediation_mode === "informational") && (
                <div className={styles.insightBox}>
                  <div className={styles.insightLabel}>Remediation</div>
                  <p className={styles.insightText}>
                    Informational only — Tuff will not delete the default VPC. Dismiss if you do not need this reminder.
                  </p>
                </div>
              )}

              {isActionable(selectedFinding) &&
                Array.isArray(selectedFinding.metrics?.cleanup_items) &&
                (selectedFinding.metrics?.cleanup_items as string[]).length > 0 && (
                <div className={styles.insightBox}>
                  <div className={styles.insightLabel}>Cleanup Plan</div>
                  <p className={styles.insightText}>
                    Approve will remove: {(selectedFinding.metrics?.cleanup_items as string[]).join(", ")}, then delete the VPC.
                  </p>
                </div>
              )}
            </div>

            <div className={styles.detailSection}>
              <CodeDrawer selectedFinding={selectedFinding} embedded />
            </div>

            <div className={styles.detailSection}>
              <button
                type="button"
                onClick={() => {
                  if (!canUseGithubPr) {
                    onUpgradeClick?.();
                    return;
                  }
                  setShowPrDrawer((prev) => !prev);
                }}
                aria-expanded={showPrDrawer}
                className={styles.prDrawerToggle}
              >
                <span>Create GitHub Fix PR{!canUseGithubPr ? " (Startup+)" : ""}</span>
                <span>{!canUseGithubPr ? "Upgrade ↗" : showPrDrawer ? "▲ Hide" : "▼ Open"}</span>
              </button>

              {showPrDrawer && canUseGithubPr && (
                <GithubPrDrawer
                  key={selectedFinding.uid}
                  finding={selectedFinding}
                  user={user}
                />
              )}
            </div>

            {dryRunArtifacts?.[selectedFinding.uid] && (
              <div className={`${styles.insightBox} ${styles.insightBoxSuccess}`} style={{ marginBottom: "1rem" }}>
                <div className={`${styles.insightLabel} ${styles.insightLabelSuccess}`}>
                  Dry-Run Preview ({dryRunArtifacts[selectedFinding.uid].actionType})
                </div>
                <p className={styles.insightText}>
                  {dryRunArtifacts[selectedFinding.uid].message}
                </p>
                {dryRunArtifacts[selectedFinding.uid].cli_command && (
                  <pre className={styles.codePre} style={{ marginTop: "0.5rem" }}>
                    {dryRunArtifacts[selectedFinding.uid].cli_command}
                  </pre>
                )}
                {dryRunArtifacts[selectedFinding.uid].terraform_diff && (
                  <pre className={styles.codePre} style={{ marginTop: "0.5rem" }}>
                    {dryRunArtifacts[selectedFinding.uid].terraform_diff}
                  </pre>
                )}
              </div>
            )}

            <div className={styles.detailActions}>
              {activeJobs?.[selectedFinding.uid] ? (
                <span className={styles.executingStatus}>
                  ⚙ {activeJobs[selectedFinding.uid].status.toUpperCase()}…
                </span>
              ) : approved.has(selectedFinding.uid) ? (
                <span className={styles.executingStatus}>⚙ EXECUTING...</span>
              ) : (
                <>
                  {isActionable(selectedFinding) ? (
                    <>
                      <button
                        type="button"
                        className={styles.detailDryRunBtn}
                        onClick={() => onApprove(selectedFinding.uid, undefined, undefined, true)}
                        title="Preview changes without modifying AWS resources"
                      >
                        Dry Run
                      </button>
                      <button
                        type="button"
                        className={styles.detailApproveBtn}
                        onClick={() => requestApproval(selectedFinding)}
                        title={`Tuff will ${actionSummary(selectedFinding)}`}
                      >
                        {selectedFinding.type.includes("Scaling")
                          ? `Resize (${selectedFinding.metrics?.suggested_type || "t3.micro"})`
                          : selectedFinding.type.includes("VPC")
                            ? "Cleanup & Delete"
                            : isSecurityGroupFinding(selectedFinding)
                              ? "Revoke public rule"
                              : "Approve & Execute"}
                      </button>
                    </>
                  ) : (
                    <span className={styles.statusLabel}>
                      No automated action available
                    </span>
                  )}
                  <button
                    type="button"
                    className={styles.detailDismissBtn}
                    onClick={() => onDismiss(selectedFinding.uid, selectedFinding)}
                  >
                    Dismiss
                  </button>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {confirmation && (
        <ConfirmationModal
          key={`${confirmation.finding.uid}:${confirmation.actionType}:${confirmation.targetType ?? ""}`}
          confirmation={confirmation}
          onClose={handleCloseConfirmation}
          onConfirm={handleConfirmRemediation}
        />
      )}

      <ReportBuilderModal
        isOpen={showReportModal}
        onClose={() => setShowReportModal(false)}
        entitlements={entitlements}
        defaultAccountAlias={defaultAccountAlias}
        onUpgradeClick={() => {
          setShowReportModal(false);
          onUpgradeClick?.();
        }}
      />

      <DriftDrawer
        isOpen={showDriftDrawer}
        onClose={() => setShowDriftDrawer(false)}
        driftSummary={driftSummary ?? null}
        onItemSnoozed={onDriftItemSnoozed}
      />

      {showIamModal && (
        <CloudTrailIamModal user={user} onClose={handleCloseIamModal} />
      )}
    </div>
  );
}
