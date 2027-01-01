"use client";

import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import dynamic from "next/dynamic";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import { getAccessibleTabId } from "@/app/components/AccessibleTabs";
import TabFilters from "@/app/components/TabFilters";
import AccessibleDialog from "@/app/components/AccessibleDialog";
import { useFocusTrap } from "@/app/components/useFocusTrap";
import DataTable from "@/app/components/DataTable";

const CodeDrawer = dynamic(() => import("@/app/components/CodeDrawer"), {
  ssr: false,
});
const ReportBuilderModal = dynamic(() => import("@/app/components/ReportBuilderModal"), {
  ssr: false,
});
const DriftDrawer = dynamic(() => import("@/app/components/DriftDrawer"), {
  ssr: false,
});
import { useAuth } from "@/app/context/AuthContext";
import { useLiveAnnouncer } from "@/app/context/LiveAnnouncerContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatCurrency, formatTimestamp } from "@/app/lib/format";
import {
  getFindingSuppression,
  isSuppressionActive,
  suppressionKey,
  type SnoozeDurationDays,
} from "@/app/lib/suppressions";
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
  SuppressionRecord,
  TierEntitlements,
  UndoToastState,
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
  onSnooze?: (
    finding: Finding,
    durationDays: SnoozeDurationDays,
    reason?: string,
  ) => void | Promise<void>;
  onRestore?: (resourceId: string, resourceType: string) => void | Promise<void>;
  suppressions?: Record<string, SuppressionRecord>;
  undoToast?: UndoToastState | null;
  onUndoToast?: () => void;
  onDismissUndoToast?: () => void;
  connectionId?: number | null;
  defaultShowSuppressed?: boolean;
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
    logId?: string;
    resourceId: string;
    resourceType: string;
    action: "Snoozed" | "Dismissed";
    reason?: string;
    expiresAt?: string | null;
    timestamp?: string;
    connectionId?: number | null;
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

function isDestructive(finding: Finding): boolean {
  if (finding.reversible === false) return true;
  const lower = finding.type.toLowerCase();
  return [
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
  ].some((t) => lower.includes(t));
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

export default function FindingsPanel({
  findings,
  dismissed,
  approved,
  selectedFinding,
  activeTab,
  onSelectFinding,
  onApprove,
  onDismiss,
  onSnooze,
  onRestore,
  suppressions,
  undoToast,
  onUndoToast,
  onDismissUndoToast,
  connectionId,
  defaultShowSuppressed = false,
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
  const { announce } = useLiveAnnouncer();
  const filterTabsId = useId();
  const findingsPanelId = `${filterTabsId}-panel`;
  const [regionFilter, setRegionFilter] = useState<string>("all");

  // Feature entitlement gates (stay unlocked while entitlements are still loading)
  const canUseCloudTrailIam = entitlements?.cloudtrail_iam !== false;
  const canUseGithubPr = entitlements?.github_pr !== false;
  const canExportAudit = entitlements?.audit_reports !== false;
  const canRunDestructive = entitlements?.destructive_remediation !== false;

  const [confirmation, setConfirmation] = useState<{
    finding: Finding;
    actionType: string;
    targetType?: string;
    message: string;
    loading: boolean;
    error: string | null;
    preflight: ExecuteConfirmation | null;
    typedResourceId: string;
  } | null>(null);
  const [humanizedText, setHumanizedText] = useState<string | null>(null);
  const [isHumanizing, setIsHumanizing] = useState(false);
  const [toolbarError, setToolbarError] = useState<string | null>(null);
  const [showReportModal, setShowReportModal] = useState(false);
  const [showDriftDrawer, setShowDriftDrawer] = useState(false);
  const [showSuppressed, setShowSuppressed] = useState(defaultShowSuppressed);
  const [snoozeModalFinding, setSnoozeModalFinding] = useState<Finding | null>(null);
  const [snoozeDuration, setSnoozeDuration] = useState<SnoozeDurationDays>(30);
  const [snoozeReason, setSnoozeReason] = useState("");
  const [showDetailSnooze, setShowDetailSnooze] = useState(false);
  const [detailSnoozeDuration, setDetailSnoozeDuration] = useState<SnoozeDurationDays>(30);
  const [detailSnoozeReason, setDetailSnoozeReason] = useState("");
  const [restoringKey, setRestoringKey] = useState<string | null>(null);

  // GitHub Fix-as-a-PR drawer state
  const [showPrDrawer, setShowPrDrawer] = useState(false);
  const [prRepo, setPrRepo] = useState("");
  const [prBaseBranch, setPrBaseBranch] = useState("main");
  const [prFilePath, setPrFilePath] = useState("infra/main.tf");
  const [prTitle, setPrTitle] = useState("");
  const [prToken, setPrToken] = useState("");
  const [submittingPr, setSubmittingPr] = useState(false);
  const [prError, setPrError] = useState<string | null>(null);
  const [prSuccessUrl, setPrSuccessUrl] = useState<string | null>(null);
  const [prSuccessMsg, setPrSuccessMsg] = useState<string | null>(null);

  // CloudTrail Least-Privilege IAM modal state
  const [showIamModal, setShowIamModal] = useState(false);
  const [iamPrincipal, setIamPrincipal] = useState("");
  const [iamLookbackDays, setIamLookbackDays] = useState(30);
  const [generatingIam, setGeneratingIam] = useState(false);
  const [iamError, setIamError] = useState<string | null>(null);
  const [iamResult, setIamResult] = useState<LeastPrivilegeResult | null>(null);
  const [iamCopied, setIamCopied] = useState(false);

  const findingsListRef = useRef<HTMLDivElement | null>(null);
  const detailPanelRef = useRef<HTMLDivElement | null>(null);

  // Clear sensitive GitHub PAT when component unmounts.
  useEffect(() => {
    return () => {
      setPrToken("");
    };
  }, []);

  // Announce remediation execution state transitions (activeJobs and approved sets).
  const hasMountedExecutionRef = useRef(false);
  const prevJobStatusesRef = useRef<Record<string, string>>({});
  const prevApprovedRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    const nextJobStatuses: Record<string, string> = {};
    if (activeJobs) {
      for (const [uid, job] of Object.entries(activeJobs)) {
        nextJobStatuses[uid] = job.status;
      }
    }

    if (!hasMountedExecutionRef.current) {
      hasMountedExecutionRef.current = true;
      prevJobStatusesRef.current = nextJobStatuses;
      prevApprovedRef.current = new Set(approved);
      return;
    }

    const findResourceLabel = (uid: string) =>
      findings.find((item) => item.uid === uid)?.id ?? uid;

    const announcements: string[] = [];

    for (const [uid, status] of Object.entries(nextJobStatuses)) {
      if (prevJobStatusesRef.current[uid] !== status) {
        announcements.push(`Remediation for ${findResourceLabel(uid)} is ${status}.`);
      }
    }

    for (const uid of approved) {
      if (!prevApprovedRef.current.has(uid) && !nextJobStatuses[uid]) {
        announcements.push(`Executing remediation for ${findResourceLabel(uid)}.`);
      }
    }

    prevJobStatusesRef.current = nextJobStatuses;
    prevApprovedRef.current = new Set(approved);

    if (announcements.length > 0) {
      announce(announcements[announcements.length - 1]);
    }
  }, [activeJobs, approved, findings, announce]);
  const handleSelectFinding = (finding: Finding | null) => {
    setHumanizedText(null);
    setShowPrDrawer(false);
    setPrToken("");
    setPrError(null);
    setPrSuccessUrl(null);
    setPrSuccessMsg(null);
    if (finding) {
      setPrTitle(`chore(tuff): remediate ${finding.type} on ${finding.id}`);
    }
    onSelectFinding(finding);
  };

  useFocusTrap({
    isOpen: Boolean(selectedFinding),
    containerRef: detailPanelRef,
    onEscape: () => handleSelectFinding(null),
    fallbackFocusRef: findingsListRef,
  });

  const handleHumanize = async () => {
    if (!selectedFinding || !user) return;
    setIsHumanizing(true);
    announce("Generating plain-English summary.");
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
        announce("Plain-English summary ready.");
      } else {
        setHumanizedText(await extractErrorMessage(res, "Could not generate a plain-English summary."));
        announce("Could not generate plain-English summary.");
      }
    } catch {
      setHumanizedText(networkErrorMessage());
      announce("Could not generate plain-English summary.");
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
        typedResourceId: "",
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

  const handleCreateGithubPr = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !selectedFinding) return;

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
      const terraformDiff =
        selectedFinding.terraform_diff?.trim() ||
        (await import("@/app/components/CodeDrawer")).generateTerraformFallback(selectedFinding);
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
          terraform_diff: terraformDiff,
          title: prTitle.trim() || `chore(tuff): remediate ${selectedFinding.id}`,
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
      announce("IAM policy JSON copied to clipboard");
      setTimeout(() => setIamCopied(false), 2000);
    } catch {
      setIamError("Clipboard permission denied.");
    }
  };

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
    () => findings.filter((f) => !dismissed.has(f.uid) && !getFindingSuppression(suppressions, f)),
    [findings, dismissed, suppressions],
  );

  const suppressedEntries = useMemo(() => {
    const entries: Array<{
      key: string;
      resourceId: string;
      resourceType: string;
      record: SuppressionRecord;
      finding?: Finding;
    }> = [];
    const seen = new Set<string>();
    for (const f of findings) {
      const record = getFindingSuppression(suppressions, f);
      if (!record) continue;
      const key = suppressionKey(f.id, f.type);
      if (seen.has(key)) continue;
      seen.add(key);
      entries.push({ key, resourceId: f.id, resourceType: f.type, record, finding: f });
    }
    if (suppressions) {
      for (const [key, record] of Object.entries(suppressions)) {
        if (seen.has(key) || !isSuppressionActive(record)) continue;
        seen.add(key);
        entries.push({
          key,
          resourceId: record.resource_id,
          resourceType: record.resource_type,
          record,
        });
      }
    }
    return entries;
  }, [findings, suppressions]);

  const handleConfirmRowSnooze = async () => {
    if (!snoozeModalFinding || !onSnooze) return;
    const target = snoozeModalFinding;
    const days = snoozeDuration;
    const reasonText = snoozeReason.trim() || undefined;
    setSnoozeModalFinding(null);
    setSnoozeReason("");
    await onSnooze(target, days, reasonText);
  };

  const handleConfirmDetailSnooze = async () => {
    if (!selectedFinding || !onSnooze) return;
    const target = selectedFinding;
    const days = detailSnoozeDuration;
    const reasonText = detailSnoozeReason.trim() || undefined;
    setShowDetailSnooze(false);
    setDetailSnoozeReason("");
    await onSnooze(target, days, reasonText);
  };

  const handleRestoreSuppressed = async (resourceId: string, resourceType: string) => {
    if (!onRestore) return;
    const key = suppressionKey(resourceId, resourceType);
    setRestoringKey(key);
    try {
      await onRestore(resourceId, resourceType);
    } finally {
      setRestoringKey(null);
    }
  };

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

  const costCount = visibleFindings.filter(isCostFinding).length;
  const securityCount = visibleFindings.filter(isSecurityFinding).length;
  const allCount = visibleFindings.length;

  const requestApproval = (finding: Finding, actionType?: string, targetType?: string) => {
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
  };

  return (
    <div className={`${styles.largeCard} ${styles.findingsCard}`}>
      <div className={`${styles.cardHeader} ${styles.findingsHeader}`}>
        <div className={styles.findingsTopRow}>
          <h2>Cloud Resources Requiring Action</h2>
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
            {(suppressedEntries.length > 0 || showSuppressed) && (
              <button
                type="button"
                aria-pressed={showSuppressed}
                onClick={() => setShowSuppressed((prev) => !prev)}
                className={styles.secondaryActionBtn}
              >
                {showSuppressed
                  ? `Hide Suppressed (${suppressedEntries.length})`
                  : `Show Suppressed (${suppressedEntries.length})`}
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                if (!canUseCloudTrailIam) {
                  onUpgradeClick?.();
                  return;
                }
                setIamError(null);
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
        {undoToast && (
          <div className={styles.undoToast} role="status" aria-live="polite">
            <span>
              {undoToast.action === "Snoozed"
                ? `Snoozed ${undoToast.resourceId} (${undoToast.resourceType})${undoToast.durationDays ? ` for ${undoToast.durationDays}d` : ""}.`
                : `Dismissed ${undoToast.resourceId} (${undoToast.resourceType}).`}
            </span>
            <div className={styles.undoToastActions}>
              {onUndoToast && (
                <button
                  type="button"
                  className={styles.undoToastBtn}
                  onClick={onUndoToast}
                >
                  Undo
                </button>
              )}
              {onDismissUndoToast && (
                <button
                  type="button"
                  className={styles.closeBtn}
                  onClick={onDismissUndoToast}
                  aria-label="Dismiss undo notification"
                >
                  ✕
                </button>
              )}
            </div>
          </div>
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
          idPrefix={filterTabsId}
          panelId={findingsPanelId}
        />
      </div>

      <div
        role="tabpanel"
        id={findingsPanelId}
        aria-labelledby={getAccessibleTabId(filterTabsId, effectiveTableFilter)}
        ref={findingsListRef}
        tabIndex={-1}
      >
      <DataTable
        id="findings"
        caption="Cloud findings queue"
        rows={filteredFindings}
        getRowKey={(f) => f.uid}
        stickyHeader
        onRowClick={(f) => handleSelectFinding(f)}
        emptyState={
          findings.length === 0 ? (
            <div className={styles.emptyState}>
              No scan results yet. Connect an AWS account and run a scan to see findings here.
            </div>
          ) : (
            <div className={styles.emptyStateFiltered}>
              Nothing matches the current filter.
            </div>
          )
        }
        classNames={{
          region: `${styles.tableRegion} ${styles.findingsContainer}`,
          table: `${styles.dataTable} ${styles.findingsTable}`,
          thead: styles.tableHead,
          th: styles.colLabel,
          row: styles.findingRow,
          cell: styles.tableCell,
          rowHeader: styles.findingIdWrapper,
        }}
        columns={[
          {
            id: "resource-id",
            header: "Resource ID",
            isRowHeader: true,
            renderCell: (f) => (
              <div className={styles.findingIdCell}>
                <button
                  type="button"
                  className={styles.findingIdBtn}
                  onClick={() => handleSelectFinding(f)}
                  aria-label={`Inspect ${f.type} on ${f.id}`}
                  aria-expanded={selectedFinding?.uid === f.uid}
                >
                  {f.id}
                </button>
                <div className={styles.findingInst}>{f.inst}</div>
              </div>
            ),
          },
          {
            id: "type",
            header: "Type",
            renderCell: (f) => <span className={styles.badge}>{f.type}</span>,
          },
          {
            id: "region",
            header: "Region",
            className: styles.findingRegion,
            renderCell: (f) => f.region,
          },
          {
            id: "cost",
            header: "Cost",
            className: styles.findingCost,
            renderCell: (f) => f.cur,
          },
          {
            id: "savings",
            header: "Savings",
            className: styles.findingSave,
            renderCell: (f) => f.save,
          },
          {
            id: "cpu",
            header: "CPU",
            className: styles.findingCpu,
            renderCell: (f) => f.cpu,
          },
          {
            id: "action",
            header: "Action",
            align: "right",
            onCellClick: (e) => e.stopPropagation(),
            renderCell: (f) => (
              <div className={styles.actionButtons}>
                {activeJobs?.[f.uid] ? (
                  <span className={styles.executingStatus}>
                    ⚙ {activeJobs[f.uid].status.toUpperCase()}…
                  </span>
                ) : approved.has(f.uid) ? (
                  <span className={styles.executingStatus}>⚙ EXECUTING...</span>
                ) : (
                  <>
                    {isActionable(f) ? (
                      <button
                        type="button"
                        className={styles.approveBtn}
                        onClick={() => requestApproval(f)}
                        title={
                          isDestructive(f) && !canRunDestructive
                            ? "Requires Startup or Agency plan"
                            : `Tuff will ${actionSummary(f)}`
                        }
                      >
                        {approveButtonLabel(f)}
                        {isDestructive(f) && !canRunDestructive ? " (Startup+)" : ""}
                      </button>
                    ) : (
                      <span
                        title={
                          isSnapshotFinding(f)
                            ? "Manual review only — verify AMI/backup dependencies before deleting snapshots"
                            : blockerLines(f).length
                              ? `Blocked: ${blockerLines(f).join(", ")}`
                              : "Informational only — Tuff will not change this resource"
                        }
                        className={styles.statusLabel}
                      >
                        {isSnapshotFinding(f)
                          ? "Manual review"
                          : f.metrics?.is_default || f.remediation_mode === "informational"
                            ? "Info only"
                            : "Blocked"}
                      </span>
                    )}
                    {isActionable(f) && f.type.includes("EC2") && (
                      <select
                        aria-label={`Choose another action for ${f.id}`}
                        className={styles.moreActionsSelect}
                        defaultValue=""
                        onChange={(e) => {
                          const val = e.target.value;
                          e.target.value = "";
                          if (!val) return;
                          if (val === "delete") {
                            requestApproval(f, "delete_instance");
                          } else {
                            requestApproval(f, "scale_instance", val);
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
                    {onSnooze && (
                      <button
                        type="button"
                        className={styles.snoozeBtn}
                        onClick={() => {
                          setSnoozeModalFinding(f);
                          setSnoozeDuration(30);
                          setSnoozeReason("");
                        }}
                        aria-label={`Snooze finding for ${f.id}`}
                        title="Snooze this finding"
                      >
                        Snooze
                      </button>
                    )}
                    <button
                      type="button"
                      className={styles.dismissBtn}
                      onClick={() => onDismiss(f.uid, f)}
                      aria-label={`Dismiss finding for ${f.id}`}
                      title="Dismiss this finding"
                    >
                      ✕
                    </button>
                  </>
                )}
              </div>
            ),
          },
        ]}
      />
      {showSuppressed && (
        <section className={styles.suppressedSection} aria-label="Suppressed findings">
          <div className={styles.suppressedHeader}>
            <h3 className={styles.suppressedTitle}>
              Suppressed Findings ({suppressedEntries.length})
            </h3>
          </div>
          {suppressedEntries.length === 0 ? (
            <p className={styles.statMuted}>No suppressed findings.</p>
          ) : (
            <div className={styles.suppressedList}>
              {suppressedEntries.map(({ key, resourceId, resourceType, record }) => (
                <div key={key} className={styles.suppressedRow}>
                  <div className={styles.suppressedMeta}>
                    <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                      <span className={styles.findingId}>{resourceId}</span>
                      <span className={styles.badge}>{resourceType}</span>
                      <span className={styles[`status${record.action}`] ?? ""}>
                        {record.action}
                      </span>
                    </div>
                    <div className={styles.suppressedSubline}>
                      {record.action === "Snoozed" && record.expires_at
                        ? `Expires ${formatTimestamp(record.expires_at)}`
                        : "Dismissed until restored"}
                      {record.reason ? ` · Reason: ${record.reason}` : ""}
                    </div>
                  </div>
                  {onRestore && (
                    <button
                      type="button"
                      className={styles.restoreBtn}
                      disabled={restoringKey === key}
                      onClick={() => void handleRestoreSuppressed(resourceId, resourceType)}
                      aria-label={`Restore ${resourceType} on ${resourceId}`}
                    >
                      {restoringKey === key ? "Restoring…" : "Restore"}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}
      </div>

      {selectedFinding && (
        <div
          ref={detailPanelRef}
          role="dialog"
          aria-modal="true"
          aria-labelledby="finding-detail-title"
          tabIndex={-1}
          className={styles.detailPanel}
        >
          <div className={styles.detailHeader}>
            <div>
              <h2 id="finding-detail-title" className={styles.detailTitle}>{selectedFinding.id}</h2>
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
                  setShowPrDrawer((prev) => {
                    if (prev) setPrToken("");
                    return !prev;
                  });
                }}
                aria-expanded={showPrDrawer}
                className={styles.prDrawerToggle}
              >
                <span>Create GitHub Fix PR{!canUseGithubPr ? " (Startup+)" : ""}</span>
                <span>{!canUseGithubPr ? "Upgrade ↗" : showPrDrawer ? "▲ Hide" : "▼ Open"}</span>
              </button>

              {showPrDrawer && canUseGithubPr && (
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
                  {onSnooze && (
                    <button
                      type="button"
                      className={styles.detailDismissBtn}
                      onClick={() => {
                        setShowDetailSnooze((prev) => !prev);
                        setDetailSnoozeDuration(30);
                        setDetailSnoozeReason("");
                      }}
                    >
                      {showDetailSnooze ? "Cancel Snooze" : "Snooze"}
                    </button>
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
            {showDetailSnooze && onSnooze && (
              <div className={styles.inlineSnoozeBox}>
                <div className={styles.awsInlineFields}>
                  <div className={styles.formGroup}>
                    <label htmlFor="detail-snooze-duration">Snooze duration</label>
                    <select
                      id="detail-snooze-duration"
                      value={detailSnoozeDuration}
                      onChange={(e) => setDetailSnoozeDuration(Number(e.target.value) as SnoozeDurationDays)}
                      className={styles.formInput}
                    >
                      <option value={7}>7 days</option>
                      <option value={30}>30 days</option>
                      <option value={90}>90 days</option>
                    </select>
                  </div>
                  <div className={styles.formGroup}>
                    <label htmlFor="detail-snooze-reason">Reason (optional)</label>
                    <input
                      id="detail-snooze-reason"
                      type="text"
                      maxLength={240}
                      placeholder="e.g. Planned maintenance window"
                      value={detailSnoozeReason}
                      onChange={(e) => setDetailSnoozeReason(e.target.value)}
                      className={styles.formInput}
                    />
                  </div>
                </div>
                <div style={{ display: "flex", gap: "0.5rem", justifyContent: "flex-end" }}>
                  <button
                    type="button"
                    className={styles.detailDismissBtn}
                    onClick={() => setShowDetailSnooze(false)}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className={styles.detailApproveBtn}
                    onClick={() => void handleConfirmDetailSnooze()}
                  >
                    Confirm Snooze ({detailSnoozeDuration}d)
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {confirmation && (() => {
        const preflight = confirmation.preflight;
        const requiresTypedId = Boolean(preflight?.is_destructive);
        const matchesTypedId =
          !requiresTypedId ||
          confirmation.typedResourceId.trim() === confirmation.finding.id;
        const canProceed =
          !confirmation.loading &&
          !confirmation.error &&
          Boolean(preflight?.confirmation_token) &&
          matchesTypedId;

        return (
          <AccessibleDialog
            isOpen
            onClose={() => setConfirmation(null)}
            ariaLabelledBy="confirm-title"
            backdropClassName={styles.confirmOverlay}
            dialogClassName={styles.confirmDialog}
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
                        value={confirmation.typedResourceId}
                        onChange={(e) =>
                          setConfirmation((prev) =>
                            prev ? { ...prev, typedResourceId: e.target.value } : prev,
                          )
                        }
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
                  onClick={() => setConfirmation(null)}
                  className={styles.confirmCancelBtn}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={!canProceed}
                  onClick={() => {
                    if (!preflight?.confirmation_token) return;
                    onApprove(
                      confirmation.finding.uid,
                      confirmation.actionType,
                      confirmation.targetType,
                      false,
                      preflight.confirmation_token,
                      requiresTypedId ? confirmation.typedResourceId.trim() : undefined,
                    );
                    setConfirmation(null);
                  }}
                  className={styles.confirmProceedBtn}
                >
                  {requiresTypedId ? "Confirm & Execute" : "Yes, continue"}
                </button>
              </div>
          </AccessibleDialog>
        );
      })()}

      {showReportModal && (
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
      )}

      {showDriftDrawer && driftSummary && (
        <DriftDrawer
          isOpen={showDriftDrawer}
          onClose={() => setShowDriftDrawer(false)}
          driftSummary={driftSummary}
          connectionId={connectionId}
          onItemSnoozed={onDriftItemSnoozed}
        />
      )}

      <AccessibleDialog
        isOpen={Boolean(snoozeModalFinding)}
        onClose={() => setSnoozeModalFinding(null)}
        ariaLabelledBy="snooze-finding-title"
        backdropClassName={styles.confirmOverlay}
        dialogClassName={styles.confirmDialog}
      >
        {snoozeModalFinding && (
          <>
            <h3 id="snooze-finding-title" className={styles.confirmTitle}>
              Snooze Finding
            </h3>
            <p className={styles.confirmMessage}>
              Temporarily hide <strong>{snoozeModalFinding.id}</strong> ({snoozeModalFinding.type}) from the active queue.
            </p>
            <div className={styles.formGroup}>
              <label htmlFor="row-snooze-duration">Snooze duration</label>
              <select
                id="row-snooze-duration"
                value={snoozeDuration}
                onChange={(e) => setSnoozeDuration(Number(e.target.value) as SnoozeDurationDays)}
                className={styles.formInput}
              >
                <option value={7}>7 days</option>
                <option value={30}>30 days</option>
                <option value={90}>90 days</option>
              </select>
            </div>
            <div className={styles.formGroup} style={{ marginTop: "0.75rem" }}>
              <label htmlFor="row-snooze-reason">Reason (optional)</label>
              <input
                id="row-snooze-reason"
                type="text"
                maxLength={240}
                placeholder="e.g. Scheduled migration"
                value={snoozeReason}
                onChange={(e) => setSnoozeReason(e.target.value)}
                className={styles.formInput}
              />
            </div>
            <div className={styles.confirmActions} style={{ marginTop: "1rem" }}>
              <button
                type="button"
                onClick={() => setSnoozeModalFinding(null)}
                className={styles.confirmCancelBtn}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmRowSnooze()}
                className={styles.confirmProceedBtn}
              >
                Snooze ({snoozeDuration}d)
              </button>
            </div>
          </>
        )}
      </AccessibleDialog>

      <AccessibleDialog
        isOpen={showIamModal}
        onClose={() => setShowIamModal(false)}
        ariaLabelledBy="iam-modal-title"
        backdropClassName={styles.confirmOverlay}
        dialogClassName={styles.iamModalDialog}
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
                onClick={() => setShowIamModal(false)}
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
      </AccessibleDialog>
    </div>
  );
}
