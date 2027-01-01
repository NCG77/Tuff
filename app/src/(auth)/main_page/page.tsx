"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import dynamic from "next/dynamic";
import { useRouter } from "next/navigation";
import { useAuth } from "@/app/context/AuthContext";
import StatsPanel from "@/app/components/StatsPanel";
import FindingsPanel from "@/app/components/FindingsPanel";
import ThemeToggle from "@/app/components/ThemeToggle";
import { useFocusTrap } from "@/app/components/useFocusTrap";

const LazyLoadingFallback = () => (
  <div className={styles.emptyState} role="status" aria-live="polite">
    Loading panel…
  </div>
);

const AwsConnectForm = dynamic(() => import("@/app/components/AwsConnectForm"), {
  loading: LazyLoadingFallback,
});
const LogsPanel = dynamic(() => import("@/app/components/LogsPanel"), {
  loading: LazyLoadingFallback,
});
const AlertsPanel = dynamic(() => import("@/app/components/AlertsPanel"), {
  loading: LazyLoadingFallback,
});
const HelpPanel = dynamic(() => import("@/app/components/HelpPanel"), {
  loading: LazyLoadingFallback,
});
const ResourceScanner = dynamic(() => import("@/app/components/ResourceScanner"), {
  ssr: false,
  loading: LazyLoadingFallback,
});
const PricingModal = dynamic(() => import("@/app/components/PricingModal"), {
  ssr: false,
});
import {
  Home,
  BarChart3,
  Wallet,
  FileText,
  Bell,
  HelpCircle,
  LogOut,
  ShieldAlert,
  Menu,
  X,
} from "lucide-react";
import { api, devLog, devError, extractErrorMessage, extractSafeErrorMessageFromBody, networkErrorMessage, isTuffCreditsExhausted, parseErrorDetail } from "@/app/lib/config";
import {
  COLD_START_HINT_MS,
  fetchWithTimeout,
  getFriendlyFetchErrorMessage,
  isColdStartLikely,
} from "@/app/lib/fetch";
import {
  getDevSessionKeys,
  getPreferredRegion,
  loadAwsConnection,
  setPreferredRegion,
} from "@/app/lib/credentials";
import { formatCurrency, sumSavings } from "@/app/lib/format";
import {
  clearDashboardCache,
  readDashboardCache,
  writeDashboardCache,
} from "@/app/lib/sessionCache";
import {
  buildSuppressionMap,
  computeSnoozeExpiryIso,
  getFindingSuppression,
  suppressionKey,
  type SnoozeDurationDays,
} from "@/app/lib/suppressions";
import type {
  ActionRecord,
  AlertConfig,
  DashboardTab,
  DryRunArtifact,
  Finding,
  InfrastructureLogItem,
  RemediationJob,
  ScanDriftSummary,
  SuppressionRecord,
  TierEntitlements,
  TriggeredAlert,
  UndoToastState,
} from "@/app/lib/types";
import styles from "./page.module.css";

const TAB_TITLES: Record<DashboardTab, string> = {
  all: "Cloud Resource Overview",
  cost: "Cost Explorer",
  security: "Security Findings",
  logs: "Previous Actions & Logs",
  alerts: "Alert Configuration & History",
  help: "Help & Documentation",
};

type ProfileSlice = {
  tier: string;
  credits: number;
  entitlements?: TierEntitlements | null;
  awsAccountsCount?: number;
};
type AlertsSlice = { configs: AlertConfig[]; triggered: TriggeredAlert[] };
type LogsSlice = ActionRecord[];

function mapActionLogs(logs: Array<Record<string, unknown>> | undefined): ActionRecord[] {
  return (logs ?? []).map((log) => ({
    id: String(log.id ?? ""),
    resourceId: String(log.resource_id ?? ""),
    action: String(log.action ?? ""),
    type: String(log.type ?? ""),
    timestamp: String(log.timestamp ?? ""),
    reason: log.reason ? String(log.reason) : null,
    expires_at: log.expires_at ? String(log.expires_at) : null,
    connection_id:
      typeof log.connection_id === "number" || typeof log.connection_id === "string"
        ? log.connection_id
        : null,
    role_arn: log.role_arn ? String(log.role_arn) : null,
  }));
}

function normalizePersistedFindings(raw: unknown): Finding[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object")
    .map((item, idx) => {
      const id = String(item.id ?? item.resource_id ?? `finding-${idx}`);
      const type = String(item.type ?? item.issue ?? item.res_type ?? "AWS Finding");
      const region = String(item.region ?? "us-east-1");
      const rawCost = item.cur ?? item.cost ?? item.estimated_monthly_cost;
      const rawSave = item.save ?? item.estimated_monthly_savings ?? item.estimated_savings;
      const cur =
        typeof rawCost === "number"
          ? `${formatCurrency(rawCost)}/mo`
          : typeof rawCost === "string" && rawCost.trim()
            ? rawCost
            : "$0.00/mo";
      const save =
        typeof rawSave === "number"
          ? `${formatCurrency(rawSave)}/mo`
          : typeof rawSave === "string" && rawSave.trim()
            ? rawSave
            : "$0.00/mo";
      const rawCpu = item.cpu;
      const cpu =
        typeof rawCpu === "string" && rawCpu.trim()
          ? rawCpu
          : typeof rawCpu === "number"
            ? `${rawCpu}%`
            : "N/A";
      const uid = String(item.uid ?? `${id}:${type}:${region}:${idx}`);
      return {
        ...item,
        uid,
        id,
        type,
        inst: String(item.inst ?? item.res_type ?? item.resource_type ?? type),
        region,
        cur,
        save,
        cpu,
      } as Finding;
    });
}

function mapTriggeredAlerts(
  alerts: Array<Record<string, unknown>> | undefined,
): TriggeredAlert[] {
  return (alerts ?? []).map((alert) => ({
    id: alert.id as number,
    configId: String(alert.configId ?? ""),
    resourceId: String(alert.resourceId ?? ""),
    resourceType: String(alert.resourceType ?? ""),
    metric: String(alert.metric ?? ""),
    value: Number(alert.value ?? 0),
    threshold: Number(alert.threshold ?? 0),
    condition: String(alert.condition ?? ""),
    timestamp: String(alert.timestamp ?? ""),
  }));
}

function mapAlertConfigs(configs: Array<Record<string, unknown>> | undefined): AlertConfig[] {
  return (configs ?? []).map((c) => ({
    id: String(c.id ?? ""),
    resourceType: String(c.resourceType ?? ""),
    metric: String(c.metric ?? ""),
    threshold: Number(c.threshold ?? 0),
    thresholdType: String(c.thresholdType ?? ""),
    created_at: c.created_at ? String(c.created_at) : undefined,
  }));
}

/**
 * Map a finding to the remediation the backend should run.
 *
 * Order matters: "Scaling Candidate (EC2)" also contains "EC2", so the more
 * specific issue types are checked first.
 */
function defaultActionFor(finding: Finding): string {
  const type = finding.type || "";
  const lower = type.toLowerCase();
  if (lower.includes("security group") || lower.includes("security_group")) {
    return "revoke_sg_ingress";
  }
  if (lower.includes("log")) return "set_log_retention";
  if (lower.includes("elastic ip") || lower.includes("elastic_ip")) return "release_eip";
  if (lower.includes("nat")) return "delete_nat_gateway";
  if (lower.includes("snapshot")) return "manual_review";
  if (type.includes("Volume")) return "delete_volume";
  if (type.includes("S3")) return "secure_s3";
  if (type.includes("Scaling")) return "scale_instance";
  // Stopping an idle database is reversible; deleting it is not.
  if (type.includes("RDS")) return "stop_rds";
  if (type.includes("VPC")) return "delete_vpc";
  // Already stopped — terminate (after user confirms) rather than stop again.
  if (type.includes("Stopped")) return "delete_instance";
  return "stop_instance";
}

function matchesResourceCategory(findingType: string, category: string): boolean {
  const lowerType = findingType.toLowerCase();
  const lowerCat = category.toLowerCase();
  if (lowerCat === "ebs" || lowerCat === "volume") {
    return lowerType.includes("volume") || lowerType.includes("ebs") || lowerType.includes("gp2");
  }
  if (lowerCat === "eip") {
    return (
      lowerType.includes("elastic ip") ||
      lowerType.includes("elastic_ip") ||
      lowerType.includes("eip")
    );
  }
  if (lowerCat === "snapshots" || lowerCat === "snapshot") {
    return lowerType.includes("snapshot");
  }
  if (lowerCat === "logs" || lowerCat === "log_group") {
    return (
      lowerType.includes("log_group") ||
      lowerType.includes("log retention") ||
      lowerType.includes("cloudwatch") ||
      lowerType.includes("log group")
    );
  }
  if (lowerCat === "elb" || lowerCat === "load_balancer") {
    return (
      lowerType.includes("load_balancer") ||
      lowerType.includes("load balancer") ||
      lowerType.includes("alb") ||
      lowerType.includes("nlb")
    );
  }
  if (lowerCat === "sg" || lowerCat === "security_group") {
    return (
      lowerType.includes("security_group") ||
      lowerType.includes("security group") ||
      lowerType.includes("sg ingress")
    );
  }
  if (lowerCat === "ai" || lowerCat === "ai_endpoint") {
    return (
      lowerType.includes("ai_endpoint") ||
      lowerType.includes("ai endpoint") ||
      lowerType.includes("sagemaker") ||
      lowerType.includes("bedrock")
    );
  }
  return lowerType.includes(lowerCat);
}

export default function MainPage() {
  const { user, loading, logout } = useAuth();
  const router = useRouter();

  const [findings, setFindings] = useState<Finding[]>([]);
  const [approved, setApproved] = useState(new Set<string>());
  const [remediated, setRemediated] = useState(new Set<string>());
  const [suppressions, setSuppressions] = useState<Record<string, SuppressionRecord>>({});
  const [activeConnectionId, setActiveConnectionId] = useState<number | null>(null);
  const [undoToast, setUndoToast] = useState<UndoToastState | null>(null);
  const undoTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [activeTab, setActiveTab] = useState<DashboardTab>("all");
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [showAwsForm, setShowAwsForm] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [scanningResource, setScanningResource] = useState<string | null>(null);
  const [actionHistory, setActionHistory] = useState<ActionRecord[]>([]);
  const [costTabScanned, setCostTabScanned] = useState(false);
  const [useAi, setUseAi] = useState(true);

  const [tier, setTier] = useState<string>("free");
  const [aiRemaining, setAiRemaining] = useState<number | null>(null);
  const [credits, setCredits] = useState<number>(0);
  const [entitlements, setEntitlements] = useState<TierEntitlements | null>(null);
  const [awsAccountsCount, setAwsAccountsCount] = useState<number>(0);
  const [driftSummary, setDriftSummary] = useState<ScanDriftSummary | null>(null);
  const [isPricingModalOpen, setIsPricingModalOpen] = useState(false);
  const [isMobileMenuOpen, setIsMobileMenuOpen] = useState(false);

  const [alertConfigs, setAlertConfigs] = useState<AlertConfig[]>([]);
  const [triggeredAlerts, setTriggeredAlerts] = useState<TriggeredAlert[]>([]);
  const [pendingAlerts, setPendingAlerts] = useState<TriggeredAlert[]>([]);
  const [dryRunArtifacts, setDryRunArtifacts] = useState<Record<string, DryRunArtifact>>({});
  const [activeJobs, setActiveJobs] = useState<Record<string, RemediationJob>>({});
  const [isColdStarting, setIsColdStarting] = useState(false);

  // Bumped to force a profile refresh after checkout (bypasses session cache).
  const [profileVersion, setProfileVersion] = useState(0);
  const [bootstrapDoneFor, setBootstrapDoneFor] = useState<string | null>(null);
  const [alertsLoadedFor, setAlertsLoadedFor] = useState<string | null>(null);
  const [logsLoadedFor, setLogsLoadedFor] = useState<string | null>(null);
  const [latestScanLoadedFor, setLatestScanLoadedFor] = useState<string | null>(null);
  const [scanSeq, setScanSeq] = useState(0);
  const [alertRuleSeq, setAlertRuleSeq] = useState(0);
  const notifiedAlertIds = useRef(new Set<string>());
  const alertWorkerRef = useRef<Worker | null>(null);
  const jobTimersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());
  const lastServerEvalKeyRef = useRef<string>("");

  useEffect(() => {
    if (!loading && !user) router.replace("/src/login_page");
  }, [user, loading, router]);

  useEffect(() => {
    if (!user) return;
    const url = new URL(window.location.href);
    const result = url.searchParams.get("paypal");
    if (result !== "returned" && result !== "cancelled") return;
    let timer: ReturnType<typeof setInterval> | undefined;
    const start = setTimeout(() => {
      for (const param of ["paypal", "subscription_id", "ba_token", "token"]) {
        url.searchParams.delete(param);
      }
      window.history.replaceState(null, "", url);
      if (result === "cancelled") {
        setNotice("PayPal checkout was cancelled. You can resume it from billing.");
        return;
      }
      setNotice("PayPal checkout returned. Your plan updates after payment confirmation.");
      setProfileVersion((version) => version + 1);
      let attempts = 0;
      timer = setInterval(() => {
        setProfileVersion((version) => version + 1);
        if (++attempts === 6) clearInterval(timer);
      }, 5000);
    }, 0);
    return () => {
      clearTimeout(start);
      if (timer) clearInterval(timer);
    };
  }, [user]);

  const [isMobileViewport, setIsMobileViewport] = useState(false);
  const sidebarRef = useRef<HTMLElement | null>(null);
  const sidebarBackdropRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(max-width: 768px)");
    const syncViewport = (matches: boolean) => {
      setIsMobileViewport(matches);
      if (!matches) setIsMobileMenuOpen(false);
    };
    syncViewport(mq.matches);
    const onChange = (e: MediaQueryListEvent) => syncViewport(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  useFocusTrap({
    isOpen: isMobileViewport && isMobileMenuOpen,
    containerRef: sidebarRef,
    excludeFromInertRef: sidebarBackdropRef,
    onEscape: () => setIsMobileMenuOpen(false),
  });

  const authHeaders = useCallback(async () => {
    if (!user) return null;
    const token = await user.getIdToken();
    return {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    };
  }, [user]);

  // Landing: hydrate profile, alerts, latest scan, and drift in one bootstrap call on mount;
  // subsequent profileVersion bumps refresh profile only.
  useEffect(() => {
    if (!user) return;

    let cancelled = false;
    const uid = user.uid;
    const isInitialMount = profileVersion === 0;

    const loadProfile = async () => {
      if (isInitialMount) {
        const cached = readDashboardCache<ProfileSlice>(uid, "profile");
        if (cached) {
          setTier(cached.tier);
          setCredits(cached.credits);
          if (cached.entitlements !== undefined) {
            setEntitlements(cached.entitlements ?? null);
          }
          if (typeof cached.awsAccountsCount === "number") {
            setAwsAccountsCount(cached.awsAccountsCount);
          }
        }
        const cachedAlerts = readDashboardCache<AlertsSlice>(uid, "alerts");
        if (cachedAlerts) {
          setAlertConfigs(cachedAlerts.configs);
          setTriggeredAlerts(cachedAlerts.triggered);
        }
      }

      const token = await user.getIdToken();
      if (cancelled) return;

      const startedAt = Date.now();
      const wakeTimer = setTimeout(() => {
        if (!cancelled) setIsColdStarting(true);
      }, COLD_START_HINT_MS);

      const includeParam = isInitialMount
        ? "profile,alerts,latest_scan,drift,suppressions"
        : "profile,suppressions";

      try {
        const res = await fetchWithTimeout(
          `${api.endpoints.meBootstrap}?include=${includeParam}`,
          {
            headers: {
              "Content-Type": "application/json",
              Authorization: `Bearer ${token}`,
            },
          },
          45_000,
        );
        if (cancelled) return;
        setIsColdStarting(false);

        if (res.ok) {
          const data = await res.json();
          if (cancelled) return;
          const tierValue = data.profile?.tier ?? "free";
          const creditsValue =
            typeof data.profile?.credits === "number" ? data.profile.credits : 0;
          const entitlementsValue: TierEntitlements | null =
            data.profile?.entitlements ?? data.entitlements ?? null;
          const accountsCountValue =
            typeof data.profile?.aws_accounts_count === "number"
              ? data.profile.aws_accounts_count
              : typeof data.aws_accounts_count === "number"
                ? data.aws_accounts_count
                : 0;
          setAiRemaining(data.profile?.ai_remaining ?? null);
          setTier(tierValue);
          setCredits(creditsValue);
          setEntitlements(entitlementsValue);
          setAwsAccountsCount(accountsCountValue);
          if (typeof data.profile?.active_connection_id === "number") {
            setActiveConnectionId(data.profile.active_connection_id);
          } else if (data.profile?.active_connection_id === null) {
            setActiveConnectionId(loadAwsConnection(uid)?.connectionId ?? null);
          }
          if ("suppressions" in data && Array.isArray(data.suppressions)) {
            setSuppressions(buildSuppressionMap(data.suppressions as SuppressionRecord[]));
          }
          writeDashboardCache<ProfileSlice>(uid, "profile", {
            tier: tierValue,
            credits: creditsValue,
            entitlements: entitlementsValue,
            awsAccountsCount: accountsCountValue,
          });

          if (isInitialMount) {
            if ("alerts" in data) {
              const configs = mapAlertConfigs(data.alerts?.configs);
              const triggered = mapTriggeredAlerts(data.alerts?.triggered);
              setAlertConfigs(configs);
              setTriggeredAlerts(triggered);
              setAlertsLoadedFor(uid);
              writeDashboardCache<AlertsSlice>(uid, "alerts", { configs, triggered });
            }
            if ("latest_scan" in data) {
              const restored = normalizePersistedFindings(data.latest_scan?.findings);
              if (restored.length > 0) {
                setFindings((prev) => (prev.length > 0 ? prev : restored));
              }
              setLatestScanLoadedFor(uid);
            }
            if ("drift" in data) {
              setDriftSummary((data.drift as ScanDriftSummary | null) ?? null);
            }
            setBootstrapDoneFor(uid);
          }

          if (typeof data.timing_ms === "number") {
            devLog(`bootstrap ${includeParam} ${data.timing_ms}ms`);
          }
        } else {
          setError(
            await extractErrorMessage(
              res,
              "Could not load your profile. Some features may be unavailable.",
            ),
          );
        }
      } catch (err) {
        if (!cancelled) {
          const elapsed = Date.now() - startedAt;
          setIsColdStarting(isColdStartLikely(err, elapsed));
          setError(getFriendlyFetchErrorMessage(err, elapsed));
          devError("Failed to load profile:", err);
        }
      } finally {
        clearTimeout(wakeTimer);
      }
    };

    loadProfile();
    return () => {
      cancelled = true;
    };
  }, [user, profileVersion]);

  // Alerts tab (and after a scan): load configs + history in one bootstrap call.
  useEffect(() => {
    if (!user) return;
    const shouldLoad = activeTab === "alerts" || findings.length > 0;
    if (!shouldLoad) return;
    if (alertsLoadedFor === user.uid) return;

    let cancelled = false;
    const uid = user.uid;

    const loadAlerts = async () => {
      const cached = readDashboardCache<AlertsSlice>(uid, "alerts");
      if (cached) {
        setAlertConfigs(cached.configs);
        setTriggeredAlerts(cached.triggered);
        setAlertsLoadedFor(uid);
        return;
      }

      const token = await user.getIdToken();
      if (cancelled) return;

      try {
        const res = await fetch(`${api.endpoints.meBootstrap}?include=alerts`, {
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
        }).catch(() => null);
        if (cancelled || !res) return;

        if (res.ok) {
          const data = await res.json();
          if (cancelled) return;
          const configs = mapAlertConfigs(data.alerts?.configs);
          const triggered = mapTriggeredAlerts(data.alerts?.triggered);
          setAlertConfigs(configs);
          setTriggeredAlerts(triggered);
          setAlertsLoadedFor(uid);
          writeDashboardCache<AlertsSlice>(uid, "alerts", { configs, triggered });
          if (typeof data.timing_ms === "number") {
            devLog(`bootstrap alerts ${data.timing_ms}ms`);
          }
        } else {
          setError(await extractErrorMessage(res, "Could not load your alerts."));
        }
      } catch (err) {
        if (!cancelled) devError("Failed to load alerts:", err);
      }
    };

    loadAlerts();
    return () => {
      cancelled = true;
    };
  }, [user, activeTab, findings.length, alertsLoadedFor]);

  // Logs tab only.
  useEffect(() => {
    if (!user || activeTab !== "logs") return;
    if (logsLoadedFor === user.uid) return;

    let cancelled = false;
    const uid = user.uid;

    const loadLogs = async () => {
      const cached = readDashboardCache<LogsSlice>(uid, "logs");
      if (cached) {
        setActionHistory(cached);
        setLogsLoadedFor(uid);
        return;
      }

      const token = await user.getIdToken();
      if (cancelled) return;

      try {
        const res = await fetch(`${api.endpoints.meBootstrap}?include=logs`, {
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
        }).catch(() => null);
        if (cancelled || !res) return;

        if (res.ok) {
          const data = await res.json();
          if (cancelled) return;
          const logs = mapActionLogs(data.logs);
          setActionHistory(logs);
          setLogsLoadedFor(uid);
          writeDashboardCache<LogsSlice>(uid, "logs", logs);
          if (typeof data.timing_ms === "number") {
            devLog(`bootstrap logs ${data.timing_ms}ms`);
          }
        } else {
          setError(await extractErrorMessage(res, "Could not load your action history."));
        }
      } catch (err) {
        if (!cancelled) devError("Failed to load logs:", err);
      }
    };

    loadLogs();
    return () => {
      cancelled = true;
    };
  }, [user, activeTab, logsLoadedFor]);

  const dismissed = useMemo(() => {
    const next = new Set(remediated);
    for (const f of findings) {
      if (getFindingSuppression(suppressions, f)) {
        next.add(f.uid);
      }
    }
    return next;
  }, [remediated, findings, suppressions]);

  const activeFindings = useMemo(
    () => findings.filter((f) => !dismissed.has(f.uid)),
    [findings, dismissed],
  );

  const totalSavings = useMemo(() => sumSavings(activeFindings), [activeFindings]);

  /**
   * Alerts the client evaluated locally, merged with the server's history.
   *
   * The worker result used to replace `triggeredAlerts` outright, which wiped
   * the persisted history from `/api/alerts/triggered` and left the Alerts tab
   * empty whenever there were no current findings.
   */
  const visibleAlerts = useMemo(() => {
    // Locally evaluated alerts only apply while there are findings and
    // thresholds to compare them against.
    const localAlerts =
      findings.length > 0 && alertConfigs.length > 0 ? pendingAlerts : [];
    const seen = new Set(triggeredAlerts.map((a) => `${a.configId}-${a.resourceId}`));
    const merged = [...triggeredAlerts];
    localAlerts.forEach((alert) => {
      const key = `${alert.configId}-${alert.resourceId}`;
      if (!seen.has(key)) {
        seen.add(key);
        merged.push(alert);
      }
    });
    return merged;
  }, [triggeredAlerts, pendingAlerts, findings.length, alertConfigs.length]);

  // Read inside the worker effect without making `dismissed` a dependency,
  // which would re-run the evaluation on every dismissal.
  const dismissedRef = useRef(dismissed);
  useEffect(() => {
    dismissedRef.current = dismissed;
  }, [dismissed]);

  // Fallback only if the initial bootstrap response omitted latest_scan.
  useEffect(() => {
    if (!user) return;
    if (bootstrapDoneFor !== user.uid) return;
    if (latestScanLoadedFor === user.uid) return;
    let cancelled = false;
    const uid = user.uid;

    const loadLatestScan = async () => {
      try {
        const token = await user.getIdToken();
        if (cancelled) return;
        const listRes = await fetchWithTimeout(`${api.endpoints.infrastructureLogs}?limit=5`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!listRes.ok || cancelled) {
          if (!cancelled) setLatestScanLoadedFor(uid);
          return;
        }
        const listData = await listRes.json();
        const logs: InfrastructureLogItem[] = Array.isArray(listData?.logs) ? listData.logs : [];
        const latest = logs.find((l) => l.status === "completed" || l.status === "partial");
        if (!latest?.scan_id || cancelled) {
          if (!cancelled) setLatestScanLoadedFor(uid);
          return;
        }

        const detailRes = await fetchWithTimeout(
          `${api.endpoints.infrastructureLogs}/${encodeURIComponent(latest.scan_id)}`,
          {
            headers: { Authorization: `Bearer ${token}` },
          },
        );
        if (!detailRes.ok || cancelled) {
          if (!cancelled) setLatestScanLoadedFor(uid);
          return;
        }
        const detailData = await detailRes.json();
        if (cancelled) return;
        const restored = normalizePersistedFindings(detailData?.scan?.findings);
        if (restored.length > 0) {
          setFindings((prev) => (prev.length > 0 ? prev : restored));
        }
        setLatestScanLoadedFor(uid);
      } catch (err) {
        if (!cancelled) {
          devLog("Failed to restore latest scan:", err);
          setLatestScanLoadedFor(uid);
        }
      }
    };

    void loadLatestScan();
    return () => {
      cancelled = true;
    };
  }, [user, bootstrapDoneFor, latestScanLoadedFor]);

  // Cleanup any active job polling timers on unmount.
  useEffect(() => {
    const timers = jobTimersRef.current;
    return () => {
      timers.forEach((id) => clearTimeout(id));
      timers.clear();
    };
  }, []);

  // Persistent alertWorker lifecycle (single worker ref + error handler + unmount cleanup).
  useEffect(() => {
    return () => {
      alertWorkerRef.current?.terminate();
      alertWorkerRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (alertConfigs.length === 0 || findings.length === 0) {
      return;
    }

    if (!alertWorkerRef.current) {
      try {
        const worker = new Worker(new URL("../../../workers/alertWorker.ts", import.meta.url));
        worker.onmessage = (event) => {
          const newAlerts: TriggeredAlert[] = event.data ?? [];
          setPendingAlerts(newAlerts);

          newAlerts.forEach((alert) => {
            const key = String(alert.id);
            if (notifiedAlertIds.current.has(key)) return;
            notifiedAlertIds.current.add(key);

            if (
              typeof window !== "undefined" &&
              "Notification" in window &&
              Notification.permission === "granted"
            ) {
              new Notification("Tuff alert triggered", {
                body: `${alert.resourceId} (${alert.resourceType}) crossed your ${alert.metric} threshold.`,
                icon: "/favicon.ico",
              });
            }
          });
        };
        worker.onerror = (err) => {
          devLog("alertWorker error:", err.message);
        };
        alertWorkerRef.current = worker;
      } catch (err) {
        devLog("Failed to start alertWorker:", err);
        return;
      }
    }

    alertWorkerRef.current.postMessage({
      alertConfigs,
      findings,
      dismissedList: Array.from(dismissedRef.current),
    });
  }, [findings, alertConfigs]);

  // Server-side alert evaluation runs only after a fresh live scan (scanSeq > 0)
  // or when the user adds a new alert rule while viewing findings (alertRuleSeq > 0).
  useEffect(() => {
    if (!user || alertConfigs.length === 0 || findings.length === 0) return;
    if (entitlements?.alerts === false) return;
    if (scanSeq === 0 && alertRuleSeq === 0) return;

    const evalKey = `${scanSeq}:${alertRuleSeq}:${findings.length}`;
    if (lastServerEvalKeyRef.current === evalKey) return;
    lastServerEvalKeyRef.current = evalKey;

    const evaluateOnServer = async () => {
      const headers = await authHeaders();
      if (!headers) return;
      try {
        const res = await fetchWithTimeout(api.endpoints.alertsEvaluate, {
          method: "POST",
          headers,
          body: JSON.stringify({ findings }),
        });
        if (res.ok) {
          const data = await res.json();
          if (data.alerts?.length) {
            setTriggeredAlerts((prev) => [...data.alerts, ...prev]);
          }
        }
      } catch (err) {
        devLog("Backend alert evaluation unavailable:", err);
      }
    };
    void evaluateOnServer();
  }, [user, scanSeq, alertRuleSeq, findings, alertConfigs, entitlements?.alerts, authHeaders]);

  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(null), 6000);
    return () => clearTimeout(timer);
  }, [notice]);

  const [driftVersion, setDriftVersion] = useState(0);
  useEffect(() => {
    if (!user || driftVersion === 0 || entitlements?.drift_history !== true) {
      return;
    }
    let cancelled = false;

    const loadInitialDrift = async () => {
      try {
        const token = await user.getIdToken();
        if (cancelled) return;
        const res = await fetch(api.endpoints.scansDrift, {
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
        });
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as ScanDriftSummary;
        if (!cancelled) {
          setDriftSummary(data);
        }
      } catch (err) {
        if (!cancelled) {
          devLog("Failed to load scan drift summary", err);
        }
      }
    };

    void loadInitialDrift();
    return () => {
      cancelled = true;
    };
  }, [user, driftVersion, entitlements?.drift_history]);

  const handleConnectionChange = useCallback(
    (nextCount?: number) => {
      setDriftSummary(null);
      setDriftVersion((version) => version + 1);
      setFindings([]);
      setRemediated(new Set());
      setSuppressions({});
      setUndoToast(null);
      setSelectedFinding(null);
      setCostTabScanned(false);
      if (user?.uid) {
        setActiveConnectionId(loadAwsConnection(user.uid)?.connectionId ?? null);
      }
      if (typeof nextCount === "number") {
        setAwsAccountsCount(nextCount);
      }
      if (user?.uid) {
        writeDashboardCache<ProfileSlice>(user.uid, "profile", {
          tier,
          credits,
          entitlements,
          awsAccountsCount: typeof nextCount === "number" ? nextCount : awsAccountsCount,
        });
      }
      setProfileVersion((v) => v + 1);
    },
    [user, tier, credits, entitlements, awsAccountsCount],
  );

  const handleScanSuccess = useCallback(
    (
      liveData: Finding[],
      meta?: {
        region: string;
        roleArn?: string;
        useAi?: boolean;
        suppressions?: SuppressionRecord[];
        connectionId?: number | null;
      },
    ) => {
      setFindings(liveData);
      setScanSeq((prev) => prev + 1);
      if (meta?.region) setPreferredRegion(meta.region);
      if (typeof meta?.useAi === "boolean") setUseAi(meta.useAi);
      if (meta?.connectionId !== undefined) {
        setActiveConnectionId(meta.connectionId);
      }
      let nextSuppressions = suppressions;
      if (Array.isArray(meta?.suppressions)) {
        nextSuppressions = buildSuppressionMap(meta.suppressions);
        setSuppressions(nextSuppressions);
      }
      setApproved(new Set());
      setRemediated(new Set());
      const firstActive = liveData.find((f) => !getFindingSuppression(nextSuppressions, f)) ?? null;
      setSelectedFinding(firstActive);
      setCostTabScanned(true);
      setShowAwsForm(false);
      const visibleCount = liveData.filter((f) => !getFindingSuppression(nextSuppressions, f)).length;
      setNotice(
        visibleCount > 0
          ? `Scan complete — ${visibleCount} finding(s) need review.`
          : "Scan complete — no waste or exposure detected.",
      );
      setDriftVersion((version) => version + 1);
      setProfileVersion((version) => version + 1);
    },
    [suppressions],
  );

  const pollRemediationJob = useCallback(
    (uid: string, jobId: string, targetFinding: Finding) => {
      const scheduleNext = (attempt: number) => {
        if (attempt >= 30) {
          setActiveJobs((prev) => {
            const next = { ...prev };
            delete next[uid];
            return next;
          });
          setApproved((prev) => {
            const next = new Set(prev);
            next.delete(uid);
            return next;
          });
          setError(`Job ${jobId} is still running in the background. Check Remediation Audit in Logs.`);
          return;
        }

        const timer = setTimeout(async () => {
          jobTimersRef.current.delete(timer);
          const headers = await authHeaders();
          if (!headers) return;

          try {
            const res = await fetchWithTimeout(api.endpoints.executeJob(jobId), {
              headers,
            });
            if (!res.ok) {
              setError(await extractErrorMessage(res, "Could not check remediation job status."));
              return;
            }
            const job = (await res.json()) as RemediationJob;
            const status = String(job.status || "").toLowerCase();

            if (status === "completed" || status === "succeeded" || status === "done") {
              setActiveJobs((prev) => {
                const next = { ...prev };
                delete next[uid];
                return next;
              });
              setNotice(job.message || `Resize job completed for ${targetFinding.id}.`);
              setRemediated((prev) => new Set(prev).add(uid));
              setSelectedFinding((prev) => (prev?.uid === uid ? null : prev));
              return;
            }

            if (status === "failed" || status === "error") {
              setActiveJobs((prev) => {
                const next = { ...prev };
                delete next[uid];
                return next;
              });
              setApproved((prev) => {
                const next = new Set(prev);
                next.delete(uid);
                return next;
              });
              setError(job.message || `Remediation job failed for ${targetFinding.id}.`);
              return;
            }

            setActiveJobs((prev) => ({ ...prev, [uid]: { ...job, job_id: jobId } }));
            scheduleNext(attempt + 1);
          } catch (err) {
            devLog("Job polling error:", err);
            scheduleNext(attempt + 1);
          }
        }, 3000);

        jobTimersRef.current.add(timer);
      };

      scheduleNext(0);
    },
    [authHeaders],
  );

  const handleApprove = async (
    uid: string,
    actionTypeOverride?: string,
    targetTypeOverride?: string,
    dryRun?: boolean,
    confirmationToken?: string,
    confirmResourceId?: string,
  ) => {
    const targetFinding = findings.find((f) => f.uid === uid);
    if (!targetFinding) return;

    const actionType = actionTypeOverride || defaultActionFor(targetFinding);
    if (actionType === "manual_review") {
      setError("Snapshots require manual review before deletion to protect AMI/backup dependencies.");
      return;
    }

    if (
      !actionTypeOverride &&
      (targetFinding.actionable === false || targetFinding.metrics?.actionable === false)
    ) {
      setError(
        "This finding is informational or blocked by dependencies. Tuff will not change the resource.",
      );
      return;
    }

    const headers = await authHeaders();
    if (!headers || !user) {
      setError("Your session expired. Please sign in again.");
      return;
    }

    const conn = loadAwsConnection(user.uid);
    const devKeys = getDevSessionKeys();
    if (!conn?.roleArn && !devKeys) {
      setError("Connect your AWS account before approving an action.");
      setShowAwsForm(true);
      return;
    }

    const awsAuthPayload = conn?.roleArn
      ? { role_arn: conn.roleArn }
      : {
          aws_access_key: devKeys!.accessKey,
          aws_secret_key: devKeys!.secretKey,
        };
    const defaultRegion = conn?.region || devKeys?.region || getPreferredRegion();

    setError(null);
    setApproved((prev) => new Set(prev).add(uid));

    const revertApproval = () =>
      setApproved((prev) => {
        const next = new Set(prev);
        next.delete(uid);
        return next;
      });

    try {
      const response = await fetchWithTimeout(api.endpoints.execute, {
        method: "POST",
        headers,
        body: JSON.stringify({
          ...awsAuthPayload,
          region:
            targetFinding.region && targetFinding.region !== "global"
              ? targetFinding.region
              : defaultRegion,
          resource_id: targetFinding.id,
          action_type: actionType,
          target_type:
            actionType === "scale_instance"
              ? targetTypeOverride || targetFinding.metrics?.suggested_type || "t3.micro"
              : undefined,
          dry_run: Boolean(dryRun),
          confirmation_token: dryRun ? undefined : confirmationToken,
          confirm_resource_id: dryRun ? undefined : confirmResourceId,
        }),
      });

      if (!response.ok) {
        setError(await extractErrorMessage(response, "Failed to execute that action."));
        revertApproval();
        return;
      }

      const result = await response.json();
      if (dryRun) {
        revertApproval();
        const cliCmd = result.cli_command ?? result.artifacts?.cli_command;
        const tfDiff = result.terraform_diff ?? result.artifacts?.terraform_diff;
        setDryRunArtifacts((prev) => ({
          ...prev,
          [uid]: {
            uid,
            resourceId: targetFinding.id,
            actionType,
            message: result.message || "Dry-run preview succeeded (no AWS changes applied).",
            cli_command: typeof cliCmd === "string" ? cliCmd : undefined,
            terraform_diff: typeof tfDiff === "string" ? tfDiff : undefined,
            timestamp: new Date().toISOString(),
          },
        }));
        setNotice(
          result.message
            ? `Dry-run preview: ${result.message}`
            : "Dry-run preview succeeded (no AWS changes applied).",
        );
        return;
      }

      if (response.status === 202 && result.job_id) {
        const jobId = String(result.job_id);
        setActiveJobs((prev) => ({
          ...prev,
          [uid]: {
            job_id: jobId,
            status: String(result.status || "stopping"),
            message: result.message,
            resource_id: targetFinding.id,
            action_type: actionType,
          },
        }));
        setNotice(result.message || `Resize job ${jobId} started — polling progress…`);
        pollRemediationJob(uid, jobId, targetFinding);
        return;
      }

      setNotice(result.message || "Action completed.");

      try {
        const resolvedConnId =
          activeConnectionId ?? (user ? loadAwsConnection(user.uid)?.connectionId ?? null : null);
        const res = await fetch(api.endpoints.actionLogs, {
          method: "POST",
          headers,
          body: JSON.stringify({
            resource_id: targetFinding.id,
            action: "Approved",
            resource_type: targetFinding.type,
            connection_id: resolvedConnId ?? undefined,
          }),
        });
        if (res.ok) {
          const data = await res.json();
          setActionHistory((prev) => [
            {
              id: data.log_id,
              resourceId: targetFinding.id,
              action: "Approved",
              type: targetFinding.type,
              timestamp: data.timestamp,
              connection_id: data.connection_id ?? resolvedConnId,
            },
            ...prev,
          ]);
          setLogsLoadedFor(null);
        }
      } catch {
        devLog("Could not record the action log entry");
      }

      setRemediated((prev) => new Set(prev).add(uid));
      setSelectedFinding((prev) => (prev?.uid === uid ? null : prev));
    } catch (err) {
      devError("Remediation request failed", err);
      setError(networkErrorMessage());
      revertApproval();
    }
  };

  const handleScanResourceType = async (
    resourceType: string,
    regionOverride?: string,
    useAiOverride?: boolean,
  ) => {
    const headers = await authHeaders();
    if (!headers || !user) {
      setError("Your session expired. Please sign in again.");
      return;
    }

    const conn = loadAwsConnection(user.uid);
    const devKeys = getDevSessionKeys();
    if (!conn?.roleArn && !devKeys) {
      setError("Connect your AWS account first, then run a scan.");
      setShowAwsForm(true);
      return;
    }

    const awsAuthPayload = conn?.roleArn
      ? { role_arn: conn.roleArn }
      : {
          aws_access_key: devKeys!.accessKey,
          aws_secret_key: devKeys!.secretKey,
        };

    setScanningResource(resourceType);
    setError(null);

    const targetRegion =
      regionOverride || conn?.region || devKeys?.region || getPreferredRegion();
    const effectiveUseAi = typeof useAiOverride === "boolean" ? useAiOverride : useAi;
    const services = resourceType === "all" ? undefined : [resourceType];

    const startedAt = Date.now();
    const wakeTimer = setTimeout(() => setIsColdStarting(true), COLD_START_HINT_MS);

    try {
      const response = await fetchWithTimeout(
        api.endpoints.analyze,
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            ...awsAuthPayload,
            region: targetRegion,
            use_ai: effectiveUseAi,
            ...(services ? { services } : {}),
          }),
        },
        120_000,
      );
      setIsColdStarting(false);

      if (!response.ok) {
        const bodyText = await response.text();
        const detail = parseErrorDetail(bodyText);
        if (isTuffCreditsExhausted(response.status, detail)) {
          setIsPricingModalOpen(true);
          return;
        }
        setError(
          extractSafeErrorMessageFromBody(
            response.status,
            bodyText,
            `We couldn't scan your ${resourceType} resources right now. Please try again.`,
          ),
        );
        return;
      }

      const data = await response.json();
      if (!Array.isArray(data?.data)) {
        setError("The server returned an unexpected response.");
        return;
      }

      if (typeof data.credits_remaining === "number") {
        setCredits(data.credits_remaining);
        if (user?.uid) {
          writeDashboardCache<ProfileSlice>(user.uid, "profile", {
            tier,
            credits: data.credits_remaining,
            entitlements,
            awsAccountsCount,
          });
        }
      }

      const all: Finding[] = data.data;
      const scanSuppressions: SuppressionRecord[] | undefined = Array.isArray(data.suppressions)
        ? (data.suppressions as SuppressionRecord[])
        : undefined;
      const scanConnectionId: number | null | undefined =
        typeof data.connection_id === "number"
          ? data.connection_id
          : data.connection_id === null
            ? null
            : undefined;
      if (resourceType === "all") {
        handleScanSuccess(all, {
          region: targetRegion,
          useAi: effectiveUseAi,
          ...(scanSuppressions !== undefined ? { suppressions: scanSuppressions } : {}),
          ...(scanConnectionId !== undefined ? { connectionId: scanConnectionId } : {}),
        });
        return;
      }

      const filtered = all.filter((f) => matchesResourceCategory(f.type, resourceType));
      handleScanSuccess(filtered, {
        region: targetRegion,
        useAi: effectiveUseAi,
        ...(scanSuppressions !== undefined ? { suppressions: scanSuppressions } : {}),
        ...(scanConnectionId !== undefined ? { connectionId: scanConnectionId } : {}),
      });
      if (filtered.length === 0 && all.length > 0) {
        setNotice(
          `No ${resourceType} findings. Tuff found ${all.length} finding(s) in other resource types — switch to "All Resources" to see them.`,
        );
      }
    } catch (err) {
      const elapsed = Date.now() - startedAt;
      setIsColdStarting(isColdStartLikely(err, elapsed));
      devError("Scan request failed", err);
      setError(getFriendlyFetchErrorMessage(err, elapsed, networkErrorMessage()));
    } finally {
      clearTimeout(wakeTimer);
      setScanningResource(null);
    }
  };

  const handleAddAlert = async (alertData: Omit<AlertConfig, "id">) => {
    const headers = await authHeaders();
    if (!headers) {
      setError("Your session expired. Please sign in again.");
      return;
    }

    if (!Number.isFinite(alertData.threshold)) {
      setError("Please enter a numeric threshold value.");
      return;
    }

    try {
      const res = await fetch(api.endpoints.alertsConfig, {
        method: "POST",
        headers,
        body: JSON.stringify(alertData),
      });

      if (!res.ok) {
        setError(await extractErrorMessage(res, "Failed to save the alert."));
        return;
      }

      const data = await res.json();
      setAlertConfigs((prev) => [{ ...alertData, id: data.alert.id }, ...prev]);
      setAlertRuleSeq((prev) => prev + 1);
      setError(null);
      setNotice("Alert created.");

      // Asked here, in response to a deliberate action, rather than on page
      // load where browsers ignore or penalise the prompt.
      if (typeof window !== "undefined" && "Notification" in window && Notification.permission === "default") {
        Notification.requestPermission().catch(() => undefined);
      }
    } catch (err) {
      devError("Alert creation failed", err);
      setError(networkErrorMessage());
    }
  };

  const handleRemoveAlert = async (alertId: string) => {
    const previous = alertConfigs;
    setAlertConfigs((prev) => prev.filter((a) => a.id !== alertId));

    const headers = await authHeaders();
    if (!headers) return;

    try {
      const res = await fetch(`${api.endpoints.alertsConfig}/${alertId}`, {
        method: "DELETE",
        headers,
      });
      if (!res.ok) {
        // Put the row back rather than leaving the UI out of step with the server.
        setAlertConfigs(previous);
        setError(await extractErrorMessage(res, "Could not remove that alert."));
      }
    } catch (err) {
      setAlertConfigs(previous);
      devError("Alert removal failed", err);
      setError(networkErrorMessage());
    }
  };

  const resolveActiveConnectionId = useCallback((): number | null => {
    return activeConnectionId ?? (user ? loadAwsConnection(user.uid)?.connectionId ?? null : null);
  }, [activeConnectionId, user]);

  const triggerUndoToast = useCallback((toast: UndoToastState) => {
    if (undoTimerRef.current) clearTimeout(undoTimerRef.current);
    setUndoToast(toast);
    undoTimerRef.current = setTimeout(() => {
      setUndoToast(null);
      undoTimerRef.current = null;
    }, 8000);
  }, []);

  useEffect(() => {
    return () => {
      if (undoTimerRef.current) clearTimeout(undoTimerRef.current);
    };
  }, []);

  const handleDismissWithHistory = async (uid: string, finding: Finding) => {
    const key = suppressionKey(finding.id, finding.type);
    const previousRecord = suppressions[key];
    const resolvedConnId = resolveActiveConnectionId();
    const optimisticRecord: SuppressionRecord = {
      id: `local-${Date.now()}`,
      resource_id: finding.id,
      resource_type: finding.type,
      action: "Dismissed",
      reason: null,
      expires_at: null,
      timestamp: new Date().toISOString(),
      connection_id: resolvedConnId,
    };

    setSuppressions((prev) => ({ ...prev, [key]: optimisticRecord }));
    setSelectedFinding((prev) => (prev?.uid === uid ? null : prev));
    triggerUndoToast({
      resourceId: finding.id,
      resourceType: finding.type,
      action: "Dismissed",
    });

    const headers = await authHeaders();
    if (!headers) return;

    try {
      const res = await fetch(api.endpoints.actionLogs, {
        method: "POST",
        headers,
        body: JSON.stringify({
          resource_id: finding.id,
          action: "Dismissed",
          resource_type: finding.type,
          connection_id: resolvedConnId ?? undefined,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        const persistedRecord: SuppressionRecord = {
          id: data.log_id,
          resource_id: finding.id,
          resource_type: finding.type,
          action: "Dismissed",
          reason: null,
          expires_at: null,
          timestamp: data.timestamp,
          connection_id: data.connection_id ?? resolvedConnId,
        };
        setSuppressions((prev) => ({ ...prev, [key]: persistedRecord }));
        setActionHistory((prev) => {
          const next: ActionRecord[] = [
            {
              id: data.log_id,
              resourceId: finding.id,
              action: "Dismissed",
              type: finding.type,
              timestamp: data.timestamp,
              connection_id: data.connection_id ?? resolvedConnId,
            },
            ...prev,
          ];
          if (user?.uid) writeDashboardCache<LogsSlice>(user.uid, "logs", next);
          return next;
        });
      } else {
        setSuppressions((prev) => {
          const next = { ...prev };
          if (previousRecord) next[key] = previousRecord;
          else delete next[key];
          return next;
        });
        setError(await extractErrorMessage(res, "Could not dismiss that finding."));
      }
    } catch {
      setSuppressions((prev) => {
        const next = { ...prev };
        if (previousRecord) next[key] = previousRecord;
        else delete next[key];
        return next;
      });
      devLog("Could not record the dismissal");
      setError(networkErrorMessage());
    }
  };

  const handleSnoozeWithHistory = async (
    finding: Finding,
    durationDays: SnoozeDurationDays,
    reason?: string,
  ) => {
    const key = suppressionKey(finding.id, finding.type);
    const previousRecord = suppressions[key];
    const resolvedConnId = resolveActiveConnectionId();
    const expiresAt = computeSnoozeExpiryIso(durationDays);
    const trimmedReason = reason?.trim() || null;
    const optimisticRecord: SuppressionRecord = {
      id: `local-${Date.now()}`,
      resource_id: finding.id,
      resource_type: finding.type,
      action: "Snoozed",
      reason: trimmedReason,
      expires_at: expiresAt,
      timestamp: new Date().toISOString(),
      connection_id: resolvedConnId,
    };

    setSuppressions((prev) => ({ ...prev, [key]: optimisticRecord }));
    setSelectedFinding((prev) => (prev?.uid === finding.uid ? null : prev));
    triggerUndoToast({
      resourceId: finding.id,
      resourceType: finding.type,
      action: "Snoozed",
      durationDays,
      expiresAt,
      reason: trimmedReason,
    });

    const headers = await authHeaders();
    if (!headers) return;

    try {
      const res = await fetch(api.endpoints.actionLogs, {
        method: "POST",
        headers,
        body: JSON.stringify({
          resource_id: finding.id,
          action: "Snoozed",
          resource_type: finding.type,
          connection_id: resolvedConnId ?? undefined,
          reason: trimmedReason ?? undefined,
          expires_at: expiresAt,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        const persistedRecord: SuppressionRecord = {
          id: data.log_id,
          resource_id: finding.id,
          resource_type: finding.type,
          action: "Snoozed",
          reason: trimmedReason,
          expires_at: data.expires_at ?? expiresAt,
          timestamp: data.timestamp,
          connection_id: data.connection_id ?? resolvedConnId,
        };
        setSuppressions((prev) => ({ ...prev, [key]: persistedRecord }));
        setActionHistory((prev) => {
          const next: ActionRecord[] = [
            {
              id: data.log_id,
              resourceId: finding.id,
              action: "Snoozed",
              type: finding.type,
              timestamp: data.timestamp,
              reason: trimmedReason,
              expires_at: data.expires_at ?? expiresAt,
              connection_id: data.connection_id ?? resolvedConnId,
            },
            ...prev,
          ];
          if (user?.uid) writeDashboardCache<LogsSlice>(user.uid, "logs", next);
          return next;
        });
      } else {
        setSuppressions((prev) => {
          const next = { ...prev };
          if (previousRecord) next[key] = previousRecord;
          else delete next[key];
          return next;
        });
        setError(await extractErrorMessage(res, "Could not snooze that finding."));
      }
    } catch {
      setSuppressions((prev) => {
        const next = { ...prev };
        if (previousRecord) next[key] = previousRecord;
        else delete next[key];
        return next;
      });
      devLog("Could not record the snooze");
      setError(networkErrorMessage());
    }
  };

  const handleRestoreWithHistory = async (resourceId: string, resourceType: string) => {
    const key = suppressionKey(resourceId, resourceType);
    const previousRecord = suppressions[key];
    const resolvedConnId = resolveActiveConnectionId();

    setSuppressions((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
    setUndoToast((prev) =>
      prev && prev.resourceId === resourceId && prev.resourceType === resourceType ? null : prev,
    );

    const headers = await authHeaders();
    if (!headers) return;

    try {
      const res = await fetch(api.endpoints.actionLogs, {
        method: "POST",
        headers,
        body: JSON.stringify({
          resource_id: resourceId,
          action: "Restored",
          resource_type: resourceType,
          connection_id: resolvedConnId ?? undefined,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setActionHistory((prev) => {
          const next: ActionRecord[] = [
            {
              id: data.log_id,
              resourceId,
              action: "Restored",
              type: resourceType,
              timestamp: data.timestamp,
              connection_id: data.connection_id ?? resolvedConnId,
            },
            ...prev,
          ];
          if (user?.uid) writeDashboardCache<LogsSlice>(user.uid, "logs", next);
          return next;
        });
        setNotice(`Restored ${resourceId} (${resourceType}).`);
      } else {
        if (previousRecord) {
          setSuppressions((prev) => ({ ...prev, [key]: previousRecord }));
        }
        setError(await extractErrorMessage(res, "Could not restore that finding."));
      }
    } catch {
      if (previousRecord) {
        setSuppressions((prev) => ({ ...prev, [key]: previousRecord }));
      }
      devLog("Could not record the restore");
      setError(networkErrorMessage());
    }
  };

  const handleLogout = async () => {
    try {
      await logout();
      router.replace("/src/login_page");
    } catch (err) {
      devError("Sign out failed", err);
      setError("We couldn't sign you out right now. Please refresh the page and try again.");
    }
  };

  const handleStartScan = () => {
    if (!user || (!loadAwsConnection(user.uid)?.roleArn && !getDevSessionKeys())) {
      setError("AWS connection is not configured for this session. Connect your account first.");
      setShowAwsForm(true);
      return;
    }
    setActiveTab("cost");
    setCostTabScanned(false);
  };

  if (loading || !user) {
    return (
      <main
        id="main-content"
        tabIndex={-1}
        className={styles.loadingContainer}
        role="status"
        aria-live="polite"
      >
        Loading your secure operations console…
      </main>
    );
  }

  const navItems: Array<{ tab: DashboardTab; label: string; icon: React.ReactNode }> = [
    { tab: "all", label: "Overview", icon: <Home size={18} /> },
    { tab: "cost", label: "Cost Explorer", icon: <Wallet size={18} /> },
    { tab: "security", label: "Security", icon: <ShieldAlert size={18} /> },
    { tab: "logs", label: "Logs", icon: <BarChart3 size={18} /> },
    { tab: "alerts", label: "Alerts", icon: <Bell size={18} /> },
  ];

  const showStats = activeTab === "all" || activeTab === "security";

  return (
    <div className={styles.dashboardLayout}>
      {isMobileMenuOpen && (
        <div
          ref={sidebarBackdropRef}
          className={styles.sidebarBackdrop}
          onClick={() => setIsMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      <aside
        id="dashboard-mobile-sidebar"
        ref={sidebarRef}
        className={`${styles.sidebar} ${isMobileMenuOpen ? styles.active : ""}`}
        role={isMobileViewport && isMobileMenuOpen ? "dialog" : undefined}
        aria-modal={isMobileViewport && isMobileMenuOpen ? "true" : undefined}
        aria-label={isMobileViewport && isMobileMenuOpen ? "Dashboard navigation" : "Console navigation"}
        tabIndex={isMobileViewport && isMobileMenuOpen ? -1 : undefined}
        inert={isMobileViewport && !isMobileMenuOpen ? true : undefined}
      >
        <div className={styles.sidebarLogo}>
          <span className={styles.logoText}>Tuff</span>
          <span className={styles.logoSubtext}>{"// console"}</span>
          <button
            type="button"
            className={styles.sidebarCloseBtn}
            onClick={() => setIsMobileMenuOpen(false)}
            aria-label="Close navigation menu"
          >
            <X size={18} />
          </button>
        </div>

        <nav className={styles.navLinks} aria-label="Dashboard sections">
          {navItems.map((item) => (
            <button
              key={item.tab}
              type="button"
              className={
                activeTab === item.tab
                  ? `${styles.navItem} ${styles.navItemActive}`
                  : styles.navItem
              }
              onClick={() => {
                setActiveTab(item.tab);
                setIsMobileMenuOpen(false);
              }}
              aria-current={activeTab === item.tab ? "page" : undefined}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className={styles.sidebarActions}>
          <button
            type="button"
            className={styles.navItem}
            onClick={() => {
              handleStartScan();
              setIsMobileMenuOpen(false);
            }}
          >
            <FileText size={18} />
            <span>Scan Resources</span>
          </button>

          <button
            type="button"
            className={styles.connectAwsBtn}
            onClick={() => {
              setShowAwsForm((prev) => !prev);
              setIsMobileMenuOpen(false);
            }}
            aria-expanded={showAwsForm}
          >
            <Wallet size={18} />
            <span>{showAwsForm ? "Hide AWS Settings" : "Connect AWS Account"}</span>
          </button>

          <button
            type="button"
            className={
              activeTab === "help"
                ? `${styles.navItem} ${styles.navItemActive}`
                : styles.navItem
            }
            onClick={() => {
              setActiveTab("help");
              setIsMobileMenuOpen(false);
            }}
          >
            <HelpCircle size={18} />
            <span>Help</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setIsMobileMenuOpen(false);
              handleLogout();
            }}
            className={styles.logoutItem}
          >
            <LogOut size={18} />
            <span>Logout</span>
          </button>
        </div>

        <div className={styles.userCard}>
          <div className={styles.avatar}>{user.email?.[0]?.toUpperCase() ?? "?"}</div>
          <div className={styles.userMeta}>
            <p className={styles.userName}>{user.email?.split("@")[0]}</p>
            <p>{user.email}</p>
          </div>
        </div>
      </aside>

      <div className={styles.contentColumn}>
        <header className={styles.topbar}>
          <div className={styles.topbarTitleGroup}>
            <button
              type="button"
              className={styles.mobileMenuBtn}
              onClick={() => setIsMobileMenuOpen((prev) => !prev)}
              aria-label="Open navigation menu"
              aria-expanded={isMobileMenuOpen}
              aria-controls="dashboard-mobile-sidebar"
            >
              <Menu size={20} />
            </button>
            <h1>{TAB_TITLES[activeTab]}</h1>
          </div>
          <div className={styles.topbarRight}>
            <div className={styles.topbarPlanWrap}>
              <div className={styles.planBadge} title="AI explanations remaining this UTC month">
                <div
                  className={tier !== "free" ? `${styles.planDot} ${styles.planDotPro}` : styles.planDot}
                />
                <span className={styles.planName}>{tier} Plan</span>
                <span className={styles.creditsBadge}>
                  {aiRemaining === null ? "..." : aiRemaining.toLocaleString()} AI left
                </span>
              </div>
              <button
                type="button"
                onClick={() => setIsPricingModalOpen(true)}
                className={styles.upgradeBtn}
              >
                {tier === "free" ? "Upgrade" : "Manage billing"}
              </button>
            </div>
            <ThemeToggle />
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className={styles.mainContent}>

        {isColdStarting && (
          <div className={styles.noticeBanner} role="status" aria-live="polite">
            <span>Waking up server… this can take a few seconds on first load.</span>
            <button
              type="button"
              onClick={() => setIsColdStarting(false)}
              aria-label="Dismiss wake-up banner"
              className={styles.noticeClose}
            >
              ✕
            </button>
          </div>
        )}

        {error && (
          <div className={styles.errorBanner} role="alert">
            <div className={styles.errorContent}>
              <span className={styles.errorIcon}>⚠</span>
              <span className={styles.errorMessage}>{error}</span>
            </div>
            <button className={styles.errorClose} onClick={() => setError(null)} aria-label="Dismiss error">
              ✕
            </button>
          </div>
        )}

        {notice && (
          <div className={styles.noticeBanner} role="status" aria-live="polite">
            <span>{notice}</span>
            <button
              type="button"
              onClick={() => setNotice(null)}
              aria-label="Dismiss message"
              className={styles.noticeClose}
            >
              ✕
            </button>
          </div>
        )}

        {showStats && (
          <StatsPanel
            findings={findings}
            dismissed={dismissed}
            totalSavings={totalSavings}
            approved={approved}
            alertConfigs={alertConfigs}
            triggeredAlerts={visibleAlerts}
            onAlertTabClick={() => setActiveTab("alerts")}
            driftSummary={driftSummary}
            entitlements={entitlements}
            awsAccountsCount={awsAccountsCount}
          />
        )}

        {tier === "free" && totalSavings > 0 && (
          <div className={styles.upgradeNudgeBanner} role="region" aria-label="Plan upgrade suggestion">
            <p className={styles.upgradeNudgeText}>
              Tuff detected {formatCurrency(totalSavings)}/mo in cloud waste — upgrade your plan for
              scheduled scans, continuous drift alerts, and additional AWS accounts.
            </p>
            <button
              type="button"
              onClick={() => setIsPricingModalOpen(true)}
              className={styles.upgradeNudgeBtn}
            >
              View Plans
            </button>
          </div>
        )}

        {activeTab === "cost" && !costTabScanned && (
          <ResourceScanner
            scanningResource={scanningResource}
            useAi={useAi}
            onToggleUseAi={setUseAi}
            onScanResourceType={handleScanResourceType}
          />
        )}

        {showAwsForm && (
          <div className={styles.largeCard}>
            <div className={styles.cardHeader}>
              <h2>Connect AWS Account</h2>
              <button className={styles.closeBtn} onClick={() => setShowAwsForm(false)} aria-label="Close">
                ✕
              </button>
            </div>
            <AwsConnectForm
              onScanComplete={handleScanSuccess}
              onTokenLimit={() => setIsPricingModalOpen(true)}
              onCreditsChange={(next) => {
                setCredits(next);
                if (user?.uid) {
                  writeDashboardCache<ProfileSlice>(user.uid, "profile", {
                    tier,
                    credits: next,
                    entitlements,
                    awsAccountsCount,
                  });
                }
              }}
              maxAccounts={entitlements?.max_aws_accounts}
              awsAccountsCount={awsAccountsCount}
              onConnectionChange={handleConnectionChange}
              entitlements={entitlements}
              useAi={useAi}
              onToggleUseAi={setUseAi}
            />
          </div>
        )}

        <div className={styles.chartGrid}>
          {activeTab === "help" ? (
            <HelpPanel onUpgradeClick={() => setIsPricingModalOpen(true)} />
          ) : activeTab === "logs" ? (
            <LogsPanel
              actionHistory={actionHistory}
              suppressions={suppressions}
              onRestore={handleRestoreWithHistory}
            />
          ) : activeTab === "alerts" ? (
            <AlertsPanel
              alertConfigs={alertConfigs}
              triggeredAlerts={visibleAlerts}
              onAddAlert={handleAddAlert}
              onRemoveAlert={handleRemoveAlert}
              entitlements={entitlements}
              onUpgradeClick={() => setIsPricingModalOpen(true)}
            />
          ) : (
            (activeTab !== "cost" || costTabScanned) && (
              <FindingsPanel
                findings={findings}
                dismissed={dismissed}
                approved={approved}
                selectedFinding={selectedFinding}
                activeTab={activeTab}
                onSelectFinding={setSelectedFinding}
                onApprove={handleApprove}
                onDismiss={handleDismissWithHistory}
                onSnooze={handleSnoozeWithHistory}
                onRestore={handleRestoreWithHistory}
                suppressions={suppressions}
                undoToast={undoToast}
                onUndoToast={() => {
                  if (undoToast) {
                    void handleRestoreWithHistory(undoToast.resourceId, undoToast.resourceType);
                  }
                }}
                onDismissUndoToast={() => setUndoToast(null)}
                connectionId={resolveActiveConnectionId()}
                setActiveTab={setActiveTab}
                onScanAgain={() => setCostTabScanned(false)}
                onUpgradeClick={() => setIsPricingModalOpen(true)}
                driftSummary={entitlements?.drift_history === true ? driftSummary : null}
                entitlements={entitlements}
                defaultAccountAlias={loadAwsConnection(user.uid)?.accountAlias}
                dryRunArtifacts={dryRunArtifacts}
                activeJobs={activeJobs}
                defaultActionForFinding={defaultActionFor}
                onDriftItemSnoozed={({
                  logId,
                  resourceId,
                  resourceType,
                  action,
                  reason,
                  expiresAt,
                  timestamp,
                  connectionId,
                }) => {
                  const key = suppressionKey(resourceId, resourceType);
                  const recordTimestamp = timestamp || new Date().toISOString();
                  setSuppressions((prev) => ({
                    ...prev,
                    [key]: {
                      id: logId ?? `local-${Date.now()}`,
                      resource_id: resourceId,
                      resource_type: resourceType,
                      action,
                      reason: reason ?? null,
                      expires_at: action === "Snoozed" ? (expiresAt ?? null) : null,
                      timestamp: recordTimestamp,
                      connection_id: connectionId ?? resolveActiveConnectionId(),
                    },
                  }));
                  triggerUndoToast({
                    resourceId,
                    resourceType,
                    action,
                    expiresAt: action === "Snoozed" ? (expiresAt ?? null) : null,
                    reason: reason ?? null,
                  });
                  setActionHistory((prev) => {
                    const next: ActionRecord[] = [
                      {
                        id: logId ?? `local-${Date.now()}`,
                        resourceId,
                        action,
                        type: resourceType,
                        timestamp: recordTimestamp,
                        reason: reason ?? null,
                        expires_at: action === "Snoozed" ? (expiresAt ?? null) : null,
                        connection_id: connectionId ?? resolveActiveConnectionId(),
                      },
                      ...prev,
                    ];
                    if (user?.uid) writeDashboardCache<LogsSlice>(user.uid, "logs", next);
                    return next;
                  });
                  setNotice(`${action} ${resourceId}.`);
                }}
              />
            )
          )}
        </div>
        </main>
      </div>

      {isPricingModalOpen && (
        <PricingModal
          isOpen={isPricingModalOpen}
          onClose={() => setIsPricingModalOpen(false)}
          onSuccess={(newCredits, newTier) => {
            setCredits(newCredits);
            setTier(newTier);
            setNotice(`Your Tuff ${newTier} plan is active.`);
            if (user?.uid) {
              clearDashboardCache(user.uid);
              writeDashboardCache<ProfileSlice>(user.uid, "profile", {
                tier: newTier,
                credits: newCredits,
              });
            }
            setAlertsLoadedFor(null);
            setLogsLoadedFor(null);
            setProfileVersion((v) => v + 1);
          }}
        />
      )}
    </div>
  );
}
