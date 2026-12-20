"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { useAuth } from "../../context/AuthContext";
import AwsConnectForm from "@/app/components/AwsConnectForm";
import StatsPanel from "@/app/components/StatsPanel";
import ResourceScanner from "@/app/components/ResourceScanner";
import LogsPanel from "@/app/components/LogsPanel";
import AlertsPanel from "@/app/components/AlertsPanel";
import FindingsPanel from "@/app/components/FindingsPanel";
import PricingModal from "@/app/components/PricingModal";
import HelpPanel from "@/app/components/HelpPanel";
import ThemeToggle from "@/app/components/ThemeToggle";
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
import type {
  ActionRecord,
  AlertConfig,
  DashboardTab,
  Finding,
  ScanDriftSummary,
  TierEntitlements,
  TriggeredAlert,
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

function mapActionLogs(logs: Array<Record<string, string>> | undefined): ActionRecord[] {
  return (logs ?? []).map((log) => ({
    id: log.id,
    resourceId: log.resource_id,
    action: log.action,
    type: log.type,
    timestamp: log.timestamp,
  }));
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
  if (lower.includes("snapshot")) return "delete_snapshot";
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
  if (lowerCat === "eip") {
    return (
      lowerType.includes("elastic ip") ||
      lowerType.includes("elastic_ip") ||
      lowerType.includes("eip")
    );
  }
  if (lowerCat === "log_group") {
    return (
      lowerType.includes("log_group") ||
      lowerType.includes("log retention") ||
      lowerType.includes("cloudwatch")
    );
  }
  if (lowerCat === "load_balancer") {
    return lowerType.includes("load_balancer") || lowerType.includes("load balancer");
  }
  if (lowerCat === "security_group") {
    return (
      lowerType.includes("security_group") ||
      lowerType.includes("security group") ||
      lowerType.includes("sg ingress")
    );
  }
  if (lowerCat === "ai_endpoint") {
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
  const [dismissed, setDismissed] = useState(new Set<string>());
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

  // Bumped to force a profile refresh after checkout (bypasses session cache).
  const [profileVersion, setProfileVersion] = useState(0);
  const [alertsLoadedFor, setAlertsLoadedFor] = useState<string | null>(null);
  const [logsLoadedFor, setLogsLoadedFor] = useState<string | null>(null);
  const notifiedAlertIds = useRef(new Set<string>());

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

  useEffect(() => {
    if (!isMobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setIsMobileMenuOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isMobileMenuOpen]);

  const authHeaders = useCallback(async () => {
    if (!user) return null;
    const token = await user.getIdToken();
    return {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    };
  }, [user]);

  // Landing: credits/tier only — one auth + one DB round-trip.
  useEffect(() => {
    if (!user) return;

    let cancelled = false;
    const uid = user.uid;

    const loadProfile = async () => {
      if (profileVersion === 0) {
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
      }

      const token = await user.getIdToken();
      if (cancelled) return;

      try {
        const res = await fetch(`${api.endpoints.meBootstrap}?include=profile`, {
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
        }).catch(() => null);
        if (cancelled) return;

        if (res?.ok) {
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
          writeDashboardCache<ProfileSlice>(uid, "profile", {
            tier: tierValue,
            credits: creditsValue,
            entitlements: entitlementsValue,
            awsAccountsCount: accountsCountValue,
          });
          if (typeof data.timing_ms === "number") {
            devLog(`bootstrap profile ${data.timing_ms}ms`);
          }
        } else if (res) {
          setError(
            await extractErrorMessage(
              res,
              "Could not load your profile. Some features may be unavailable.",
            ),
          );
        }
      } catch (err) {
        if (!cancelled) devError("Failed to load profile:", err);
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

  // Evaluate alerts when the findings or the thresholds change -- deliberately
  // not when a row is dismissed, which used to re-post to the backend and add
  // duplicate history rows on every click.
  useEffect(() => {
    if (alertConfigs.length === 0 || findings.length === 0) return;

    const worker = new Worker(new URL("../../workers/alertWorker.ts", import.meta.url));

    worker.onmessage = (event) => {
      const newAlerts: TriggeredAlert[] = event.data ?? [];
      setPendingAlerts(newAlerts);

      newAlerts.forEach((alert) => {
        const key = String(alert.id);
        if (notifiedAlertIds.current.has(key)) return;
        notifiedAlertIds.current.add(key);

        if (typeof window !== "undefined" && "Notification" in window && Notification.permission === "granted") {
          new Notification("Tuff alert triggered", {
            body: `${alert.resourceId} (${alert.resourceType}) crossed your ${alert.metric} threshold.`,
            icon: "/favicon.ico",
          });
        }
      });
    };

    worker.postMessage({
      alertConfigs,
      findings,
      dismissedList: Array.from(dismissedRef.current),
    });

    const evaluateOnServer = async () => {
      const headers = await authHeaders();
      if (!headers) return;
      try {
        // Only the findings are sent: the backend reads the thresholds from the
        // database so a client cannot evaluate against someone else's alerts.
        const res = await fetch(api.endpoints.alertsEvaluate, {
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
    evaluateOnServer();

    return () => worker.terminate();
  }, [findings, alertConfigs, authHeaders]);

  useEffect(() => {
    if (!notice) return;
    const timer = setTimeout(() => setNotice(null), 6000);
    return () => clearTimeout(timer);
  }, [notice]);

  const [driftVersion, setDriftVersion] = useState(0);
  useEffect(() => {
    if (!user) return;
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
  }, [user, driftVersion]);

  const handleConnectionChange = useCallback(
    (nextCount?: number) => {
      setDriftSummary(null);
      setDriftVersion((version) => version + 1);
      setFindings([]);
      setSelectedFinding(null);
      setCostTabScanned(false);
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
    (liveData: Finding[], meta?: { region: string; roleArn?: string; useAi?: boolean }) => {
      setFindings(liveData);
      if (meta?.region) setPreferredRegion(meta.region);
      if (typeof meta?.useAi === "boolean") setUseAi(meta.useAi);
      setApproved(new Set());
      setDismissed(new Set());
      setSelectedFinding(liveData.length > 0 ? liveData[0] : null);
      setCostTabScanned(true);
      setShowAwsForm(false);
      setNotice(
        liveData.length > 0
          ? `Scan complete — ${liveData.length} finding(s) need review.`
          : "Scan complete — no waste or exposure detected.",
      );
      setDriftVersion((version) => version + 1);
      setProfileVersion((version) => version + 1);
    },
    [],
  );

  const handleApprove = async (
    uid: string,
    actionTypeOverride?: string,
    targetTypeOverride?: string,
    dryRun?: boolean,
  ) => {
    const targetFinding = findings.find((f) => f.uid === uid);
    if (!targetFinding) return;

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

    const actionType = actionTypeOverride || defaultActionFor(targetFinding);
    setError(null);
    setApproved((prev) => new Set(prev).add(uid));

    const revertApproval = () =>
      setApproved((prev) => {
        const next = new Set(prev);
        next.delete(uid);
        return next;
      });

    try {
      const response = await fetch(api.endpoints.execute, {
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
        setNotice(
          result.message
            ? `Dry-run preview: ${result.message}`
            : "Dry-run preview succeeded (no AWS changes applied).",
        );
        return;
      }

      setNotice(result.message || "Action completed.");

      try {
        const res = await fetch(api.endpoints.actionLogs, {
          method: "POST",
          headers,
          body: JSON.stringify({
            resource_id: targetFinding.id,
            action: "Approved",
            resource_type: targetFinding.type,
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
            },
            ...prev,
          ]);
        }
      } catch {
        devLog("Could not record the action log entry");
      }

      setDismissed((prev) => new Set(prev).add(uid));
      setSelectedFinding((prev) => (prev?.uid === uid ? null : prev));
    } catch (err) {
      devError("Remediation request failed", err);
      setError(networkErrorMessage());
      revertApproval();
    }
  };

  const handleScanResourceType = async (resourceType: string, regionOverride?: string) => {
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

    try {
      const response = await fetch(api.endpoints.analyze, {
        method: "POST",
        headers,
        body: JSON.stringify({
          ...awsAuthPayload,
          region: targetRegion,
          use_ai: useAi,
        }),
      });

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
      if (resourceType === "all") {
        handleScanSuccess(all, { region: targetRegion, useAi });
        return;
      }

      const filtered = all.filter((f) => matchesResourceCategory(f.type, resourceType));
      handleScanSuccess(filtered, { region: targetRegion, useAi });
      if (filtered.length === 0 && all.length > 0) {
        // Previously the full result set was substituted here, which silently
        // showed unrelated resources under a specific resource filter.
        setNotice(
          `No ${resourceType} findings. Tuff found ${all.length} finding(s) in other resource types — switch to "All Resources" to see them.`,
        );
      }
    } catch (err) {
      devError("Scan request failed", err);
      setError(networkErrorMessage());
    } finally {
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

  const handleDismissWithHistory = async (uid: string, finding: Finding) => {
    setDismissed((prev) => new Set(prev).add(uid));
    setSelectedFinding((prev) => (prev?.uid === uid ? null : prev));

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
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setActionHistory((prev) => [
          {
            id: data.log_id,
            resourceId: finding.id,
            action: "Dismissed",
            type: finding.type,
            timestamp: data.timestamp,
          },
          ...prev,
        ]);
      }
    } catch {
      devLog("Could not record the dismissal");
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
      <div className={styles.loadingContainer} role="status" aria-live="polite">
        Loading your secure operations console…
      </div>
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
          className={styles.sidebarBackdrop}
          onClick={() => setIsMobileMenuOpen(false)}
          aria-hidden="true"
        />
      )}

      <aside className={`${styles.sidebar} ${isMobileMenuOpen ? styles.active : ""}`}>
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
            <h4>{user.email?.split("@")[0]}</h4>
            <p>{user.email}</p>
          </div>
        </div>
      </aside>

      <main className={styles.mainContent}>
        <div className={styles.topbar}>
          <div className={styles.topbarTitleGroup}>
            <button
              type="button"
              className={styles.mobileMenuBtn}
              onClick={() => setIsMobileMenuOpen((prev) => !prev)}
              aria-label="Open navigation menu"
              aria-expanded={isMobileMenuOpen}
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
        </div>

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
              Tuff detected {formatCurrency(totalSavings)}/mo in cloud waste — upgrade to Indie ($19/mo) for continuous Slack/Discord drift alerts and 3 AWS accounts.
            </p>
            <button
              type="button"
              onClick={() => setIsPricingModalOpen(true)}
              className={styles.upgradeNudgeBtn}
            >
              Upgrade
            </button>
          </div>
        )}

        {activeTab === "cost" && !costTabScanned && (
          <ResourceScanner
            scanningResource={scanningResource}
            onScanResourceType={handleScanResourceType}
          />
        )}

        {showAwsForm && (
          <div className={styles.largeCard}>
            <div className={styles.cardHeader}>
              <h3>Connect AWS Account</h3>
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
            />
          </div>
        )}

        <div className={styles.chartGrid}>
          {activeTab === "help" ? (
            <HelpPanel onUpgradeClick={() => setIsPricingModalOpen(true)} />
          ) : activeTab === "logs" ? (
            <LogsPanel actionHistory={actionHistory} />
          ) : activeTab === "alerts" ? (
            <AlertsPanel
              alertConfigs={alertConfigs}
              triggeredAlerts={visibleAlerts}
              onAddAlert={handleAddAlert}
              onRemoveAlert={handleRemoveAlert}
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
                setActiveTab={setActiveTab}
                onScanAgain={() => setCostTabScanned(false)}
                onUpgradeClick={() => setIsPricingModalOpen(true)}
                driftSummary={driftSummary}
              />
            )
          )}
        </div>
      </main>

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
    </div>
  );
}
