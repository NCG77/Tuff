import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import AccessibleTabs, { type AccessibleTabItem } from "@/app/components/AccessibleTabs";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import FormField from "@/app/components/FormField";
import {
  api,
  devLog,
  extractErrorMessage,
  extractSafeErrorMessageFromBody,
  isTuffAccountLimitReached,
  isTuffCreditsExhausted,
  networkErrorMessage,
  parseErrorDetail,
} from "@/app/lib/config";
import { useAuth } from "@/app/context/AuthContext";
import { useLiveAnnouncer } from "@/app/context/LiveAnnouncerContext";
import {
  clearCredentials,
  getDevSessionKeys,
  getPreferredRegion,
  loadAwsConnection,
  saveAwsConnection,
  setDevSessionKeys,
  setPreferredRegion,
  validateDevKeysInput,
  validateRoleArn,
} from "@/app/lib/credentials";
import { formatCurrency } from "@/app/lib/format";
import type {
  AwsConnectionItem,
  AwsOnboardingData,
  Finding,
  PortfolioSummary,
  TierEntitlements,
} from "@/app/lib/types";

export type AwsSectionTab = "connect" | "accounts" | "webhooks";

interface AwsConnectFormProps {
  onScanComplete: (
    findings: Finding[],
    meta?: { region: string; roleArn?: string; useAi?: boolean },
  ) => void;
  onTokenLimit?: () => void;
  onCreditsChange?: (credits: number) => void;
  maxAccounts?: number;
  awsAccountsCount?: number;
  onConnectionChange?: (connectedCount?: number) => void;
  entitlements?: TierEntitlements | null;
  useAi?: boolean;
  onToggleUseAi?: (next: boolean) => void;
  /** When true (e.g. triggered from an unconfigured scan prompt), default to Connect Account. */
  preferConnectTab?: boolean;
  /** Optional initial tab override (primarily for tests or direct deep-linking). */
  initialSectionTab?: AwsSectionTab;
  /** Notifies parent dialog when a scan starts or stops so dismissal can be guarded. */
  onScanningChange?: (scanning: boolean) => void;
  /** Renders without outer card chrome when hosted inside AccessibleDialog. */
  isDialog?: boolean;
}

const REGIONS = [
  { value: "all", label: "All Regions (slower)" },
  { value: "us-east-1", label: "US East (N. Virginia)" },
  { value: "us-east-2", label: "US East (Ohio)" },
  { value: "us-west-2", label: "US West (Oregon)" },
  { value: "eu-west-1", label: "Europe (Ireland)" },
  { value: "eu-central-1", label: "Europe (Frankfurt)" },
  { value: "ap-southeast-1", label: "Asia Pacific (Singapore)" },
  { value: "ap-south-1", label: "Asia Pacific (Mumbai)" },
];

// A full multi-region scan legitimately takes a while; only warn once it is
// clearly longer than normal.
const SLOW_SCAN_NOTICE_MS = 90_000;

export default function AwsConnectForm({
  onScanComplete,
  onTokenLimit,
  onCreditsChange,
  maxAccounts,
  awsAccountsCount,
  onConnectionChange,
  entitlements,
  useAi,
  onToggleUseAi,
  preferConnectTab = false,
  initialSectionTab,
  onScanningChange,
  isDialog = false,
}: AwsConnectFormProps) {
  const { user } = useAuth();
  const formErrorId = useId();
  const { announce } = useLiveAnnouncer();

  const initial = useMemo(() => {
    const stored = user ? loadAwsConnection(user.uid) : null;
    const devKeys = getDevSessionKeys();
    return {
      roleArn: stored?.roleArn ?? "",
      accountAlias: stored?.accountAlias ?? "",
      region: stored?.region ?? devKeys?.region ?? getPreferredRegion(),
      devAccessKey: devKeys?.accessKey ?? "",
      devSecretKey: devKeys?.secretKey ?? "",
    };
  }, [user]);

  const [onboarding, setOnboarding] = useState<AwsOnboardingData | null>(null);
  const [onboardingLoadedUid, setOnboardingLoadedUid] = useState<string | null>(null);
  const [reloadingOnboarding, setReloadingOnboarding] = useState(false);
  const loadingOnboarding = Boolean(
    reloadingOnboarding || (user && onboardingLoadedUid !== user.uid),
  );
  const [activeSectionTab, setActiveSectionTab] = useState<AwsSectionTab>(() => {
    if (initialSectionTab) return initialSectionTab;
    if (preferConnectTab) return "connect";
    return (awsAccountsCount ?? 0) > 0 ? "accounts" : "connect";
  });
  const userSelectedTabRef = useRef(Boolean(initialSectionTab));
  const [roleArn, setRoleArn] = useState(initial.roleArn);
  const [accountAlias, setAccountAlias] = useState(initial.accountAlias);
  const [region, setRegion] = useState(initial.region);
  const [localZeroAiMode, setLocalZeroAiMode] = useState(false);
  const zeroAiMode = typeof useAi === "boolean" ? !useAi : localZeroAiMode;
  const setZeroAiMode = (nextZeroAi: boolean) => {
    setLocalZeroAiMode(nextZeroAi);
    onToggleUseAi?.(!nextZeroAi);
  };

  const [devAccessKey, setDevAccessKey] = useState(initial.devAccessKey);
  const [devSecretKey, setDevSecretKey] = useState(initial.devSecretKey);
  const [showDevFallback, setShowDevFallback] = useState(
    Boolean(initial.devAccessKey),
  );

  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [showSlowNotice, setShowSlowNotice] = useState(false);
  const [hasStoredConnection, setHasStoredConnection] = useState(
    Boolean(initial.roleArn || initial.devAccessKey),
  );
  const [busyConnectionId, setBusyConnectionId] = useState<string | number | null>(null);
  const [iacTab, setIacTab] = useState<"cfn" | "terraform">("cfn");
  const [generatedWebhookToken, setGeneratedWebhookToken] = useState<{
    connectionLabel: string;
    token: string;
  } | null>(null);
  const [showDisconnectChoices, setShowDisconnectChoices] = useState(false);
  const [portfolio, setPortfolio] = useState<PortfolioSummary | null>(null);
  const [portfolioLoadedKey, setPortfolioLoadedKey] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const savedConnections = useMemo(
    () => (onboarding?.connections ?? []).filter((c) => Boolean(c.role_arn)),
    [onboarding],
  );
  const connectedCount = onboarding ? savedConnections.length : (awsAccountsCount ?? 0);

  const handleSectionTabChange = useCallback((nextTab: AwsSectionTab) => {
    userSelectedTabRef.current = true;
    setActiveSectionTab(nextTab);
  }, []);

  const applyOnboardingData = useCallback(
    (data: AwsOnboardingData) => {
      setOnboarding(data);
      const saved = (data.connections ?? []).filter((c) => Boolean(c.role_arn));
      if (!preferConnectTab && !userSelectedTabRef.current) {
        setActiveSectionTab(saved.length > 0 ? "accounts" : "connect");
      }
      if (!user) return;
      const savedConn =
        data.connections?.find((c) => c.is_default && c.role_arn) ||
        data.connections?.find((c) => Boolean(c.role_arn));
      if (savedConn?.role_arn && !loadAwsConnection(user.uid)) {
        setRoleArn((prev) => prev || savedConn.role_arn);
        setRegion(savedConn.region || getPreferredRegion());
        if (savedConn.account_alias) {
          setAccountAlias((prev) => prev || savedConn.account_alias || "");
        }
        saveAwsConnection(user.uid, {
          roleArn: savedConn.role_arn,
          region: savedConn.region || getPreferredRegion(),
          accountAlias: savedConn.account_alias || undefined,
        });
        setHasStoredConnection(true);
      }
    },
    [user, preferConnectTab],
  );

  const requestOnboarding = useCallback(async (signal?: AbortSignal) => {
    if (!user) return null;
    const token = await user.getIdToken().catch(() => null);
    if (signal?.aborted) return null;
    if (!token) return { error: "Could not refresh your sign-in. Please sign in again." };
    const res = await fetch(api.endpoints.awsOnboarding, {
      signal,
      headers: { Authorization: `Bearer ${token}` },
    }).catch(() => null);
    if (!res) return { error: networkErrorMessage() };
    if (!res.ok) return { error: await extractErrorMessage(res, "Could not load AWS setup details.") };
    const data: AwsOnboardingData = await res.json();
    if (!data?.external_id || !Array.isArray(data.connections)) {
      return { error: "Check that the API URL points to the Tuff backend." };
    }
    return { data };
  }, [user]);

  const fetchOnboarding = useCallback((signal?: AbortSignal): Promise<AwsOnboardingData | null> => {
    const currentUid = user?.uid ?? null;
    return requestOnboarding(signal).then(result => {
      if (!result || signal?.aborted) return null;
      if (!result.data) {
        setError(result.error);
        return null;
      }
      applyOnboardingData(result.data);
      return result.data;
    }).catch(err => {
      if (!signal?.aborted) {
        devLog("Failed to load AWS onboarding data", err);
        setError("Could not read AWS setup details. Check that the API URL points to Tuff.");
      }
      return null;
    }).finally(() => {
      if (!signal?.aborted) {
        if (currentUid) setOnboardingLoadedUid(currentUid);
        setReloadingOnboarding(false);
      }
    });
  }, [user, requestOnboarding, applyOnboardingData]);

  useEffect(() => {
    const controller = new AbortController();
    void fetchOnboarding(controller.signal);
    return () => controller.abort();
  }, [fetchOnboarding]);

  useEffect(() => {
    onScanningChange?.(scanning);
  }, [scanning, onScanningChange]);

  useEffect(() => {
    if (!scanning) return;
    const timer = setTimeout(() => setShowSlowNotice(true), SLOW_SCAN_NOTICE_MS);
    return () => clearTimeout(timer);
  }, [scanning]);

  // Abandon an in-flight scan if the form unmounts, so its result cannot be
  // applied to a dashboard the user has already navigated away from.
  useEffect(() => () => abortRef.current?.abort(), []);

  const portfolioFetchKey =
    user && entitlements?.portfolio_rollup ? `${user.uid}:${savedConnections.length}` : null;
  const loadingPortfolio = Boolean(portfolioFetchKey && portfolioLoadedKey !== portfolioFetchKey);

  useEffect(() => {
    if (!user || !entitlements?.portfolio_rollup || !portfolioFetchKey) return;
    let cancelled = false;
    const key = portfolioFetchKey;
    const loadPortfolio = async () => {
      try {
        const token = await user.getIdToken();
        if (cancelled) return;
        const res = await fetch(api.endpoints.portfolioSummary, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok || cancelled) return;
        const data = (await res.json()) as PortfolioSummary;
        if (!cancelled && data) {
          setPortfolio(data);
        }
      } catch (err) {
        if (!cancelled) devLog("Failed to load portfolio summary", err);
      } finally {
        if (!cancelled) setPortfolioLoadedKey(key);
      }
    };
    void loadPortfolio();
    return () => {
      cancelled = true;
    };
  }, [user, entitlements?.portfolio_rollup, portfolioFetchKey]);

  const handleCopy = async (label: string, text: string) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(label);
      const announcementByLabel: Record<string, string> = {
        webhook_token: "Webhook token copied to clipboard",
        external_id: "ExternalId copied to clipboard",
        cf_yaml: "CloudFormation YAML copied to clipboard",
        tf_module: "Terraform HCL module copied to clipboard",
      };
      announce(announcementByLabel[label] ?? "Copied to clipboard");
      setTimeout(() => {
        setCopiedField((curr) => (curr === label ? null : curr));
      }, 2200);
    } catch {
      setError("Clipboard permission denied. Copy the value manually.");
    }
  };

  const handleReloadOnboarding = async () => {
    setError("");
    setReloadingOnboarding(true);
    announce("Reloading onboarding stack details.");
    const data = await fetchOnboarding();
    if (data) {
      announce("Onboarding stack details reloaded.");
    }
  };

  const handleAnalyzeResponse = async (
    response: Response,
    meta: { region: string; roleArn?: string; useAi: boolean },
  ) => {
    if (!response.ok) {
      const bodyText = await response.text();
      const detail = parseErrorDetail(bodyText);
      // Only Tuff credit exhaustion opens Upgrade — never AI provider failures.
      if (isTuffCreditsExhausted(response.status, detail) && onTokenLimit) {
        onTokenLimit();
        return;
      }
      setError(
        extractSafeErrorMessageFromBody(
          response.status,
          bodyText,
          "We couldn't scan your AWS account right now. Double-check your connection and try again.",
        ),
      );
      return;
    }

    const result = await response.json();
    const findings: Finding[] = Array.isArray(result?.data) ? result.data : [];

    if (typeof result?.credits_remaining === "number") {
      onCreditsChange?.(result.credits_remaining);
    }

    const notes: string[] = [`Connected. ${findings.length} finding(s) returned.`];
    if (result?.failed_regions?.length) {
      notes.push(`Could not read: ${result.failed_regions.join(", ")}.`);
    }
    if (result?.deferred_count) {
      notes.push(`${result.deferred_count} finding(s) used rule-based analysis after reaching the monthly AI limit.`);
    }
    setSuccess(notes.join(" "));

    onScanComplete(findings, meta);
  };

  const runRoleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) {
      setError("Please sign in again before connecting an AWS account.");
      return;
    }

    const roleError = validateRoleArn(roleArn);
    if (roleError) {
      setError(roleError);
      return;
    }

    const trimmedArn = roleArn.trim();
    const trimmedAlias = accountAlias.trim();
    const useAi = !zeroAiMode;

    setShowSlowNotice(false);
    setScanning(true);
    setError("");
    setSuccess("");

    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const token = await user.getIdToken();
      const headers = {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      };

      const connRes = await fetch(api.endpoints.awsConnection, {
        method: "POST",
        signal: controller.signal,
        headers,
        body: JSON.stringify({
          role_arn: trimmedArn,
          region,
          account_alias: trimmedAlias || undefined,
          verify: true,
        }),
      });

      if (!connRes.ok) {
        const bodyText = await connRes.text();
        const detail = parseErrorDetail(bodyText);
        if (isTuffAccountLimitReached(connRes.status, detail)) {
          setError(
            extractSafeErrorMessageFromBody(
              connRes.status,
              bodyText,
              "You've reached the AWS account limit for your current plan. Upgrade to connect more accounts.",
            ),
          );
          onTokenLimit?.();
          return;
        }
        setError(
          extractSafeErrorMessageFromBody(
            connRes.status,
            bodyText,
            "We couldn't save your AWS connection right now. Please check your details and try again.",
          ),
        );
        return;
      }

      saveAwsConnection(user.uid, {
        roleArn: trimmedArn,
        region,
        accountAlias: trimmedAlias || undefined,
      });
      setPreferredRegion(region);
      setHasStoredConnection(true);
      onConnectionChange?.();
      void fetchOnboarding();

      const analyzeRes = await fetch(api.endpoints.analyze, {
        method: "POST",
        signal: controller.signal,
        headers,
        body: JSON.stringify({
          role_arn: trimmedArn,
          region,
          use_ai: useAi,
        }),
      });

      await handleAnalyzeResponse(analyzeRes, {
        region,
        roleArn: trimmedArn,
        useAi,
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      devLog("AWS role scan failed", err);
      setError(networkErrorMessage());
    } finally {
      setScanning(false);
      abortRef.current = null;
    }
  };

  const runDevKeysScan = async () => {
    if (!user) {
      setError("Please sign in again before connecting an AWS account.");
      return;
    }

    const validationError = validateDevKeysInput(devAccessKey, devSecretKey);
    if (validationError) {
      setError(validationError);
      return;
    }

    const trimmedAccess = devAccessKey.trim();
    const trimmedSecret = devSecretKey.trim();
    const useAi = !zeroAiMode;

    setShowSlowNotice(false);
    setScanning(true);
    setError("");
    setSuccess("");

    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const token = await user.getIdToken();
      setDevSessionKeys({
        accessKey: trimmedAccess,
        secretKey: trimmedSecret,
        region,
      });
      setPreferredRegion(region);
      setHasStoredConnection(true);

      const response = await fetch(api.endpoints.analyze, {
        method: "POST",
        signal: controller.signal,
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          aws_access_key: trimmedAccess,
          aws_secret_key: trimmedSecret,
          region,
          use_ai: useAi,
        }),
      });

      await handleAnalyzeResponse(response, { region, useAi });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      devLog("AWS dev keys scan failed", err);
      setError(networkErrorMessage());
    } finally {
      setScanning(false);
      abortRef.current = null;
    }
  };

  const handleClearLocalDisconnect = () => {
    clearCredentials();
    setRoleArn("");
    setAccountAlias("");
    setDevAccessKey("");
    setDevSecretKey("");
    setHasStoredConnection(false);
    setShowDisconnectChoices(false);
    setGeneratedWebhookToken(null);
    setSuccess("Cleared local browser view. Your saved backend connection(s) remain intact.");
    setError("");
  };

  const handleDeleteActiveBackendConnection = async () => {
    const activeConn =
      savedConnections.find((c) => c.role_arn === roleArn.trim()) ||
      savedConnections.find((c) => c.is_default);
    setShowDisconnectChoices(false);
    if (!activeConn || activeConn.id == null) {
      handleClearLocalDisconnect();
      return;
    }
    await handleRemoveConnection(activeConn);
  };

  const handleRotateWebhookToken = async (conn: AwsConnectionItem) => {
    if (!user || conn.id == null) return;
    setBusyConnectionId(conn.id);
    setError("");
    setSuccess("");
    setGeneratedWebhookToken(null);
    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.awsWebhookToken(conn.id), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
      });
      if (!res.ok) {
        setError(await extractErrorMessage(res, "Could not generate webhook token."));
        return;
      }
      const data = await res.json();
      const oneTimeToken = data.webhook_token || data.token || "";
      if (typeof oneTimeToken === "string" && oneTimeToken) {
        setGeneratedWebhookToken({
          connectionLabel: conn.account_alias || conn.role_arn,
          token: oneTimeToken,
        });
        setSuccess(
          "New EventBridge/SNS webhook token generated. Copy it now — it will not be shown again.",
        );
      } else {
        setError("Server did not return a webhook token.");
      }
    } catch (err) {
      devLog("Failed to rotate webhook token", err);
      setError(networkErrorMessage());
    } finally {
      setBusyConnectionId(null);
    }
  };

  const handleSwitchConnection = async (conn: AwsConnectionItem) => {
    if (!user || conn.id === undefined || conn.id === null) return;
    const numericId = Number(conn.id);
    if (!Number.isFinite(numericId)) return;

    setBusyConnectionId(conn.id);
    setError("");
    setSuccess("");

    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.awsConnectionDefault(numericId), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
      });
      if (!res.ok) {
        setError(await extractErrorMessage(res, "Could not switch AWS workspace."));
        return;
      }

      const nextRegion = conn.region || getPreferredRegion();
      saveAwsConnection(user.uid, {
        roleArn: conn.role_arn,
        region: nextRegion,
        accountAlias: conn.account_alias || undefined,
      });
      setRoleArn(conn.role_arn);
      setAccountAlias(conn.account_alias || "");
      setRegion(nextRegion);
      setPreferredRegion(nextRegion);
      setHasStoredConnection(true);
      setOnboarding((prev) =>
        prev
          ? {
              ...prev,
              connections: prev.connections.map((item) => ({
                ...item,
                is_default: item.id === conn.id,
              })),
            }
          : prev,
      );
      onConnectionChange?.(savedConnections.length);
      setSuccess(`Active workspace switched to ${conn.account_alias || conn.role_arn}.`);
    } catch (err) {
      devLog("Failed to switch AWS workspace", err);
      setError(networkErrorMessage());
    } finally {
      setBusyConnectionId(null);
    }
  };

  const handleRemoveConnection = async (conn: AwsConnectionItem) => {
    if (!user || conn.id === undefined || conn.id === null) return;

    setBusyConnectionId(conn.id);
    setError("");
    setSuccess("");

    try {
      const token = await user.getIdToken();
      const res = await fetch(`${api.endpoints.awsConnection}/${conn.id}`, {
        method: "DELETE",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
      });
      if (!res.ok) {
        setError(await extractErrorMessage(res, "Could not remove AWS workspace."));
        return;
      }

      const updated = await fetchOnboarding();
      const remaining = (updated?.connections ?? []).filter((c) => Boolean(c.role_arn));
      const activeStored = loadAwsConnection(user.uid);
      if (activeStored?.roleArn === conn.role_arn || roleArn.trim() === conn.role_arn) {
        const replacement = remaining.find((c) => c.is_default) || remaining[0];
        if (replacement?.role_arn) {
          const nextRegion = replacement.region || getPreferredRegion();
          saveAwsConnection(user.uid, {
            roleArn: replacement.role_arn,
            region: nextRegion,
            accountAlias: replacement.account_alias || undefined,
          });
          setRoleArn(replacement.role_arn);
          setAccountAlias(replacement.account_alias || "");
          setRegion(nextRegion);
          setHasStoredConnection(true);
        } else {
          clearCredentials();
          setRoleArn("");
          setAccountAlias("");
          setHasStoredConnection(false);
        }
      }
      onConnectionChange?.(remaining.length);
      setSuccess(`Removed workspace ${conn.account_alias || conn.role_arn}.`);
    } catch (err) {
      devLog("Failed to remove AWS workspace", err);
      setError(networkErrorMessage());
    } finally {
      setBusyConnectionId(null);
    }
  };

  const canRoleScan = !scanning && roleArn.trim().length > 0;
  const canDevScan =
    !scanning && devAccessKey.trim().length > 0 && devSecretKey.trim().length > 0;

  const connectAccountPanel = (
    <div className={styles.awsTabPanelBody}>
      <div className={styles.onboardingCard}>
        <div className={styles.onboardingHeader}>
          <div>
            <p className={styles.onboardingStepTitle}>
              1. Deploy the Read-Only Cross-Account IAM Role
            </p>
            <p className={styles.onboardingStepDesc}>
              Tuff never stores long-lived AWS keys. Use the server-generated ExternalId
              below to grant ephemeral <code>sts:AssumeRole</code> access.
            </p>
          </div>
          {onboarding?.tuff_aws_account_id &&
            onboarding.tuff_aws_account_id !== "000000000000" && (
              <span className={styles.accountIdBadge}>
                Tuff Account: {onboarding.tuff_aws_account_id}
              </span>
            )}
        </div>

        <div className={styles.externalIdGroup}>
          <label htmlFor="tuff-external-id" className={styles.awsLabel}>
            Server-Generated ExternalId (Read-Only)
          </label>
          <div className={styles.externalIdRow}>
            <input
              id="tuff-external-id"
              type="text"
              readOnly
              aria-busy={loadingOnboarding}
              value={
                loadingOnboarding
                  ? "Loading ExternalId…"
                  : onboarding?.external_id || "Unavailable — retry loading"
              }
              onFocus={(e) => e.currentTarget.select()}
              className={`${styles.awsInput} ${styles.externalIdInput}`}
            />
            <button
              type="button"
              disabled={loadingOnboarding || !onboarding?.external_id}
              onClick={() =>
                handleCopy("external_id", onboarding?.external_id || "")
              }
              className={styles.copyChipBtn}
            >
              {copiedField === "external_id" ? "Copied ✓" : "Copy ExternalId"}
            </button>
          </div>
        </div>

        {!loadingOnboarding && onboarding && !onboarding.tuff_aws_account_id && (
          <p className={styles.onboardingStepDesc} role="status">
            Cross-account AWS onboarding isn&apos;t finished being set up on this server yet.
            Please contact support, or use the Local Dev Fallback below during local development.
          </p>
        )}
        {!loadingOnboarding && onboarding?.cloudformation_template && !onboarding.quick_create_url && (
          <p className={styles.onboardingStepDesc}>
            Copy the YAML below and upload it in AWS CloudFormation to create the stack.
          </p>
        )}
        <AccessibleTabs
          idPrefix="aws-connect-iac"
          tabs={
            [
              {
                id: "cfn",
                label: "CloudFormation YAML",
                panel: (
                  <div className={styles.onboardingLinksRow}>
                    {loadingOnboarding ? (
                      <span
                        role="status"
                        aria-live="polite"
                        className={styles.awsLoadingChip}
                      >
                        Loading onboarding stack…
                      </span>
                    ) : onboarding?.quick_create_url ? (
                      <a
                        href={onboarding.quick_create_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={styles.cfLinkBtn}
                      >
                        Launch CloudFormation Stack ↗
                      </a>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleReloadOnboarding()}
                        className={styles.copyChipBtn}
                      >
                        Reload Onboarding Stack
                      </button>
                    )}

                    <button
                      type="button"
                      disabled={loadingOnboarding || !onboarding?.cloudformation_template}
                      onClick={() =>
                        handleCopy("cf_yaml", onboarding?.cloudformation_template || "")
                      }
                      className={styles.awsPolicyBtn}
                    >
                      {copiedField === "cf_yaml"
                        ? "CloudFormation YAML Copied ✓"
                        : "Copy CloudFormation YAML"}
                    </button>
                  </div>
                ),
              },
              {
                id: "terraform",
                label: "Terraform HCL Module",
                panel: loadingOnboarding && !onboarding?.terraform_module ? (
                  <div style={{ marginTop: "0.75rem" }}>
                    <p role="status" aria-live="polite" className={styles.onboardingStepDesc}>
                      Loading Terraform HCL module…
                    </p>
                  </div>
                ) : onboarding?.terraform_module ? (
                  <div style={{ marginTop: "0.75rem" }}>
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        marginBottom: "0.5rem",
                      }}
                    >
                      <span className={styles.onboardingStepDesc}>
                        Apply this Terraform module to provision <code>TuffReadOnlyAuditRole</code>{" "}
                        with your ExternalId.
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          handleCopy("tf_module", onboarding?.terraform_module || "")
                        }
                        className={styles.copyChipBtn}
                      >
                        {copiedField === "tf_module" ? "Terraform Copied ✓" : "Copy Terraform HCL"}
                      </button>
                    </div>
                    <pre
                      className={styles.codePre}
                      style={{ maxHeight: "260px", overflowY: "auto" }}
                    >
                      {onboarding.terraform_module}
                    </pre>
                  </div>
                ) : (
                  <div style={{ marginTop: "0.75rem" }}>
                    <p className={styles.onboardingStepDesc}>
                      The copy-ready Terraform HCL module becomes available as soon as cross-account
                      AWS onboarding finishes setup on this server.
                    </p>
                    <button type="button" disabled className={styles.copyChipBtn}>
                      Copy Terraform HCL
                    </button>
                  </div>
                ),
              },
            ] satisfies AccessibleTabItem<"cfn" | "terraform">[]
          }
          activeTab={iacTab}
          onChange={setIacTab}
          ariaLabel="Onboarding IaC template"
          tabListClassName={styles.codeTabsRow}
          tabListStyle={{ marginTop: "0.75rem" }}
          tabClassName={styles.codeTabBtn}
          activeTabClassName={styles.codeTabBtnActive}
        />
      </div>

      <form onSubmit={runRoleScan} className={styles.awsForm}>
        <FormField
          label="2. IAM Role ARN"
          labelClassName={styles.awsLabel}
          hint={
            <>
              After your stack finishes in AWS, open <strong>CloudFormation → Outputs</strong> (or
              your Terraform output) and paste the <code>RoleArn</code> value below.
            </>
          }
          hintClassName={styles.onboardingStepDesc}
          hintStyle={{ margin: "-0.25rem 0 0.25rem" }}
          hintPosition="before"
          className={styles.awsForm}
          invalid={Boolean(error)}
          externalErrorId={error ? formErrorId : undefined}
        >
          {(fieldProps) => (
            <input
              {...fieldProps}
              type="text"
              autoComplete="off"
              spellCheck={false}
              placeholder="arn:aws:iam::123456789012:role/TuffAuditRole"
              value={roleArn}
              onChange={(e) => setRoleArn(e.target.value)}
              required
              className={styles.awsInput}
            />
          )}
        </FormField>

        <div className={styles.awsInlineFields}>
          <div className={styles.awsFieldCol}>
            <label htmlFor="aws-account-alias" className={styles.awsLabel}>
              Account Alias (optional)
            </label>
            <input
              id="aws-account-alias"
              type="text"
              autoComplete="off"
              placeholder="e.g. prod-aws"
              value={accountAlias}
              onChange={(e) => setAccountAlias(e.target.value)}
              className={styles.awsInput}
            />
          </div>

          <div className={styles.awsFieldCol}>
            <label htmlFor="aws-region" className={styles.awsLabel}>
              Region
            </label>
            <select
              id="aws-region"
              value={region}
              onChange={(e) => {
                setRegion(e.target.value);
                setPreferredRegion(e.target.value);
              }}
              className={styles.awsInput}
            >
              {REGIONS.map((r) => (
                <option key={r.value} value={r.value}>
                  {r.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        <label className={styles.checkboxRow}>
          <input
            type="checkbox"
            checked={zeroAiMode}
            onChange={(e) => setZeroAiMode(e.target.checked)}
            className={styles.checkboxInput}
          />
          <span>
            No-AI / Deterministic Mode (No external LLM calls — uses rule-based CLI &amp;
            Terraform explanations only)
          </span>
        </label>

        <button
          type="submit"
          disabled={!canRoleScan}
          className={styles.awsSubmitBtn}
        >
          {scanning ? "SCANNING..." : "Save Role & Run Scan →"}
        </button>
      </form>

      {process.env.NODE_ENV === "development" && (
        <div className={styles.devFallbackSection}>
          <button
            type="button"
            onClick={() => setShowDevFallback((prev) => !prev)}
            aria-expanded={showDevFallback}
            className={styles.devFallbackToggle}
          >
            <span>Local Dev Fallback (In-Memory Temporary Keys)</span>
            <span>{showDevFallback ? "▲ Hide" : "▼ Expand"}</span>
          </button>

          {showDevFallback && (
            <div className={styles.devFallbackBody}>
              <p className={styles.devFallbackNote}>
                For local development without an IAM Role ARN only. Keys stay strictly in
                process memory for this tab (never written to <code>sessionStorage</code> or{" "}
                <code>localStorage</code>) and no client-side encryption key is used.
              </p>

              <div className={styles.awsForm}>
                <label htmlFor="aws-dev-access-key" className={styles.awsLabel}>
                  Temporary AWS Access Key ID
                </label>
                <input
                  id="aws-dev-access-key"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="AKIA... or ASIA..."
                  value={devAccessKey}
                  onChange={(e) => setDevAccessKey(e.target.value)}
                  className={styles.awsInput}
                />

                <label htmlFor="aws-dev-secret-key" className={styles.awsLabel}>
                  Temporary AWS Secret Access Key
                </label>
                <input
                  id="aws-dev-secret-key"
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="••••••••••••••••••••"
                  value={devSecretKey}
                  onChange={(e) => setDevSecretKey(e.target.value)}
                  className={styles.awsInput}
                />

                <button
                  type="button"
                  onClick={runDevKeysScan}
                  disabled={!canDevScan}
                  className={styles.copyChipBtn}
                >
                  {scanning ? "SCANNING..." : "Scan with In-Memory Keys →"}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      <p className={styles.awsFootnote}>
        Non-secret connection metadata (Role ARN, region, alias) is scoped to your
        browser tab and cleared automatically on sign-out.
      </p>
    </div>
  );

  const savedAccountsPanel = (
    <div className={styles.awsTabPanelBody}>
      <div className={styles.connectionsCard}>
        <div className={styles.connectionsHeader}>
          <p className={styles.connectionsTitle}>
            Saved AWS Accounts / Client Workspaces
          </p>
          {typeof maxAccounts === "number" && (
            <span className={styles.connectionsQuota}>
              {connectedCount} / {maxAccounts} AWS accounts
            </span>
          )}
        </div>

        {loadingOnboarding && !onboarding ? (
          <p role="status" aria-live="polite" className={styles.onboardingStepDesc}>
            Loading saved AWS workspaces…
          </p>
        ) : savedConnections.length === 0 ? (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem", alignItems: "flex-start" }}>
            <p className={styles.onboardingStepDesc}>
              No saved workspaces yet. Deploy the read-only IAM role and save your first Role ARN.
            </p>
            <button
              type="button"
              onClick={() => handleSectionTabChange("connect")}
              className={styles.copyChipBtn}
            >
              Connect an AWS Account →
            </button>
          </div>
        ) : (
          <div className={styles.connectionsList}>
            {savedConnections.map((conn, idx) => {
              const key = conn.id ?? `${conn.role_arn}-${idx}`;
              const label = conn.account_alias || conn.role_arn;
              const isBusy = busyConnectionId !== null && busyConnectionId === conn.id;
              return (
                <div
                  key={key}
                  className={
                    conn.is_default
                      ? `${styles.connectionRow} ${styles.connectionRowActive}`
                      : styles.connectionRow
                  }
                >
                  <div className={styles.connectionMeta}>
                    <div className={styles.connectionNameRow}>
                      <span className={styles.connectionName} title={conn.role_arn}>
                        {label}
                      </span>
                      {conn.is_default && (
                        <span className={styles.connectionActiveBadge}>Active</span>
                      )}
                    </div>
                    <span className={styles.connectionSub}>
                      {conn.region || "us-east-1"}
                      {conn.account_alias ? ` · ${conn.role_arn}` : ""}
                    </span>
                  </div>

                  <div className={styles.connectionActions}>
                    <button
                      type="button"
                      disabled={
                        Boolean(conn.is_default) ||
                        scanning ||
                        busyConnectionId !== null ||
                        conn.id == null
                      }
                      onClick={() => handleSwitchConnection(conn)}
                      className={styles.connectionSwitchBtn}
                      aria-label={`Switch to ${label}`}
                    >
                      {isBusy ? "Working…" : "Switch / Use"}
                    </button>
                    <button
                      type="button"
                      disabled={scanning || busyConnectionId !== null || conn.id == null}
                      onClick={() => handleRemoveConnection(conn)}
                      className={styles.connectionRemoveBtn}
                      aria-label={`Remove ${label}`}
                    >
                      Remove
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {hasStoredConnection && (
        <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
          <button
            type="button"
            onClick={() => setShowDisconnectChoices((prev) => !prev)}
            className={styles.awsDisconnectBtn}
          >
            {showDisconnectChoices ? "Cancel disconnect" : "Disconnect AWS account…"}
          </button>
          {showDisconnectChoices && (
            <div className={styles.insightBox} style={{ margin: 0 }}>
              <p className={styles.insightText} style={{ marginBottom: "0.5rem" }}>
                Choose whether to clear only this browser tab&apos;s view or permanently delete
                the saved IAM role connection from Tuff.
              </p>
              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                <button
                  type="button"
                  onClick={handleClearLocalDisconnect}
                  className={styles.secondaryActionBtn}
                >
                  Clear local view only
                </button>
                <button
                  type="button"
                  onClick={handleDeleteActiveBackendConnection}
                  disabled={busyConnectionId !== null}
                  className={styles.connectionRemoveBtn}
                >
                  Delete saved connection
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );

  const agencyAndWebhooksPanel = (
    <div className={styles.awsTabPanelBody}>
      {entitlements?.portfolio_rollup && (
        <div className={styles.connectionsCard}>
          <div className={styles.connectionsHeader}>
            <p className={styles.connectionsTitle}>Agency Portfolio Summary (All Accounts)</p>
            {portfolio && (
              <span className={styles.connectionsQuota}>
                {portfolio.accounts_count} account{portfolio.accounts_count === 1 ? "" : "s"}
              </span>
            )}
          </div>
          {loadingPortfolio ? (
            <p className={styles.onboardingStepDesc}>Loading cross-account rollup…</p>
          ) : !portfolio ? (
            <p className={styles.onboardingStepDesc}>
              Portfolio summary will appear once at least one client account has scan history.
            </p>
          ) : (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: "0.75rem" }}>
              <div className={styles.insightBox} style={{ margin: 0 }}>
                <div className={styles.insightLabel}>Connected</div>
                <div className={styles.findingId}>{portfolio.accounts_count}</div>
              </div>
              <div className={styles.insightBox} style={{ margin: 0 }}>
                <div className={styles.insightLabel}>Total Findings</div>
                <div className={styles.findingId}>{portfolio.total_findings}</div>
              </div>
              <div className={styles.insightBox} style={{ margin: 0 }}>
                <div className={styles.insightLabel}>Monthly Waste</div>
                <div className={styles.findingId}>
                  {formatCurrency(portfolio.total_monthly_waste ?? 0)}
                </div>
              </div>
              <div className={styles.insightBox} style={{ margin: 0 }}>
                <div className={styles.insightLabel}>Security Drift</div>
                <div className={styles.findingId}>{portfolio.total_security_drift ?? 0}</div>
              </div>
            </div>
          )}
        </div>
      )}

      {generatedWebhookToken && (
        <FormField
          label={`One-Time EventBridge / SNS Token — ${generatedWebhookToken.connectionLabel}`}
          labelClassName={styles.insightLabel}
          hint={
            <>
              Copy this token now and pass it in the <code>X-Tuff-Webhook-Token</code> header. For
              security, Tuff stores only a hash and will not show this value again.
            </>
          }
          hintClassName={styles.insightText}
          hintPosition="before"
          className={`${styles.insightBox} ${styles.insightBoxAccent}`}
          style={{ margin: 0 }}
        >
          {(fieldProps) => (
            <div className={styles.externalIdRow}>
              <input
                {...fieldProps}
                type="text"
                readOnly
                value={generatedWebhookToken.token}
                onFocus={(e) => e.currentTarget.select()}
                className={`${styles.awsInput} ${styles.externalIdInput}`}
              />
              <button
                type="button"
                onClick={() => handleCopy("webhook_token", generatedWebhookToken.token)}
                className={styles.copyChipBtn}
              >
                {copiedField === "webhook_token" ? "Copied ✓" : "Copy Token"}
              </button>
              <button
                type="button"
                onClick={() => setGeneratedWebhookToken(null)}
                className={styles.secondaryActionBtn}
              >
                Dismiss
              </button>
            </div>
          )}
        </FormField>
      )}

      <div className={styles.connectionsCard}>
        <div className={styles.connectionsHeader}>
          <p className={styles.connectionsTitle}>
            EventBridge &amp; SNS Webhook Tokens
          </p>
        </div>
        <p className={styles.onboardingStepDesc} style={{ marginBottom: "0.75rem" }}>
          Generate or rotate a per-account one-time webhook token to trigger Tuff scans from AWS
          EventBridge or SNS.
        </p>

        {loadingOnboarding && !onboarding ? (
          <p role="status" aria-live="polite" className={styles.onboardingStepDesc}>
            Loading saved accounts…
          </p>
        ) : savedConnections.length === 0 ? (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem", alignItems: "flex-start" }}>
            <p className={styles.onboardingStepDesc}>
              Connect an AWS account first to generate per-account EventBridge or SNS webhook
              tokens.
            </p>
            <button
              type="button"
              onClick={() => handleSectionTabChange("connect")}
              className={styles.copyChipBtn}
            >
              Go to Connect Account →
            </button>
          </div>
        ) : (
          <div className={styles.connectionsList}>
            {savedConnections.map((conn, idx) => {
              const key = conn.id ?? `${conn.role_arn}-${idx}`;
              const label = conn.account_alias || conn.role_arn;
              const isBusy = busyConnectionId !== null && busyConnectionId === conn.id;
              return (
                <div key={key} className={styles.connectionRow}>
                  <div className={styles.connectionMeta}>
                    <div className={styles.connectionNameRow}>
                      <span className={styles.connectionName} title={conn.role_arn}>
                        {label}
                      </span>
                      {conn.webhook_configured && (
                        <span className={styles.connectionActiveBadge}>Configured</span>
                      )}
                    </div>
                    <span className={styles.connectionSub}>
                      {conn.region || "us-east-1"}
                      {conn.account_alias ? ` · ${conn.role_arn}` : ""}
                    </span>
                  </div>
                  <div className={styles.connectionActions}>
                    <button
                      type="button"
                      disabled={scanning || busyConnectionId !== null || conn.id == null}
                      onClick={() => handleRotateWebhookToken(conn)}
                      className={styles.copyChipBtn}
                      aria-label={`Generate or rotate webhook token for ${label}`}
                    >
                      {isBusy ? "Working…" : conn.webhook_configured ? "Rotate Token" : "Generate Token"}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );

  const sectionTabs: AccessibleTabItem<AwsSectionTab>[] = [
    {
      id: "connect",
      label: "Connect Account",
      panel: connectAccountPanel,
    },
    {
      id: "accounts",
      label: connectedCount > 0 ? `Saved Accounts (${connectedCount})` : "Saved Accounts",
      panel: savedAccountsPanel,
    },
    {
      id: "webhooks",
      label: "Agency & Webhooks",
      panel: agencyAndWebhooksPanel,
    },
  ];

  return (
    <div className={isDialog ? styles.awsCardDialog : styles.awsCard}>
      {scanning && (
        <div role="status" aria-live="polite" className={styles.awsScanBanner}>
          <div className={styles.awsScanToastIcon}>{showSlowNotice ? "⚠️" : "⏳"}</div>
          <div style={{ flex: 1, minWidth: 0 }}>
            <p className={styles.awsScanToastTitle}>
              {showSlowNotice ? "Still working" : "Scanning your AWS account"}
            </p>
            <p className={styles.awsScanToastText}>
              {showSlowNotice
                ? "Large accounts and all-region scans can take several minutes."
                : region === "all"
                  ? "Reading every region — this usually takes 1-3 minutes."
                  : "Assuming IAM role and reading CloudWatch metrics."}
            </p>
          </div>
          <button
            type="button"
            onClick={() => abortRef.current?.abort()}
            className={styles.awsCancelScanBtn}
          >
            Cancel scan
          </button>
        </div>
      )}

      {!isDialog && (
        <h3 className={styles.awsTitle}>
          Cross-Account IAM Role Onboarding (sts:AssumeRole)
        </h3>
      )}

      {error && (
        <p id={formErrorId} role="alert" className={styles.awsError}>
          {error}
        </p>
      )}
      {success && (
        <p role="status" className={styles.awsSuccess}>
          ✓ {success}
        </p>
      )}

      <AccessibleTabs
        idPrefix="aws-connect-sections"
        tabs={sectionTabs}
        activeTab={activeSectionTab}
        onChange={handleSectionTabChange}
        ariaLabel="AWS account setup sections"
        tabListClassName={styles.awsSectionTabsRow}
        tabClassName={styles.awsSectionTabBtn}
        activeTabClassName={styles.awsSectionTabBtnActive}
      />
    </div>
  );
}
