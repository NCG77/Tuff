import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import styles from "@/app/src/main_page/page.module.css";
import {
  api,
  devLog,
  extractErrorMessage,
  isTuffAccountLimitReached,
  isTuffCreditsExhausted,
  networkErrorMessage,
  parseErrorDetail,
} from "@/app/lib/config";
import { useAuth } from "@/app/context/AuthContext";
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
import type { AwsConnectionItem, AwsOnboardingData, Finding } from "@/app/lib/types";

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
}: AwsConnectFormProps) {
  const { user } = useAuth();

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
  const [loadingOnboarding, setLoadingOnboarding] = useState(false);
  const [roleArn, setRoleArn] = useState(initial.roleArn);
  const [accountAlias, setAccountAlias] = useState(initial.accountAlias);
  const [region, setRegion] = useState(initial.region);
  const [zeroAiMode, setZeroAiMode] = useState(false);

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
  const abortRef = useRef<AbortController | null>(null);

  const savedConnections = useMemo(
    () => (onboarding?.connections ?? []).filter((c) => Boolean(c.role_arn)),
    [onboarding],
  );
  const connectedCount = onboarding ? savedConnections.length : (awsAccountsCount ?? 0);

  const applyOnboardingData = useCallback(
    (data: AwsOnboardingData) => {
      setOnboarding(data);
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
    [user],
  );

  const fetchOnboarding = useCallback(async (): Promise<AwsOnboardingData | null> => {
    if (!user) return null;
    setLoadingOnboarding(true);
    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.awsOnboarding, {
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
      });
      if (!res.ok) {
        setError(
          await extractErrorMessage(
            res,
            "Could not load Cross-Account IAM Role onboarding details.",
          ),
        );
        return null;
      }
      const data = (await res.json()) as AwsOnboardingData;
      applyOnboardingData(data);
      return data;
    } catch (err) {
      devLog("Failed to load AWS onboarding data", err);
      setError(networkErrorMessage());
      return null;
    } finally {
      setLoadingOnboarding(false);
    }
  }, [user, applyOnboardingData]);

  useEffect(() => {
    if (!user) return;
    let cancelled = false;

    const loadInitialOnboarding = async () => {
      try {
        const token = await user.getIdToken();
        if (cancelled) return;
        const res = await fetch(api.endpoints.awsOnboarding, {
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
        });
        if (cancelled) return;
        if (!res.ok) {
          setError(
            await extractErrorMessage(
              res,
              "Could not load Cross-Account IAM Role onboarding details.",
            ),
          );
          return;
        }
        const data = (await res.json()) as AwsOnboardingData;
        if (!cancelled) applyOnboardingData(data);
      } catch (err) {
        if (!cancelled) {
          devLog("Failed to load AWS onboarding data", err);
          setError(networkErrorMessage());
        }
      }
    };

    void loadInitialOnboarding();
    return () => {
      cancelled = true;
    };
  }, [user, applyOnboardingData]);

  useEffect(() => {
    if (!scanning) return;
    const timer = setTimeout(() => setShowSlowNotice(true), SLOW_SCAN_NOTICE_MS);
    return () => clearTimeout(timer);
  }, [scanning]);

  // Abandon an in-flight scan if the form unmounts, so its result cannot be
  // applied to a dashboard the user has already navigated away from.
  useEffect(() => () => abortRef.current?.abort(), []);

  const handleCopy = async (label: string, text: string) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(label);
      setTimeout(() => {
        setCopiedField((curr) => (curr === label ? null : curr));
      }, 2200);
    } catch {
      setError("Clipboard permission denied. Copy the value manually.");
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
      let message = "Tuff could not analyse your AWS account.";
      if (typeof detail === "string" && detail.trim()) {
        message = detail;
      } else if (detail && typeof detail === "object" && !Array.isArray(detail)) {
        const nested = (detail as { message?: unknown }).message;
        if (typeof nested === "string" && nested.trim()) message = nested;
      } else if (bodyText.trim()) {
        message = bodyText.slice(0, 300);
      }
      setError(message);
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
      notes.push(`${result.deferred_count} finding(s) need Pro for AI analysis.`);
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
        }),
      });

      if (!connRes.ok) {
        const bodyText = await connRes.text();
        const detail = parseErrorDetail(bodyText);
        if (isTuffAccountLimitReached(connRes.status, detail)) {
          const limitMessage =
            typeof detail === "object" &&
            detail !== null &&
            "message" in detail &&
            typeof (detail as { message?: unknown }).message === "string"
              ? (detail as { message: string }).message
              : "AWS account limit reached for your current plan. Upgrade to connect more workspaces.";
          setError(limitMessage);
          onTokenLimit?.();
          return;
        }
        let message = "Could not save AWS IAM Role connection.";
        if (typeof detail === "string" && detail.trim()) {
          message = detail;
        } else if (detail && typeof detail === "object" && !Array.isArray(detail)) {
          const nested = (detail as { message?: unknown }).message;
          if (typeof nested === "string" && nested.trim()) message = nested;
        } else if (bodyText.trim()) {
          message = bodyText.slice(0, 300);
        }
        setError(message);
        return;
      }

      saveAwsConnection(user.uid, {
        roleArn: trimmedArn,
        region,
        accountAlias: trimmedAlias || undefined,
      });
      setPreferredRegion(region);
      setHasStoredConnection(true);
      void fetchOnboarding().then((updated) => {
        const nextCount = (updated?.connections ?? []).filter((c) => Boolean(c.role_arn)).length;
        onConnectionChange?.(updated ? nextCount : undefined);
      });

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

  const handleDisconnect = () => {
    clearCredentials();
    setRoleArn("");
    setAccountAlias("");
    setDevAccessKey("");
    setDevSecretKey("");
    setHasStoredConnection(false);
    setSuccess("AWS connection metadata and in-memory keys cleared.");
    setError("");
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

  return (
    <div className={styles.awsCard}>
      {scanning && (
        <div role="status" aria-live="polite" className={styles.awsScanToast}>
          <div className={styles.awsScanToastIcon}>{showSlowNotice ? "⚠️" : "⏳"}</div>
          <div>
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
            <button
              type="button"
              onClick={() => abortRef.current?.abort()}
              className={styles.awsCancelScanBtn}
            >
              Cancel scan
            </button>
          </div>
        </div>
      )}

      <h3 className={styles.awsTitle}>
        Cross-Account IAM Role Onboarding (sts:AssumeRole)
      </h3>

      {error && (
        <p role="alert" className={styles.awsError}>
          {error}
        </p>
      )}
      {success && (
        <p role="status" className={styles.awsSuccess}>
          ✓ {success}
        </p>
      )}

      {(savedConnections.length > 0 || typeof maxAccounts === "number") && (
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

          {savedConnections.length === 0 ? (
            <p className={styles.onboardingStepDesc}>
              No saved workspaces yet. Deploy the role below and save your first IAM Role ARN.
            </p>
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
      )}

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
          {onboarding?.tuff_aws_account_id && (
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
              disabled={!onboarding?.external_id}
              onClick={() =>
                handleCopy("external_id", onboarding?.external_id || "")
              }
              className={styles.copyChipBtn}
            >
              {copiedField === "external_id" ? "Copied ✓" : "Copy ExternalId"}
            </button>
          </div>
        </div>

        <div className={styles.onboardingLinksRow}>
          {onboarding?.quick_create_url ? (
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
              onClick={fetchOnboarding}
              disabled={loadingOnboarding}
              className={styles.copyChipBtn}
            >
              {loadingOnboarding ? "Loading…" : "Reload Onboarding Stack"}
            </button>
          )}

          <button
            type="button"
            disabled={!onboarding?.cloudformation_template}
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
      </div>

      <form onSubmit={runRoleScan} className={styles.awsForm}>
        <label htmlFor="aws-role-arn" className={styles.awsLabel}>
          2. IAM Role ARN
        </label>
        <input
          id="aws-role-arn"
          type="text"
          autoComplete="off"
          spellCheck={false}
          placeholder="arn:aws:iam::123456789012:role/TuffAuditRole"
          value={roleArn}
          onChange={(e) => setRoleArn(e.target.value)}
          required
          className={styles.awsInput}
        />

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
            Zero-AI Deterministic Mode (No external LLM calls — uses rule-based CLI &amp;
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

        {hasStoredConnection && (
          <button
            type="button"
            onClick={handleDisconnect}
            className={styles.awsDisconnectBtn}
          >
            Disconnect &amp; clear session connection
          </button>
        )}
      </form>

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

      <p className={styles.awsFootnote}>
        Non-secret connection metadata (Role ARN, region, alias) is scoped to your
        browser tab and cleared automatically on sign-out.
      </p>
    </div>
  );
}
