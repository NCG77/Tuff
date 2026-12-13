import { useEffect, useMemo, useRef, useState } from "react";
import styles from "@/app/src/main_page/page.module.css";
import { api, devLog, extractErrorMessage, networkErrorMessage, isTuffCreditsExhausted, parseErrorDetail } from "@/app/lib/config";
import { useAuth } from "@/app/context/AuthContext";
import {
  clearCredentials,
  getPreferredRegion,
  isEncryptionConfigured,
  loadCredentials,
  saveCredentials,
  setPreferredRegion,
  validateCredentialInput,
} from "@/app/lib/credentials";
import type { Finding } from "@/app/lib/types";

interface AwsConnectFormProps {
  onScanComplete: (
    findings: Finding[],
    credentials: { accessKey: string; secretKey: string; region: string },
  ) => void;
  onTokenLimit?: () => void;
  onCreditsChange?: (credits: number) => void;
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
}: AwsConnectFormProps) {
  const { user } = useAuth();

  // Decrypt the stored credentials once, during the first render, and seed the
  // form fields from them. This component only mounts after authentication has
  // resolved on the client, so touching browser storage here is safe and
  // avoids an extra render pass.
  const initial = useMemo(() => {
    const stored = user ? loadCredentials(user.uid) : null;
    return {
      accessKey: stored?.accessKey ?? "",
      secretKey: stored?.secretKey ?? "",
      region: stored?.region ?? getPreferredRegion(),
    };
  }, [user]);

  const [accessKey, setAccessKey] = useState(initial.accessKey);
  const [secretKey, setSecretKey] = useState(initial.secretKey);
  const [region, setRegion] = useState(initial.region);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [generatingPolicy, setGeneratingPolicy] = useState(false);
  const [policyJson, setPolicyJson] = useState<string | null>(null);
  const [showSlowNotice, setShowSlowNotice] = useState(false);
  const [hasStoredCredentials, setHasStoredCredentials] = useState(Boolean(initial.accessKey));
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!scanning) return;
    const timer = setTimeout(() => setShowSlowNotice(true), SLOW_SCAN_NOTICE_MS);
    return () => clearTimeout(timer);
  }, [scanning]);

  // Abandon an in-flight scan if the form unmounts, so its result cannot be
  // applied to a dashboard the user has already navigated away from.
  useEffect(() => () => abortRef.current?.abort(), []);

  const runScan = async () => {
    if (!user) {
      setError("Please sign in again before connecting an AWS account.");
      return;
    }

    const validationError = validateCredentialInput(accessKey, secretKey);
    if (validationError) {
      setError(validationError);
      return;
    }

    setShowSlowNotice(false);
    setScanning(true);
    setError("");
    setSuccess("");

    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const token = await user.getIdToken();
      // Encrypt once and reuse the same envelope for storage and for the
      // request, so the browser never holds or transmits the raw secret.
      const stored = saveCredentials(user.uid, {
        accessKey: accessKey.trim(),
        secretKey: secretKey.trim(),
        region,
      });
      setHasStoredCredentials(true);
      setPreferredRegion(region);

      const response = await fetch(api.endpoints.analyze, {
        method: "POST",
        signal: controller.signal,
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          aws_access_key: stored.accessKey,
          aws_secret_key: stored.secretKey,
          region,
        }),
      });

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

      onScanComplete(findings, {
        accessKey: accessKey.trim(),
        secretKey: secretKey.trim(),
        region,
      });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      devLog("AWS scan failed", err);
      setError(networkErrorMessage());
    } finally {
      setScanning(false);
      abortRef.current = null;
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await runScan();
  };

  const handleDisconnect = () => {
    clearCredentials();
    setAccessKey("");
    setSecretKey("");
    setHasStoredCredentials(false);
    setSuccess("AWS credentials removed from this browser.");
    setError("");
  };

  const fetchIamPolicyJson = async (): Promise<string> => {
    if (!user) {
      throw new Error("Please sign in again to get the IAM policy.");
    }
    const token = await user.getIdToken();
    const response = await fetch(api.endpoints.generateIAMPolicy, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
    });
    if (!response.ok) {
      throw new Error(await extractErrorMessage(response, "Could not generate the IAM policy."));
    }
    const result = await response.json();
    return JSON.stringify(result.policy, null, 2);
  };

  const handleCopyIAMPolicy = async () => {
    setGeneratingPolicy(true);
    setError("");
    setSuccess("");
    try {
      const json = policyJson || (await fetchIamPolicyJson());
      setPolicyJson(json);
      await navigator.clipboard.writeText(json);
      setSuccess(
        "IAM policy JSON copied. In AWS IAM → Users → your Tuff user → Add permissions → Create inline policy → JSON → paste → Next → Create.",
      );
    } catch (err) {
      if (err instanceof Error && err.message) {
        setError(err.message);
      } else {
        devLog("IAM policy copy failed", err);
        setError(networkErrorMessage());
      }
    } finally {
      setGeneratingPolicy(false);
    }
  };

  const canScan = !scanning && accessKey.trim().length > 0 && secretKey.trim().length > 0;

  return (
    <div className={styles.awsCard}>
      {scanning && (
        <div
          role="status"
          aria-live="polite"
          className={styles.awsScanToast}
        >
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
                  : "Reading CloudWatch metrics and resource configuration."}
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
        Connect Target Cloud Environment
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

      <form onSubmit={handleSubmit} className={styles.awsForm}>
        <label htmlFor="aws-access-key" className={styles.awsLabel}>
          AWS Access Key ID
        </label>
        <input
          id="aws-access-key"
          type="text"
          autoComplete="off"
          spellCheck={false}
          placeholder="AKIA..."
          value={accessKey}
          onChange={(e) => setAccessKey(e.target.value)}
          required
          className={styles.awsInput}
        />

        <label htmlFor="aws-secret-key" className={styles.awsLabel}>
          AWS Secret Access Key
        </label>
        <input
          id="aws-secret-key"
          type="password"
          autoComplete="off"
          spellCheck={false}
          placeholder="••••••••••••••••••••"
          value={secretKey}
          onChange={(e) => setSecretKey(e.target.value)}
          required
          className={styles.awsInput}
        />

        <label htmlFor="aws-region" className={styles.awsLabel}>
          Region
        </label>
        <select
          id="aws-region"
          value={region}
          onChange={(e) => setRegion(e.target.value)}
          className={styles.awsInput}
        >
          {REGIONS.map((r) => (
            <option key={r.value} value={r.value}>
              {r.label}
            </option>
          ))}
        </select>

        <button
          type="submit"
          disabled={!canScan}
          className={styles.awsSubmitBtn}
        >
          {scanning ? "SCANNING..." : "CONNECT & SCAN →"}
        </button>

        <button
          type="button"
          onClick={handleCopyIAMPolicy}
          disabled={generatingPolicy}
          className={styles.awsPolicyBtn}
        >
          {generatingPolicy ? "⟳ PREPARING…" : "COPY IAM POLICY JSON"}
        </button>

        {policyJson && (
          <div className={styles.awsPolicyWrap}>
            <div className={styles.awsPolicyHeader}>
              <span className={styles.awsPolicyTitle}>
                IAM policy JSON
              </span>
              <button
                type="button"
                onClick={() => setPolicyJson(null)}
                aria-label="Close IAM policy preview"
                className={styles.awsPolicyCloseBtn}
              >
                Close ✕
              </button>
            </div>
            <textarea
              readOnly
              aria-label="IAM policy JSON"
              value={policyJson}
              onFocus={(e) => e.currentTarget.select()}
              className={styles.awsPolicyTextarea}
            />
          </div>
        )}

        {hasStoredCredentials && (
          <button
            type="button"
            onClick={handleDisconnect}
            className={styles.awsDisconnectBtn}
          >
            Disconnect & forget keys
          </button>
        )}
      </form>

      <p className={styles.awsFootnote}>
        Keys are held only for this browser tab and are cleared when you sign out or close it.
        {!isEncryptionConfigured && " Set NEXT_PUBLIC_ENCRYPTION_KEY to encrypt them at rest."} Use a
        dedicated IAM user with the policy JSON above rather than your root credentials.
      </p>
    </div>
  );
}
