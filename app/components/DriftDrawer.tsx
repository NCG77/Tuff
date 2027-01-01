import { useMemo, useState } from "react";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import { useAuth } from "@/app/context/AuthContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatCurrency, formatTimestamp } from "@/app/lib/format";
import type { ScanDriftFindingItem, ScanDriftSummary } from "@/app/lib/types";
import AccessibleDialog from "./AccessibleDialog";

interface DriftDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  driftSummary: ScanDriftSummary | null;
  connectionId?: number | null;
  onItemSnoozed?: (payload: {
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

type SnoozeDuration = "7d" | "30d" | "90d";

const DURATION_DAYS: Record<SnoozeDuration, number> = {
  "7d": 7,
  "30d": 30,
  "90d": 90,
};

function computeSnoozeExpiryIso(duration: SnoozeDuration): string {
  return new Date(Date.now() + DURATION_DAYS[duration] * 86_400_000).toISOString();
}

function isSecurityDrift(item: ScanDriftFindingItem): boolean {
  const label = `${item.type ?? ""} ${item.res_type ?? ""} ${item.issue ?? ""}`
    .toLowerCase()
    .replace(/_/g, " ");
  return label.includes("s3") || label.includes("security group") || label.includes("iam");
}

function itemId(item: ScanDriftFindingItem): string {
  return String(item.id ?? item.resource_id ?? "unknown-resource");
}

function itemType(item: ScanDriftFindingItem): string {
  return String(item.type ?? item.issue ?? item.res_type ?? "Finding");
}

function itemKey(item: ScanDriftFindingItem, idx: number): string {
  return `${itemId(item)}-${itemType(item)}-${idx}`;
}

export default function DriftDrawer({
  isOpen,
  onClose,
  driftSummary,
  connectionId,
  onItemSnoozed,
}: DriftDrawerProps) {
  const { user } = useAuth();
  const [duration, setDuration] = useState<SnoozeDuration>("30d");
  const [reason, setReason] = useState("");
  const [activeKey, setActiveKey] = useState<string | null>(null);
  const [handledKeys, setHandledKeys] = useState<Set<string>>(() => new Set());
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const securityDriftItems = useMemo(() => {
    if (!driftSummary) return [];
    if (Array.isArray(driftSummary.new_security_drift) && driftSummary.new_security_drift.length > 0) {
      return driftSummary.new_security_drift;
    }
    return (driftSummary.new_findings ?? []).filter(isSecurityDrift);
  }, [driftSummary]);

  if (!isOpen || !driftSummary) return null;

  const newItems = driftSummary.new_findings ?? [];
  const resolvedItems = driftSummary.resolved_findings ?? [];

  const handleSnoozeOrDismiss = async (
    item: ScanDriftFindingItem,
    key: string,
    mode: "Snoozed" | "Dismissed",
  ) => {
    if (!user) {
      setError("Your session expired. Please sign in again.");
      return;
    }
    setBusyKey(key);
    setError(null);
    setNotice(null);

    const expiresAt = computeSnoozeExpiryIso(duration);
    const resourceId = itemId(item);
    const resourceType = itemType(item);
    const trimmedReason = reason.trim();

    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.actionLogs, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          resource_id: resourceId,
          resource_type: resourceType,
          action: mode,
          connection_id: connectionId ?? undefined,
          reason: trimmedReason || undefined,
          expires_at: mode === "Snoozed" ? expiresAt : undefined,
        }),
      });
      if (!res.ok) {
        setError(await extractErrorMessage(res, `Could not record ${mode.toLowerCase()} action.`));
        return;
      }

      const data = await res.json().catch(() => ({}));
      setHandledKeys((prev) => new Set(prev).add(key));
      setActiveKey(null);
      setReason("");
      setNotice(
        mode === "Snoozed"
          ? `Snoozed ${resourceId} for ${duration}.`
          : `Dismissed ${resourceId}.`,
      );
      onItemSnoozed?.({
        logId: typeof data?.log_id === "string" ? data.log_id : undefined,
        resourceId,
        resourceType,
        action: mode,
        reason: trimmedReason || undefined,
        expiresAt: mode === "Snoozed" ? (data?.expires_at ?? expiresAt) : null,
        timestamp: typeof data?.timestamp === "string" ? data.timestamp : new Date().toISOString(),
        connectionId: typeof data?.connection_id === "number" ? data.connection_id : (connectionId ?? null),
      });
    } catch {
      setError(networkErrorMessage());
    } finally {
      setBusyKey(null);
    }
  };

  const renderItemList = (
    items: ScanDriftFindingItem[],
    section: "security" | "new" | "resolved",
  ) => {
    if (items.length === 0) {
      return <p className={styles.statMuted}>No items in this category.</p>;
    }

    return (
      <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
        {items.map((item, idx) => {
          const key = `${section}-${itemKey(item, idx)}`;
          const isHandled = handledKeys.has(key);
          const isEditing = activeKey === key;
          const savingsValue = item.save !== undefined ? Number(String(item.save).replace(/[^0-9.-]/g, "")) : 0;

          return (
            <div key={key} className={styles.insightBox} style={{ margin: 0 }}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "flex-start",
                  gap: "0.75rem",
                  flexWrap: "wrap",
                }}
              >
                <div>
                  <div className={styles.findingId}>{itemId(item)}</div>
                  <div className={styles.findingInst}>
                    {itemType(item)}
                    {item.region ? ` · ${item.region}` : ""}
                    {item.severity ? ` · ${String(item.severity).toUpperCase()}` : ""}
                    {Number.isFinite(savingsValue) && savingsValue > 0
                      ? ` · ${formatCurrency(savingsValue)}/mo`
                      : ""}
                  </div>
                </div>

                {section !== "resolved" && (
                  <div>
                    {isHandled ? (
                      <span className={styles.statusLabel}>Recorded</span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => {
                          setActiveKey(isEditing ? null : key);
                          setError(null);
                        }}
                        className={styles.secondaryActionBtn}
                      >
                        {isEditing ? "Cancel" : "Snooze / Dismiss"}
                      </button>
                    )}
                  </div>
                )}
              </div>

              {isEditing && section !== "resolved" && (
                <div
                  style={{
                    marginTop: "0.75rem",
                    paddingTop: "0.75rem",
                    borderTop: "1px solid var(--border-subtle, rgba(148,163,184,0.25))",
                    display: "flex",
                    flexDirection: "column",
                    gap: "0.5rem",
                  }}
                >
                  <div className={styles.awsInlineFields}>
                    <div className={styles.formGroup}>
                      <label htmlFor={`snooze-duration-${key}`}>Snooze duration</label>
                      <select
                        id={`snooze-duration-${key}`}
                        value={duration}
                        onChange={(e) => setDuration(e.target.value as SnoozeDuration)}
                        className={styles.formInput}
                      >
                        <option value="7d">7 days</option>
                        <option value="30d">30 days</option>
                        <option value="90d">90 days</option>
                      </select>
                    </div>
                    <div className={styles.formGroup}>
                      <label htmlFor={`snooze-reason-${key}`}>Reason (optional)</label>
                      <input
                        id={`snooze-reason-${key}`}
                        type="text"
                        maxLength={240}
                        placeholder="e.g. Planned maintenance window"
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        className={styles.formInput}
                      />
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: "0.5rem", justifyContent: "flex-end" }}>
                    <button
                      type="button"
                      disabled={busyKey === key}
                      onClick={() => handleSnoozeOrDismiss(item, key, "Dismissed")}
                      className={styles.detailDismissBtn}
                    >
                      {busyKey === key ? "Saving…" : "Dismiss"}
                    </button>
                    <button
                      type="button"
                      disabled={busyKey === key}
                      onClick={() => handleSnoozeOrDismiss(item, key, "Snoozed")}
                      className={styles.approveBtn}
                    >
                      {busyKey === key ? "Saving…" : `Snooze ${duration}`}
                    </button>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    );
  };

  return (
    <AccessibleDialog
      isOpen={isOpen}
      onClose={onClose}
      ariaLabelledBy="drift-drawer-title"
      backdropClassName={styles.confirmOverlay}
      backdropStyle={{ justifyContent: "flex-end", padding: 0 }}
      dialogClassName={styles.detailPanel}
      dialogStyle={{
        position: "relative",
        width: "min(560px, 100vw)",
        height: "100vh",
        maxHeight: "100vh",
        overflowY: "auto",
      }}
    >
        <div className={styles.detailHeader}>
          <div>
            <h2 id="drift-drawer-title" className={styles.detailTitle}>
              Scan-over-Scan Drift Details
            </h2>
            <p className={styles.detailType}>
              {driftSummary.previous_timestamp
                ? `${formatTimestamp(driftSummary.previous_timestamp)} → ${formatTimestamp(driftSummary.latest_timestamp)}`
                : "Latest scan comparison"}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close drift drawer"
            className={styles.closeBtn}
          >
            ✕
          </button>
        </div>

        <div className={styles.detailContent}>
          <div className={styles.driftChips} style={{ marginBottom: "1rem" }}>
            <span className={`${styles.driftChip} ${styles.driftChipWarn}`}>
              +{driftSummary.new_findings_count} new
            </span>
            <span className={`${styles.driftChip} ${styles.driftChipDanger}`}>
              {driftSummary.new_security_drift_count} security drift
            </span>
            <span className={`${styles.driftChip} ${styles.driftChipSuccess}`}>
              -{driftSummary.resolved_findings_count} resolved
            </span>
            <span className={styles.driftChip}>
              {driftSummary.waste_delta > 0 ? "+" : ""}
              {formatCurrency(driftSummary.waste_delta)}/mo waste delta
            </span>
          </div>

          {error && (
            <p role="alert" className={styles.awsError}>
              {error}
            </p>
          )}
          {notice && (
            <p role="status" className={styles.awsSuccess}>
              ✓ {notice}
            </p>
          )}

          <div className={styles.detailSection}>
            <h3 className={styles.sectionTitle}>
              New Security Drift ({securityDriftItems.length})
            </h3>
            {renderItemList(securityDriftItems, "security")}
          </div>

          <div className={styles.detailSection}>
            <h3 className={styles.sectionTitle}>
              All New Findings ({newItems.length})
            </h3>
            {renderItemList(newItems, "new")}
          </div>

          <div className={styles.detailSection}>
            <h3 className={styles.sectionTitle}>
              Resolved Findings ({resolvedItems.length})
            </h3>
            {renderItemList(resolvedItems, "resolved")}
          </div>
        </div>
    </AccessibleDialog>
  );
}
