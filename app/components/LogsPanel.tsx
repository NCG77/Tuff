import { useEffect, useState } from "react";
import AccessibleTabs, { type AccessibleTabItem } from "@/app/components/AccessibleTabs";
import styles from "@/app/src/main_page/page.module.css";
import { useAuth } from "@/app/context/AuthContext";
import { useLiveAnnouncer } from "@/app/context/LiveAnnouncerContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatRelativeTime, formatTimestamp } from "@/app/lib/format";
import type { ActionRecord, ExecutionLogItem, InfrastructureLogItem } from "@/app/lib/types";

interface LogsPanelProps {
  actionHistory: ActionRecord[];
}

type LogTab = "actions" | "scans" | "executions";

/**
 * Neutralize spreadsheet formula injection (CWE-1236) before CSV quoting.
 * Prefixes cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`.
 */
export function neutralizeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

function downloadCsv(filename: string, headers: string[], rows: unknown[][]): void {
  const lines = [
    headers.map(neutralizeCsvCell).join(","),
    ...rows.map((row) => row.map(neutralizeCsvCell).join(",")),
  ];
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

function formatResultPreview(result: ExecutionLogItem["result"]): string {
  if (!result) return "—";
  if (typeof result === "string") return result;
  if (typeof result === "object") {
    const msg = (result as { message?: unknown }).message;
    if (typeof msg === "string" && msg.trim()) return msg;
    try {
      return JSON.stringify(result);
    } catch {
      return "—";
    }
  }
  return String(result);
}

export default function LogsPanel({ actionHistory }: LogsPanelProps) {
  const { user } = useAuth();
  const { announce } = useLiveAnnouncer();
  const [subTab, setSubTab] = useState<LogTab>("actions");
  const [scanLogs, setScanLogs] = useState<InfrastructureLogItem[]>([]);
  const [executionLogs, setExecutionLogs] = useState<ExecutionLogItem[]>([]);
  const [loadingTab, setLoadingTab] = useState<LogTab | null>(null);
  const [loadedScans, setLoadedScans] = useState(false);
  const [loadedExecutions, setLoadedExecutions] = useState(false);
  const [tabError, setTabError] = useState<string | null>(null);

  useEffect(() => {
    if (!user) return;
    if (subTab === "actions") return;
    if (subTab === "scans" && loadedScans) return;
    if (subTab === "executions" && loadedExecutions) return;

    let cancelled = false;
    const loadTabData = async () => {
      setLoadingTab(subTab);
      setTabError(null);
      announce(
        subTab === "scans"
          ? "Loading scan history."
          : "Loading remediation audit log.",
      );
      try {
        const token = await user.getIdToken();
        if (cancelled) return;
        const url =
          subTab === "scans" ? api.endpoints.infrastructureLogs : api.endpoints.executionLogs;
        const res = await fetch(`${url}?limit=50`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok) {
          if (!cancelled) {
            setTabError(
              await extractErrorMessage(
                res,
                subTab === "scans"
                  ? "Could not load scan history."
                  : "Could not load remediation audit log.",
              ),
            );
          }
          return;
        }
        const data = await res.json();
        if (cancelled) return;
        const list = Array.isArray(data?.logs) ? data.logs : [];
        if (subTab === "scans") {
          setScanLogs(list as InfrastructureLogItem[]);
          setLoadedScans(true);
          announce(
            list.length === 0
              ? "Scan history loaded. No infrastructure scans recorded."
              : `Scan history loaded. ${list.length} scan${list.length === 1 ? "" : "s"} found.`,
          );
        } else {
          setExecutionLogs(list as ExecutionLogItem[]);
          setLoadedExecutions(true);
          announce(
            list.length === 0
              ? "Remediation audit log loaded. No executions recorded."
              : `Remediation audit log loaded. ${list.length} record${list.length === 1 ? "" : "s"} found.`,
          );
        }
      } catch {
        if (!cancelled) setTabError(networkErrorMessage());
      } finally {
        if (!cancelled) setLoadingTab(null);
      }
    };

    void loadTabData();
    return () => {
      cancelled = true;
    };
  }, [user, subTab, loadedScans, loadedExecutions, announce]);

  const handleExportCsv = () => {
    const dateStamp = new Date().toISOString().slice(0, 10);
    if (subTab === "actions") {
      downloadCsv(
        `tuff-action-history-${dateStamp}.csv`,
        ["Timestamp", "Resource ID", "Type", "Action", "Reason", "Snooze Expires"],
        actionHistory.map((r) => [
          r.timestamp,
          r.resourceId,
          r.type,
          r.action,
          r.reason ?? "",
          r.expires_at ?? "",
        ]),
      );
      return;
    }
    if (subTab === "scans") {
      downloadCsv(
        `tuff-scan-history-${dateStamp}.csv`,
        ["Timestamp", "Scan ID", "Region", "Findings", "Status", "Error"],
        scanLogs.map((s) => [
          s.timestamp,
          s.scan_id,
          s.region,
          s.findings_count,
          s.status,
          s.error ?? "",
        ]),
      );
      return;
    }
    downloadCsv(
      `tuff-execution-audit-${dateStamp}.csv`,
      ["Timestamp", "Resource ID", "Action Type", "Status", "Result"],
      executionLogs.map((ex) => [
        ex.timestamp,
        ex.resource_id,
        ex.action_type,
        ex.status,
        formatResultPreview(ex.result),
      ]),
    );
  };

  const currentCount =
    subTab === "actions"
      ? actionHistory.length
      : subTab === "scans"
        ? scanLogs.length
        : executionLogs.length;

  return (
    <div className={`${styles.largeCard} ${styles.logsCard}`}>
      <div className={styles.cardHeader}>
        <div>
          <h3>Audit Trail &amp; Scan History</h3>
          {currentCount > 0 && (
            <span className={styles.headerMetaText}>
              {currentCount} record{currentCount === 1 ? "" : "s"} · newest first
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={handleExportCsv}
          disabled={currentCount === 0}
          className={styles.secondaryActionBtn}
        >
          Export CSV
        </button>
      </div>

      <AccessibleTabs
        tabs={
          [
            {
              id: "actions",
              label: `Action History (${actionHistory.length})`,
              panel:
                actionHistory.length === 0 ? (
                  <div className={styles.emptyState}>
                    No actions recorded yet. Approve, snooze, or dismiss resources to see history.
                  </div>
                ) : (
                  <>
                    <div className={styles.logsHeader}>
                      <span className={styles.logCol}>Timestamp</span>
                      <span className={styles.logCol}>Resource ID</span>
                      <span className={styles.logCol}>Type</span>
                      <span className={styles.logCol}>Action</span>
                    </div>
                    <div className={styles.logsContainer}>
                      {actionHistory.map((record) => (
                        <div key={record.id} className={styles.logRow}>
                          <span
                            className={styles.logCell}
                            data-label="Timestamp"
                            title={formatTimestamp(record.timestamp)}
                          >
                            {formatRelativeTime(record.timestamp) || formatTimestamp(record.timestamp)}
                          </span>
                          <span className={styles.logCell} data-label="Resource ID">
                            {record.resourceId}
                            {record.reason && (
                              <div className={styles.statMuted} style={{ fontSize: "0.75rem" }}>
                                {record.reason}
                                {record.expires_at ? ` · until ${formatTimestamp(record.expires_at)}` : ""}
                              </div>
                            )}
                          </span>
                          <span className={styles.logCell} data-label="Type">
                            {record.type}
                          </span>
                          <span
                            className={`${styles.logCell} ${styles[`status${record.action}`] ?? ""}`}
                            data-label="Action"
                          >
                            {record.action}
                          </span>
                        </div>
                      ))}
                    </div>
                  </>
                ),
            },
            {
              id: "scans",
              label: `Scan History${loadedScans ? ` (${scanLogs.length})` : ""}`,
              panel:
                loadingTab === "scans" ? (
                  <div className={styles.emptyState}>Loading scan history…</div>
                ) : scanLogs.length === 0 ? (
                  <div className={styles.emptyState}>No infrastructure scans recorded yet.</div>
                ) : (
                  <>
                    <div className={styles.logsHeader}>
                      <span className={styles.logCol}>Timestamp</span>
                      <span className={styles.logCol}>Region</span>
                      <span className={styles.logCol}>Findings</span>
                      <span className={styles.logCol}>Status</span>
                    </div>
                    <div className={styles.logsContainer}>
                      {scanLogs.map((scan) => (
                        <div key={scan.scan_id} className={styles.logRow}>
                          <span
                            className={styles.logCell}
                            data-label="Timestamp"
                            title={formatTimestamp(scan.timestamp)}
                          >
                            {formatRelativeTime(scan.timestamp) || formatTimestamp(scan.timestamp)}
                          </span>
                          <span className={styles.logCell} data-label="Region">
                            {scan.region}
                            <div className={styles.statMuted} style={{ fontSize: "0.72rem" }}>
                              {scan.scan_id}
                            </div>
                          </span>
                          <span className={styles.logCell} data-label="Findings">
                            {scan.findings_count}
                          </span>
                          <span className={styles.logCell} data-label="Status" title={scan.error ?? undefined}>
                            {scan.status}
                          </span>
                        </div>
                      ))}
                    </div>
                  </>
                ),
            },
            {
              id: "executions",
              label: `Remediation Audit${loadedExecutions ? ` (${executionLogs.length})` : ""}`,
              panel:
                loadingTab === "executions" ? (
                  <div className={styles.emptyState}>Loading remediation audit log…</div>
                ) : executionLogs.length === 0 ? (
                  <div className={styles.emptyState}>No remediation executions recorded yet.</div>
                ) : (
                  <>
                    <div className={styles.logsHeader}>
                      <span className={styles.logCol}>Timestamp</span>
                      <span className={styles.logCol}>Resource ID</span>
                      <span className={styles.logCol}>Action</span>
                      <span className={styles.logCol}>Status</span>
                    </div>
                    <div className={styles.logsContainer}>
                      {executionLogs.map((ex) => (
                        <div key={ex.id} className={styles.logRow}>
                          <span
                            className={styles.logCell}
                            data-label="Timestamp"
                            title={formatTimestamp(ex.timestamp)}
                          >
                            {formatRelativeTime(ex.timestamp) || formatTimestamp(ex.timestamp)}
                          </span>
                          <span className={styles.logCell} data-label="Resource ID">
                            {ex.resource_id}
                          </span>
                          <span className={styles.logCell} data-label="Action">
                            {ex.action_type}
                          </span>
                          <span
                            className={styles.logCell}
                            data-label="Status"
                            title={formatResultPreview(ex.result)}
                          >
                            {ex.status}
                          </span>
                        </div>
                      ))}
                    </div>
                  </>
                ),
            },
          ] satisfies AccessibleTabItem<LogTab>[]
        }
        activeTab={subTab}
        onChange={(nextTab) => {
          setTabError(null);
          setSubTab(nextTab);
        }}
        ariaLabel="Log categories"
        tabListClassName={styles.tabFiltersBar}
        tabClassName={styles.tabFilterBtn}
        activeTabClassName={styles.tabFilterBtnActive}
        afterTabList={
          tabError ? (
            <p role="alert" className={styles.awsError}>
              {tabError}
            </p>
          ) : null
        }
      />
    </div>
  );
}
