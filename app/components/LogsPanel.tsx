import { useEffect, useId, useState } from "react";
import AccessibleTabs, { type AccessibleTabItem } from "@/app/components/AccessibleTabs";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import DataTable from "@/app/components/DataTable";
import { useAuth } from "@/app/context/AuthContext";
import { useLiveAnnouncer } from "@/app/context/LiveAnnouncerContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatRelativeTime, formatTimestamp } from "@/app/lib/format";
import { sanitizeLogErrorText } from "@/app/lib/support";
import type { ActionRecord, ExecutionLogItem, InfrastructureLogItem } from "@/app/lib/types";

interface LogsPanelProps {
  actionHistory: ActionRecord[];
  initialSubTab?: LogTab;
  initialScanLogs?: InfrastructureLogItem[];
  initialExecutionLogs?: ExecutionLogItem[];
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

export default function LogsPanel({
  actionHistory,
  initialSubTab = "actions",
  initialScanLogs = [],
  initialExecutionLogs = [],
}: LogsPanelProps) {
  const { user } = useAuth();
  const { announce } = useLiveAnnouncer();
  const detailIdPrefix = useId();
  const [subTab, setSubTab] = useState<LogTab>(initialSubTab);
  const [scanLogs, setScanLogs] = useState<InfrastructureLogItem[]>(initialScanLogs);
  const [executionLogs, setExecutionLogs] = useState<ExecutionLogItem[]>(initialExecutionLogs);
  const [loadingTab, setLoadingTab] = useState<LogTab | null>(null);
  const [loadedScans, setLoadedScans] = useState(false);
  const [loadedExecutions, setLoadedExecutions] = useState(false);
  const [tabError, setTabError] = useState<string | null>(null);
  const [retryNonce, setRetryNonce] = useState(0);
  const [expandedRows, setExpandedRows] = useState<Set<string>>(() => new Set());

  const toggleExpandedRow = (rowKey: string) => {
    setExpandedRows((prev) => {
      const next = new Set(prev);
      if (next.has(rowKey)) {
        next.delete(rowKey);
      } else {
        next.add(rowKey);
      }
      return next;
    });
  };

  const handleRetryTabLoad = () => {
    setTabError(null);
    if (subTab === "scans") {
      setLoadedScans(false);
    } else if (subTab === "executions") {
      setLoadedExecutions(false);
    }
    setRetryNonce((prev) => prev + 1);
  };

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
  }, [user, subTab, loadedScans, loadedExecutions, retryNonce, announce]);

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
          <h2>Audit Trail &amp; Scan History</h2>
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
              panel: (
                <DataTable
                  caption="Action history"
                  rows={actionHistory}
                  getRowKey={(record) => record.id}
                  stickyHeader
                  emptyState={
                    <div className={styles.emptyState}>
                      No actions recorded yet. Approve, snooze, or dismiss resources to see history.
                    </div>
                  }
                  classNames={{
                    region: `${styles.tableRegion} ${styles.logsContainer}`,
                    table: `${styles.dataTable} ${styles.logsTable}`,
                    thead: styles.tableHead,
                    th: styles.logCol,
                    row: styles.logRow,
                    cell: styles.logCell,
                  }}
                  columns={[
                    {
                      id: "timestamp",
                      header: "Timestamp",
                      cellTitle: (record) => formatTimestamp(record.timestamp),
                      renderCell: (record) =>
                        formatRelativeTime(record.timestamp) || formatTimestamp(record.timestamp),
                    },
                    {
                      id: "resource-id",
                      header: "Resource ID",
                      isRowHeader: true,
                      renderCell: (record) => (
                        <>
                          {record.resourceId}
                          {record.reason && (
                            <div className={styles.statMuted} style={{ fontSize: "0.75rem" }}>
                              {record.reason}
                              {record.expires_at ? ` · until ${formatTimestamp(record.expires_at)}` : ""}
                            </div>
                          )}
                        </>
                      ),
                    },
                    {
                      id: "type",
                      header: "Type",
                      renderCell: (record) => record.type,
                    },
                    {
                      id: "action",
                      header: "Action",
                      renderCell: (record) => (
                        <span className={styles[`status${record.action}`] ?? ""}>
                          {record.action}
                        </span>
                      ),
                    },
                  ]}
                />
              ),
            },
            {
              id: "scans",
              label: `Scan History${loadedScans ? ` (${scanLogs.length})` : ""}`,
              panel:
                loadingTab === "scans" ? (
                  <div className={styles.emptyState}>Loading scan history…</div>
                ) : (
                  <DataTable
                    caption="Scan history"
                    rows={scanLogs}
                    getRowKey={(scan) => scan.scan_id}
                    stickyHeader
                    emptyState={
                      <div className={styles.emptyState}>No infrastructure scans recorded yet.</div>
                    }
                    classNames={{
                      region: `${styles.tableRegion} ${styles.logsContainer}`,
                      table: `${styles.dataTable} ${styles.logsTable}`,
                      thead: styles.tableHead,
                      th: styles.logCol,
                      row: styles.logRow,
                      cell: styles.logCell,
                    }}
                    columns={[
                      {
                        id: "timestamp",
                        header: "Timestamp",
                        cellTitle: (scan) => formatTimestamp(scan.timestamp),
                        renderCell: (scan) =>
                          formatRelativeTime(scan.timestamp) || formatTimestamp(scan.timestamp),
                      },
                      {
                        id: "region",
                        header: "Region",
                        isRowHeader: true,
                        renderCell: (scan) => (
                          <>
                            {scan.region}
                            <div className={styles.statMuted} style={{ fontSize: "0.72rem" }}>
                              {scan.scan_id}
                            </div>
                          </>
                        ),
                      },
                      {
                        id: "findings",
                        header: "Findings",
                        renderCell: (scan) => scan.findings_count,
                      },
                      {
                        id: "status",
                        header: "Status",
                        renderCell: (scan) => {
                          const safeError = scan.error ? sanitizeLogErrorText(scan.error) : "";
                          if (!safeError) {
                            return <span>{scan.status}</span>;
                          }
                          const rowKey = `scan:${scan.scan_id}`;
                          const isExpanded = expandedRows.has(rowKey);
                          const detailId = `${detailIdPrefix}-scan-${scan.scan_id}`;
                          return (
                            <div className={styles.logStatusCell}>
                              <div className={styles.logStatusHeader}>
                                <span>{scan.status}</span>
                                <button
                                  type="button"
                                  className={styles.logDetailToggle}
                                  aria-expanded={isExpanded}
                                  aria-controls={detailId}
                                  aria-label={
                                    isExpanded
                                      ? `Hide error details for ${scan.region}`
                                      : `Show error details for ${scan.region}`
                                  }
                                  onClick={() => toggleExpandedRow(rowKey)}
                                >
                                  {isExpanded ? "Hide error" : "View error"}
                                </button>
                              </div>
                              {isExpanded && (
                                <div
                                  id={detailId}
                                  role="region"
                                  aria-label={`Error details for ${scan.region}`}
                                  className={styles.logErrorDetail}
                                >
                                  {safeError}
                                </div>
                              )}
                            </div>
                          );
                        },
                      },
                    ]}
                  />
                ),
            },
            {
              id: "executions",
              label: `Remediation Audit${loadedExecutions ? ` (${executionLogs.length})` : ""}`,
              panel:
                loadingTab === "executions" ? (
                  <div className={styles.emptyState}>Loading remediation audit log…</div>
                ) : (
                  <DataTable
                    caption="Remediation audit log"
                    rows={executionLogs}
                    getRowKey={(ex) => ex.id}
                    stickyHeader
                    emptyState={
                      <div className={styles.emptyState}>No remediation executions recorded yet.</div>
                    }
                    classNames={{
                      region: `${styles.tableRegion} ${styles.logsContainer}`,
                      table: `${styles.dataTable} ${styles.logsTable}`,
                      thead: styles.tableHead,
                      th: styles.logCol,
                      row: styles.logRow,
                      cell: styles.logCell,
                    }}
                    columns={[
                      {
                        id: "timestamp",
                        header: "Timestamp",
                        cellTitle: (ex) => formatTimestamp(ex.timestamp),
                        renderCell: (ex) =>
                          formatRelativeTime(ex.timestamp) || formatTimestamp(ex.timestamp),
                      },
                      {
                        id: "resource-id",
                        header: "Resource ID",
                        isRowHeader: true,
                        renderCell: (ex) => ex.resource_id,
                      },
                      {
                        id: "action",
                        header: "Action",
                        renderCell: (ex) => ex.action_type,
                      },
                      {
                        id: "status",
                        header: "Status",
                        renderCell: (ex) => {
                          const rawDetail = formatResultPreview(ex.result);
                          const safeDetail = rawDetail !== "—" ? sanitizeLogErrorText(rawDetail) : "";
                          if (!safeDetail) {
                            return <span>{ex.status}</span>;
                          }
                          const isFailure = /fail|error|denied|partial/i.test(ex.status);
                          const rowKey = `exec:${ex.id}`;
                          const isExpanded = expandedRows.has(rowKey);
                          const detailId = `${detailIdPrefix}-exec-${ex.id}`;
                          return (
                            <div className={styles.logStatusCell}>
                              <div className={styles.logStatusHeader}>
                                <span>{ex.status}</span>
                                <button
                                  type="button"
                                  className={styles.logDetailToggle}
                                  aria-expanded={isExpanded}
                                  aria-controls={detailId}
                                  aria-label={
                                    isExpanded
                                      ? `Hide ${isFailure ? "error" : "result"} details for ${ex.resource_id}`
                                      : `Show ${isFailure ? "error" : "result"} details for ${ex.resource_id}`
                                  }
                                  onClick={() => toggleExpandedRow(rowKey)}
                                >
                                  {isExpanded
                                    ? isFailure
                                      ? "Hide error"
                                      : "Hide details"
                                    : isFailure
                                      ? "View error"
                                      : "View details"}
                                </button>
                              </div>
                              {isExpanded && (
                                <div
                                  id={detailId}
                                  role="region"
                                  aria-label={`${isFailure ? "Error" : "Result"} details for ${ex.resource_id}`}
                                  className={styles.logErrorDetail}
                                >
                                  {safeDetail}
                                </div>
                              )}
                            </div>
                          );
                        },
                      },
                    ]}
                  />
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
            <div role="alert" className={`${styles.awsError} ${styles.inlineAlertRow}`}>
              <span>{tabError}</span>
              <button
                type="button"
                onClick={handleRetryTabLoad}
                disabled={loadingTab === subTab}
                className={styles.inlineRetryBtn}
              >
                {loadingTab === subTab ? "Retrying…" : "Retry"}
              </button>
            </div>
          ) : null
        }
      />
    </div>
  );
}
