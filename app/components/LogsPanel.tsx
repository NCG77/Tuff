import { useEffect, useMemo, useState } from "react";
import AccessibleTabs, { type AccessibleTabItem } from "@/app/components/AccessibleTabs";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import DataTable from "@/app/components/DataTable";
import { useAuth } from "@/app/context/AuthContext";
import { useLiveAnnouncer } from "@/app/context/LiveAnnouncerContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatRelativeTime, formatTimestamp } from "@/app/lib/format";
import { getFindingSuppression, suppressionKey } from "@/app/lib/suppressions";
import type {
  ActionRecord,
  ExecutionLogItem,
  InfrastructureLogItem,
  SuppressionRecord,
} from "@/app/lib/types";

interface LogsPanelProps {
  actionHistory: ActionRecord[];
  suppressions?: Record<string, SuppressionRecord>;
  onRestore?: (resourceId: string, resourceType: string) => void | Promise<void>;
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
  suppressions,
  onRestore,
  initialSubTab = "actions",
  initialScanLogs = [],
  initialExecutionLogs = [],
}: LogsPanelProps) {
  const { user } = useAuth();
  const { announce } = useLiveAnnouncer();
  const [subTab, setSubTab] = useState<LogTab>(initialSubTab);
  const [scanLogs, setScanLogs] = useState<InfrastructureLogItem[]>(initialScanLogs);
  const [executionLogs, setExecutionLogs] = useState<ExecutionLogItem[]>(initialExecutionLogs);
  const [loadingTab, setLoadingTab] = useState<LogTab | null>(null);
  const [loadedScans, setLoadedScans] = useState(false);
  const [loadedExecutions, setLoadedExecutions] = useState(false);
  const [tabError, setTabError] = useState<string | null>(null);
  const [restoringId, setRestoringId] = useState<string | null>(null);

  const restorableRowIds = useMemo(() => {
    const ids = new Set<string>();
    if (!suppressions) return ids;
    const seenKeys = new Set<string>();
    for (const record of actionHistory) {
      const key = suppressionKey(record.resourceId, record.type);
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      const active = getFindingSuppression(suppressions, {
        id: record.resourceId,
        type: record.type,
      });
      if (active && (record.action === "Dismissed" || record.action === "Snoozed")) {
        ids.add(record.id);
      }
    }
    return ids;
  }, [actionHistory, suppressions]);

  const handleRestoreRow = async (record: ActionRecord) => {
    if (!onRestore) return;
    setRestoringId(record.id);
    try {
      await onRestore(record.resourceId, record.type);
    } finally {
      setRestoringId(null);
    }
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
                          {(record.reason || record.expires_at) && (
                            <div className={styles.statMuted} style={{ fontSize: "0.75rem" }}>
                              {record.reason ?? ""}
                              {record.reason && record.expires_at ? " · " : ""}
                              {record.expires_at ? `until ${formatTimestamp(record.expires_at)}` : ""}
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
                        <div style={{ display: "inline-flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                          <span className={styles[`status${record.action}`] ?? ""}>
                            {record.action}
                          </span>
                          {onRestore && restorableRowIds.has(record.id) && (
                            <button
                              type="button"
                              className={styles.restoreBtn}
                              disabled={restoringId === record.id}
                              onClick={() => void handleRestoreRow(record)}
                              aria-label={`Restore ${record.type} on ${record.resourceId}`}
                            >
                              {restoringId === record.id ? "Restoring…" : "Restore"}
                            </button>
                          )}
                        </div>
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
                        cellTitle: (scan) => scan.error ?? undefined,
                        renderCell: (scan) => scan.status,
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
                        cellTitle: (ex) => formatResultPreview(ex.result),
                        renderCell: (ex) => ex.status,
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
            <p role="alert" className={styles.awsError}>
              {tabError}
            </p>
          ) : null
        }
      />
    </div>
  );
}
