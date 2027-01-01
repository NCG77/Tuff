import { useCallback, useEffect, useState } from "react";
import AccessibleTabs, { type AccessibleTabItem } from "@/app/components/AccessibleTabs";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import DataTable from "@/app/components/DataTable";
import InlineErrorState from "@/app/components/InlineErrorState";
import { useAuth } from "@/app/context/AuthContext";
import { useLiveAnnouncer } from "@/app/context/LiveAnnouncerContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import type { LoaderResult } from "@/app/lib/bootstrapLoaders";
import { formatRelativeTime, formatTimestamp } from "@/app/lib/format";
import type { ActionRecord, ExecutionLogItem, InfrastructureLogItem } from "@/app/lib/types";

interface LogsPanelProps {
  actionHistory: ActionRecord[];
  initialSubTab?: LogTab;
  initialScanLogs?: InfrastructureLogItem[];
  initialExecutionLogs?: ExecutionLogItem[];
}

type LogTab = "actions" | "scans" | "executions";

export async function fetchLogTabData(
  tab: "scans" | "executions",
  token: string,
  signal?: AbortSignal,
): Promise<LoaderResult<InfrastructureLogItem[] | ExecutionLogItem[]>> {
  const url = tab === "scans" ? api.endpoints.infrastructureLogs : api.endpoints.executionLogs;
  const fallback =
    tab === "scans" ? "Could not load scan history." : "Could not load remediation audit log.";
  try {
    const res = await fetch(`${url}?limit=50`, {
      signal,
      headers: { Authorization: `Bearer ${token}` },
    });
    if (signal?.aborted) return { ok: false, aborted: true };
    if (!res.ok) {
      const error = await extractErrorMessage(res, fallback);
      if (signal?.aborted) return { ok: false, aborted: true };
      return { ok: false, aborted: false, error };
    }
    const data = await res.json();
    if (signal?.aborted) return { ok: false, aborted: true };
    const list = Array.isArray(data?.logs) ? data.logs : [];
    return {
      ok: true,
      data: list as InfrastructureLogItem[] | ExecutionLogItem[],
    };
  } catch (err) {
    if (signal?.aborted) return { ok: false, aborted: true };
    return {
      ok: false,
      aborted: false,
      error: err instanceof SyntaxError ? fallback : networkErrorMessage(),
    };
  }
}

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
  const [subTab, setSubTab] = useState<LogTab>(initialSubTab);
  const [scanLogs, setScanLogs] = useState<InfrastructureLogItem[]>(initialScanLogs);
  const [executionLogs, setExecutionLogs] = useState<ExecutionLogItem[]>(initialExecutionLogs);
  const [loadingTab, setLoadingTab] = useState<LogTab | null>(null);
  const [loadedScans, setLoadedScans] = useState(false);
  const [loadedExecutions, setLoadedExecutions] = useState(false);
  const [tabError, setTabError] = useState<string | null>(null);
  const [retryNonce, setRetryNonce] = useState(0);

  const handleRetryTab = useCallback(() => {
    if (subTab === "actions" || loadingTab === subTab) return;
    setRetryNonce((n) => n + 1);
  }, [subTab, loadingTab]);

  useEffect(() => {
    if (!user) return;
    if (subTab === "actions") return;
    if (subTab === "scans" && loadedScans) return;
    if (subTab === "executions" && loadedExecutions) return;

    const controller = new AbortController();
    const activeTab = subTab;
    const loadTabData = async () => {
      setLoadingTab(activeTab);
      announce(
        activeTab === "scans"
          ? "Loading scan history."
          : "Loading remediation audit log.",
      );
      try {
        const token = await user.getIdToken();
        if (controller.signal.aborted) return;
        const result = await fetchLogTabData(activeTab, token, controller.signal);
        if (controller.signal.aborted || (!result.ok && result.aborted)) return;
        if (!result.ok) {
          setTabError(result.error);
          return;
        }
        setTabError(null);
        const list = result.data;
        if (activeTab === "scans") {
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
        if (!controller.signal.aborted) setTabError(networkErrorMessage());
      } finally {
        if (!controller.signal.aborted) setLoadingTab(null);
      }
    };

    void loadTabData();
    return () => {
      controller.abort();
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
                tabError && subTab === "scans" ? (
                  <InlineErrorState
                    message={tabError}
                    onRetry={handleRetryTab}
                    retrying={loadingTab === "scans"}
                    buttonClassName={styles.secondaryActionBtn}
                  />
                ) : loadingTab === "scans" ? (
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
                tabError && subTab === "executions" ? (
                  <InlineErrorState
                    message={tabError}
                    onRetry={handleRetryTab}
                    retrying={loadingTab === "executions"}
                    buttonClassName={styles.secondaryActionBtn}
                  />
                ) : loadingTab === "executions" ? (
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
      />
    </div>
  );
}
