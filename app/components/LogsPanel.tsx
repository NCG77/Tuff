import { useEffect, useState } from "react";
import styles from "@/app/src/main_page/page.module.css";
import DataTable from "@/app/components/DataTable";
import { useAuth } from "@/app/context/AuthContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatRelativeTime, formatTimestamp } from "@/app/lib/format";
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
  const [subTab, setSubTab] = useState<LogTab>(initialSubTab);
  const [scanLogs, setScanLogs] = useState<InfrastructureLogItem[]>(initialScanLogs);
  const [executionLogs, setExecutionLogs] = useState<ExecutionLogItem[]>(initialExecutionLogs);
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
        } else {
          setExecutionLogs(list as ExecutionLogItem[]);
          setLoadedExecutions(true);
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
  }, [user, subTab, loadedScans, loadedExecutions]);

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

      <div className={styles.tabFiltersBar} role="tablist" aria-label="Log categories">
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "actions"}
          className={`${styles.tabFilterBtn} ${subTab === "actions" ? styles.tabFilterBtnActive : ""}`}
          onClick={() => {
            setTabError(null);
            setSubTab("actions");
          }}
        >
          Action History ({actionHistory.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "scans"}
          className={`${styles.tabFilterBtn} ${subTab === "scans" ? styles.tabFilterBtnActive : ""}`}
          onClick={() => {
            setTabError(null);
            setSubTab("scans");
          }}
        >
          Scan History{loadedScans ? ` (${scanLogs.length})` : ""}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subTab === "executions"}
          className={`${styles.tabFilterBtn} ${subTab === "executions" ? styles.tabFilterBtnActive : ""}`}
          onClick={() => {
            setTabError(null);
            setSubTab("executions");
          }}
        >
          Remediation Audit{loadedExecutions ? ` (${executionLogs.length})` : ""}
        </button>
      </div>

      {tabError && (
        <p role="alert" className={styles.awsError}>
          {tabError}
        </p>
      )}

      {subTab === "actions" && (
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
      )}

      {subTab === "scans" &&
        (loadingTab === "scans" ? (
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
        ))}

      {subTab === "executions" &&
        (loadingTab === "executions" ? (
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
        ))}
    </div>
  );
}
