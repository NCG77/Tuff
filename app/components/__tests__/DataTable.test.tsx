import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/link", () => ({
  default: ({
    href,
    children,
    ...rest
  }: {
    href: string;
    children: React.ReactNode;
    [key: string]: unknown;
  }) => React.createElement("a", { href, ...rest }, children),
}));

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: null,
    loading: false,
    signOut: vi.fn(),
  }),
}));

vi.mock("@/app/context/ThemeContext", () => ({
  useTheme: () => ({
    theme: "light",
    resolvedTheme: "light",
    setTheme: vi.fn(),
    toggleTheme: vi.fn(),
  }),
}));

import DataTable, { type DataTableColumn } from "@/app/components/DataTable";
import LandingPage from "@/app/src/landing_page/page";
import SecurityPage from "@/app/security/page";
import FindingsPanel from "@/app/components/FindingsPanel";
import AlertsPanel from "@/app/components/AlertsPanel";
import LogsPanel from "@/app/components/LogsPanel";
import type {
  ActionRecord,
  AlertConfig,
  ExecutionLogItem,
  Finding,
  InfrastructureLogItem,
  TriggeredAlert,
} from "@/app/lib/types";

function extractTables(html: string): string[] {
  return html.match(/<table\b[\s\S]*?<\/table>/g) ?? [];
}

function extractColHeaders(tableHtml: string): string[] {
  const matches = [...tableHtml.matchAll(/<th\b[^>]*scope="col"[^>]*>([\s\S]*?)<\/th>/g)];
  return matches.map((m) => m[1].replace(/<[^>]+>/g, "").trim());
}

function extractRowHeaders(tableHtml: string): string[] {
  const matches = [...tableHtml.matchAll(/<th\b[^>]*scope="row"[^>]*>([\s\S]*?)<\/th>/g)];
  return matches.map((m) => m[1].replace(/<[^>]+>/g, "").trim());
}

function extractCaption(tableHtml: string): string | null {
  const match = tableHtml.match(/<caption\b[^>]*>([\s\S]*?)<\/caption>/);
  return match ? match[1].replace(/<[^>]+>/g, "").trim() : null;
}

describe("DataTable component", () => {
  interface SampleRow {
    id: string;
    name: string;
    cost: string;
  }

  const columns: DataTableColumn<SampleRow>[] = [
    { id: "name", header: "Resource", isRowHeader: true, renderCell: (r) => r.name },
    { id: "cost", header: "Cost", align: "right", renderCell: (r) => r.cost },
  ];

  const rows: SampleRow[] = [
    { id: "1", name: "i-123", cost: "$42/mo" },
    { id: "2", name: "i-456", cost: "$99/mo" },
  ];

  it("renders native semantic table markup inside a focusable scroll region", () => {
    const html = renderToStaticMarkup(
      <DataTable
        caption="Sample findings"
        captionId="sample-caption"
        rows={rows}
        columns={columns}
        getRowKey={(r) => r.id}
        stickyHeader
      />,
    );

    expect(html).toContain('role="region"');
    expect(html).toContain('aria-labelledby="sample-caption"');
    expect(html).toContain('tabindex="0"');
    expect(html).toContain('<caption id="sample-caption"');
    expect(html).toContain("Sample findings");
    expect(html).toContain("<thead>");
    expect(html).toContain("<tbody>");
    expect(html).toContain('position:sticky');
    expect(html).not.toContain('role="presentation"');
    expect(html).not.toContain('role="none"');

    const tables = extractTables(html);
    expect(tables).toHaveLength(1);
    expect(extractColHeaders(tables[0])).toEqual(["Resource", "Cost"]);
    expect(extractRowHeaders(tables[0])).toEqual(["i-123", "i-456"]);
  });

  it("adds explicit ARIA table roles when responsiveMode is stacked", () => {
    const html = renderToStaticMarkup(
      <DataTable
        caption="Stacked table"
        rows={rows}
        columns={columns}
        getRowKey={(r) => r.id}
        responsiveMode="stacked"
      />,
    );

    expect(html).toContain('role="table"');
    expect(html).toContain('role="rowgroup"');
    expect(html).toContain('role="row"');
    expect(html).toContain('role="columnheader"');
    expect(html).toContain('role="rowheader"');
    expect(html).toContain('role="cell"');
  });

  it("renders emptyState when rows are empty", () => {
    const html = renderToStaticMarkup(
      <DataTable
        caption="Empty table"
        rows={[]}
        columns={columns}
        getRowKey={(r) => r.id}
        emptyState={<div className="empty">Nothing here</div>}
      />,
    );

    expect(html).toContain("Nothing here");
    expect(html).not.toContain("<table");
  });

  it("renders ARIA table roles with aria-rowcount and aria-rowindex in virtualized mode", () => {
    const html = renderToStaticMarkup(
      <DataTable
        caption="Virtualized findings"
        captionId="virt-caption"
        rows={rows}
        columns={columns}
        getRowKey={(r) => r.id}
        virtualized={{ estimateSize: 48, maxHeight: 300 }}
      />,
    );

    expect(html).toContain('role="table"');
    expect(html).toContain('aria-labelledby="virt-caption"');
    expect(html).toContain('aria-rowcount="3"');
    expect(html).toContain('aria-colcount="2"');
    expect(html).toContain('role="rowgroup"');
    expect(html).toContain('role="row" aria-rowindex="1"');
    expect(html).toContain('role="row" aria-rowindex="2"');
    expect(html).toContain('role="row" aria-rowindex="3"');
    expect(html).toContain('role="columnheader"');
    expect(html).toContain('role="rowheader"');
    expect(html).toContain('role="cell"');
  });

  it("renders native sort buttons and aria-sort on sortable columns in standard and virtualized modes", () => {
    const sortableColumns: DataTableColumn<SampleRow>[] = [
      { id: "name", header: "Resource", sortable: true, isRowHeader: true, renderCell: (r) => r.name },
      { id: "cost", header: "Cost", sortable: true, align: "right", renderCell: (r) => r.cost },
    ];
    const onSortChange = vi.fn();

    const html = renderToStaticMarkup(
      <DataTable
        caption="Sortable findings"
        rows={rows}
        columns={sortableColumns}
        getRowKey={(r) => r.id}
        sort={{ columnId: "cost", direction: "desc" }}
        onSortChange={onSortChange}
      />,
    );

    expect(html).toContain('aria-sort="none"');
    expect(html).toContain('aria-sort="descending"');
    expect(html).toMatch(/<th\b[^>]*aria-sort="descending"[^>]*>[\s\S]*?<button\b[^>]*type="button"[^>]*>/);

    const virtHtml = renderToStaticMarkup(
      <DataTable
        caption="Sortable virtualized findings"
        rows={rows}
        columns={sortableColumns}
        getRowKey={(r) => r.id}
        sort={{ columnId: "name", direction: "asc" }}
        onSortChange={onSortChange}
        virtualized={{ estimateSize: 48, maxHeight: 300 }}
      />,
    );

    expect(virtHtml).toContain('role="columnheader" aria-colindex="1" aria-sort="ascending"');
    expect(virtHtml).toContain('role="columnheader" aria-colindex="2" aria-sort="none"');
    expect(virtHtml).toContain('<button type="button"');
  });
});

describe("Migrated public page tables", () => {
  it("renders landing page findings queue and Local MCP vs Paid Cloud matrix as semantic tables", () => {
    const html = renderToStaticMarkup(<LandingPage />);
    const tables = extractTables(html);
    expect(tables).toHaveLength(2);

    // Table 1: Landing page findings queue
    expect(extractCaption(tables[0])).toBe("Example agent findings awaiting approval");
    expect(extractColHeaders(tables[0])).toEqual([
      "Resource",
      "Type",
      "Region",
      "Current",
      "Savings",
      "CPU avg",
      "Action",
    ]);
    expect(extractRowHeaders(tables[0])).toHaveLength(4);

    // Table 2: Local MCP vs Paid Cloud matrix
    expect(extractCaption(tables[1])).toBe("Free Local MCP vs Paid Cloud comparison");
    expect(extractColHeaders(tables[1])).toEqual(["Capability", "Local MCP", "Paid Cloud"]);
    expect(extractRowHeaders(tables[1]).length).toBeGreaterThanOrEqual(4);
  });

  it("renders security page Sub-Processors table with explicit headers and 14 row headers", () => {
    const html = renderToStaticMarkup(<SecurityPage />);
    const tables = extractTables(html);
    expect(tables).toHaveLength(1);

    expect(extractCaption(tables[0])).toBe(
      "Verified infrastructure, messaging, and billing sub-processors",
    );
    expect(extractColHeaders(tables[0])).toEqual(["Sub-Processor", "Role", "Data Isolation"]);
    expect(extractRowHeaders(tables[0])).toHaveLength(14);
  });
});

describe("Migrated dashboard tables", () => {
  it("renders FindingsPanel as a semantic table without nested buttons inside role=button rows", () => {
    const sampleFinding: Finding = {
      uid: "finding-1",
      id: "i-0a1b2c3d4e",
      type: "Over-provisioned EC2",
      inst: "c5.2xlarge",
      cpu: "3.2%",
      cur: "$248/mo",
      save: "$174/mo",
      region: "us-east-1",
      remediation_mode: "live",
    };

    const html = renderToStaticMarkup(
      <FindingsPanel
        findings={[sampleFinding]}
        activeTab="all"
        setActiveTab={vi.fn()}
        approved={new Set()}
        dismissed={new Set()}
        selectedFinding={null}
        onSelectFinding={vi.fn()}
        onApprove={vi.fn()}
        onDismiss={vi.fn()}
      />,
    );

    const tables = extractTables(html);
    expect(tables).toHaveLength(1);
    expect(extractCaption(tables[0])).toBe("Cloud findings queue");
    expect(extractColHeaders(tables[0])).toEqual([
      "",
      "Resource ID",
      "Type",
      "Region",
      "Cost",
      "Savings",
      "CPU",
      "Action",
    ]);
    expect(extractRowHeaders(tables[0])).toHaveLength(1);

    // Ensure rows do not have role="button" (no nested interactive controls)
    expect(tables[0]).not.toMatch(/<tr\b[^>]*role="button"/);
    // Ensure Resource ID row header contains a native button to open the detail drawer
    expect(tables[0]).toMatch(/<th\b[^>]*scope="row"[^>]*>[\s\S]*?<button\b[^>]*type="button"[^>]*>i-0a1b2c3d4e<\/button>/);
  });

  it("renders AlertsPanel Configured Alerts and Triggered Alerts as semantic tables", () => {
    const alertConfigs: AlertConfig[] = [
      {
        id: "cfg-1",
        resourceType: "Over-provisioned EC2",
        metric: "cpu",
        threshold: 10,
        thresholdType: "below",
      },
    ];
    const triggeredAlerts: TriggeredAlert[] = [
      {
        id: "trig-1",
        configId: "cfg-1",
        resourceId: "i-0a1b2c3d4e",
        resourceType: "Over-provisioned EC2",
        metric: "cpu",
        value: 3.2,
        threshold: 10,
        condition: "below",
        timestamp: "2026-01-01T12:00:00Z",
      },
    ];

    const html = renderToStaticMarkup(
      <AlertsPanel
        alertConfigs={alertConfigs}
        triggeredAlerts={triggeredAlerts}
        onAddAlert={vi.fn()}
        onRemoveAlert={vi.fn()}
      />,
    );

    const tables = extractTables(html);
    expect(tables).toHaveLength(2);

    // Table 5: Configured Alerts
    expect(extractCaption(tables[0])).toBe("Configured alerts");
    expect(extractColHeaders(tables[0])).toEqual([
      "Resource Type",
      "Metric",
      "Condition",
      "Threshold",
      "Action",
    ]);
    expect(extractRowHeaders(tables[0])).toEqual(["Over-provisioned EC2"]);

    // Table 6: Triggered Alerts
    expect(extractCaption(tables[1])).toBe("Triggered alerts");
    expect(extractColHeaders(tables[1])).toEqual([
      "Timestamp",
      "Resource ID",
      "Type",
      "Metric",
      "Value",
      "Threshold",
      "Condition",
    ]);
    expect(extractRowHeaders(tables[1])).toEqual(["i-0a1b2c3d4e"]);
  });

  it("renders LogsPanel Action History, Scan History, and Remediation Audit as semantic tables", () => {
    const actionHistory: ActionRecord[] = [
      {
        id: "act-1",
        resourceId: "i-0a1b2c3d4e",
        type: "Over-provisioned EC2",
        action: "Approved",
        timestamp: "2026-01-01T12:00:00Z",
      },
    ];
    const scanLogs: InfrastructureLogItem[] = [
      {
        scan_id: "scan-1",
        timestamp: "2026-01-01T12:00:00Z",
        region: "us-east-1",
        findings_count: 5,
        status: "completed",
      },
    ];
    const executionLogs: ExecutionLogItem[] = [
      {
        id: "exec-1",
        timestamp: "2026-01-01T12:00:00Z",
        resource_id: "i-0a1b2c3d4e",
        action_type: "scale_instance",
        status: "succeeded",
        result: { message: "Resized to t3.medium" },
      },
    ];

    // Table 7: Action History
    const actionsHtml = renderToStaticMarkup(
      <LogsPanel actionHistory={actionHistory} initialSubTab="actions" />,
    );
    const actionsTables = extractTables(actionsHtml);
    expect(actionsTables).toHaveLength(1);
    expect(extractCaption(actionsTables[0])).toBe("Action history");
    expect(extractColHeaders(actionsTables[0])).toEqual([
      "Timestamp",
      "Resource ID",
      "Type",
      "Action",
    ]);
    expect(extractRowHeaders(actionsTables[0])).toEqual(["i-0a1b2c3d4e"]);

    // Table 8: Scan History
    const scansHtml = renderToStaticMarkup(
      <LogsPanel actionHistory={[]} initialSubTab="scans" initialScanLogs={scanLogs} />,
    );
    const scansTables = extractTables(scansHtml);
    expect(scansTables).toHaveLength(1);
    expect(extractCaption(scansTables[0])).toBe("Scan history");
    expect(extractColHeaders(scansTables[0])).toEqual([
      "Timestamp",
      "Region",
      "Findings",
      "Status",
    ]);
    expect(extractRowHeaders(scansTables[0])[0]).toContain("us-east-1");

    // Table 9: Remediation Audit
    const execHtml = renderToStaticMarkup(
      <LogsPanel
        actionHistory={[]}
        initialSubTab="executions"
        initialExecutionLogs={executionLogs}
      />,
    );
    const execTables = extractTables(execHtml);
    expect(execTables).toHaveLength(1);
    expect(extractCaption(execTables[0])).toBe("Remediation audit log");
    expect(extractColHeaders(execTables[0])).toEqual([
      "Timestamp",
      "Resource ID",
      "Action",
      "Status",
    ]);
    expect(extractRowHeaders(execTables[0])).toEqual(["i-0a1b2c3d4e"]);
  });
});

describe("CSS table accessibility guardrails", () => {
  it("does not hide table headers with display: none in landing or dashboard stylesheets", () => {
    const landingCss = readFileSync(
      path.resolve(process.cwd(), "app/src/landing_page/index.css"),
      "utf8",
    );
    const dashboardCss = readFileSync(
      path.resolve(process.cwd(), "app/src/(auth)/main_page/page.module.css"),
      "utf8",
    );

    expect(landingCss).not.toMatch(/\.queue-cols\s*\{[^}]*display\s*:\s*none/i);
    expect(landingCss).not.toMatch(/thead\s*\{[^}]*display\s*:\s*none/i);
    expect(dashboardCss).not.toMatch(/\.queueCols\s*\{[^}]*display\s*:\s*none/i);
    expect(dashboardCss).not.toMatch(/\.alertConfigHeader\b[^}]*display\s*:\s*none/i);
    expect(dashboardCss).not.toMatch(/\.alertHistoryHeader\b[^}]*display\s*:\s*none/i);
    expect(dashboardCss).not.toMatch(/\.logsHeader\b[^}]*display\s*:\s*none/i);
    expect(dashboardCss).not.toMatch(/thead\s*\{[^}]*display\s*:\s*none/i);
  });
});
