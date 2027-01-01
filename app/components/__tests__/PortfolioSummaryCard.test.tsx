import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { PortfolioSummaryCard } from "@/app/components/AwsConnectForm";
import type { PortfolioSummary } from "@/app/lib/types";

describe("PortfolioSummaryCard", () => {
  it("renders aggregate totals and per-account rows matching GET /api/portfolio/summary", () => {
    const portfolio: PortfolioSummary = {
      status: "success",
      total_accounts: 2,
      total_findings: 7,
      total_monthly_cost: 420.5,
      total_monthly_savings: 185.0,
      critical_findings: 3,
      accounts: [
        {
          connection_id: 10,
          account_alias: "Client Alpha",
          role_arn: "arn:aws:iam::111111111111:role/TuffAuditRole",
          region: "us-east-1",
          is_default: true,
          latest_scan_id: "scan-alpha",
          latest_scan_at: "2026-12-30T14:00:00Z",
          latest_status: "completed",
          findings_count: 5,
          monthly_cost: 300.0,
          monthly_savings: 125.0,
          critical_count: 2,
        },
        {
          connection_id: 11,
          account_alias: "Client Beta",
          role_arn: "arn:aws:iam::222222222222:role/TuffAuditRole",
          region: "eu-west-1",
          is_default: false,
          latest_scan_id: "scan-beta",
          latest_scan_at: null,
          latest_status: null,
          findings_count: 2,
          monthly_cost: 120.5,
          monthly_savings: 60.0,
          critical_count: 1,
        },
      ],
    };

    const html = renderToStaticMarkup(
      React.createElement(PortfolioSummaryCard, {
        portfolio,
        loading: false,
        busyConnectionId: null,
        scanning: false,
        onSwitchAccount: vi.fn(),
      }),
    );

    expect(html).toContain("2 accounts");
    expect(html).toContain("Total Findings");
    expect(html).toContain(">7<");
    expect(html).toContain("Monthly Savings");
    expect(html).toContain("$185");
    expect(html).toContain("Critical Findings");
    expect(html).toContain(">3<");
    expect(html).toContain("Client Alpha");
    expect(html).toContain("Client Beta");
    expect(html).toContain("us-east-1");
    expect(html).toContain("eu-west-1");
    expect(html).toContain("Active");
    expect(html).toContain('aria-label="Switch to Client Beta"');
    expect(html).toContain("Never");
  });
});
