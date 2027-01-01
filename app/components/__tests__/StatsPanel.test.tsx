import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import StatsPanel from "@/app/components/StatsPanel";
import type { Finding } from "@/app/lib/types";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    uid: "i-1::Idle",
    id: "i-1",
    type: "Idle Instance (EC2)",
    service: "ec2",
    inst: "t3.medium",
    region: "us-east-1",
    cur: "$50.00/mo",
    save: "$50.00/mo",
    cpu: "1.0%",
    priority: "high",
    ...overrides,
  };
}

describe("StatsPanel scope indicators", () => {
  const findings: Finding[] = [
    makeFinding({ uid: "i-1::Idle", id: "i-1", save: "$50.00/mo", service: "ec2" }),
    makeFinding({
      uid: "db-1::Idle RDS",
      id: "db-1",
      type: "Idle RDS (RDS)",
      service: "rds",
      save: "$120.00/mo",
      priority: "medium",
    }),
  ];

  it("keeps full account totals visible and labels All Services scope when serviceFilter is active", () => {
    const html = renderToStaticMarkup(
      React.createElement(StatsPanel, {
        findings,
        dismissed: new Set<string>(),
        totalSavings: 170,
        approved: new Set<string>(["db-1::Idle RDS"]),
        alertConfigs: [],
        triggeredAlerts: [],
        onAlertTabClick: vi.fn(),
        serviceFilter: "ec2",
      }),
    );

    // Full account totals remain anchored (2 open findings, $170 savings, 1 approved)
    expect(html).toContain(">2<");
    expect(html).toContain("$170");
    expect(html).toContain("All Services");
    // Service-filtered context is explicitly shown in subtext
    expect(html).toContain("1 in EC2 Instances");
    expect(html).toContain("$50.00/mo in EC2 Instances");
  });

  it("does not show All Services scope badge when unfiltered", () => {
    const html = renderToStaticMarkup(
      React.createElement(StatsPanel, {
        findings,
        dismissed: new Set<string>(),
        totalSavings: 170,
        approved: new Set<string>(),
        alertConfigs: [],
        triggeredAlerts: [],
        onAlertTabClick: vi.fn(),
        serviceFilter: null,
      }),
    );

    expect(html).not.toContain("All Services");
    expect(html).toContain("$170");
  });
});
