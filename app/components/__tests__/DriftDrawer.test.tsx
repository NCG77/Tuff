import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { sumSavings } from "@/app/lib/format";
import { computeHandledTriageKeys, findMatchingFindingUids, hydrateTriageState, triageKey } from "@/app/lib/triage";
import type { ActionRecord, Finding, ScanDriftSummary } from "@/app/lib/types";

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: {
      uid: "test-user",
      email: "test@example.com",
      getIdToken: vi.fn().mockResolvedValue("mock-token"),
    },
  }),
}));

import DriftDrawer from "../DriftDrawer";
import FindingsPanel from "../FindingsPanel";
import StatsPanel from "../StatsPanel";

function makeDriftSummary(): ScanDriftSummary {
  return {
    has_comparison: true,
    latest_scan_id: "scan-2",
    previous_scan_id: "scan-1",
    latest_timestamp: "2026-06-15T12:00:00Z",
    previous_timestamp: "2026-06-14T12:00:00Z",
    new_findings_count: 2,
    resolved_findings_count: 0,
    new_security_drift_count: 1,
    latest_monthly_waste: 150,
    previous_monthly_waste: 0,
    waste_delta: 150,
    new_findings: [
      { id: "bucket-public-1", type: "S3 Public Bucket", region: "us-east-1", severity: "high", save: 0 },
      { id: "i-new-idle", type: "Idle EC2", region: "us-east-1", severity: "medium", save: 150 },
    ],
    resolved_findings: [],
    new_security_drift: [
      { id: "bucket-public-1", type: "S3 Public Bucket", region: "us-east-1", severity: "high", save: 0 },
    ],
  };
}

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    uid: "i-new-idle:Idle EC2:us-east-1:0",
    id: "i-new-idle",
    type: "Idle EC2",
    inst: "t3.large",
    region: "us-east-1",
    cur: "$150.00/mo",
    save: "$150.00/mo",
    cpu: "0.8%",
    actionable: true,
    ...overrides,
  };
}

describe("DriftDrawer handled state persistence and drawer-to-panel sync", () => {
  it("preserves Recorded status across drawer unmount and remount via shared handledTriageKeys", () => {
    const now = Date.parse("2026-06-15T12:00:00Z");
    const actionHistory: ActionRecord[] = [
      {
        id: "log-snooze-1",
        resourceId: "bucket-public-1",
        action: "Snoozed",
        type: "S3 Public Bucket",
        timestamp: "2026-06-15T11:30:00Z",
        expires_at: "2026-07-15T11:30:00Z",
      },
    ];
    const handledTriageKeys = computeHandledTriageKeys(actionHistory, now);
    expect(handledTriageKeys.has(triageKey("bucket-public-1", "S3 Public Bucket"))).toBe(true);

    // First mount (open drawer)
    const firstRender = renderToStaticMarkup(
      React.createElement(DriftDrawer, {
        isOpen: true,
        onClose: vi.fn(),
        driftSummary: makeDriftSummary(),
        handledTriageKeys,
      }),
    );
    // bucket-public-1 appears in both Security Drift and All New Findings -> both show Recorded
    expect((firstRender.match(/Recorded/g) ?? []).length).toBe(2);
    // i-new-idle is still unhandled -> shows Snooze / Dismiss button
    expect((firstRender.match(/Snooze \/ Dismiss/g) ?? []).length).toBe(1);

    // Simulate closing (unmount) and reopening (fresh mount) with the same shared handledTriageKeys
    const reopenedRender = renderToStaticMarkup(
      React.createElement(DriftDrawer, {
        isOpen: true,
        onClose: vi.fn(),
        driftSummary: makeDriftSummary(),
        handledTriageKeys,
      }),
    );
    expect((reopenedRender.match(/Recorded/g) ?? []).length).toBe(2);
    expect((reopenedRender.match(/Snooze \/ Dismiss/g) ?? []).length).toBe(1);
  });

  it("syncs drift snooze into FindingsPanel and StatsPanel without page refresh", () => {
    const findings: Finding[] = [
      makeFinding({
        uid: "bucket-public-1:S3 Public Bucket:us-east-1:0",
        id: "bucket-public-1",
        type: "S3 Public Bucket",
        save: "$0.00/mo",
      }),
      makeFinding({
        uid: "i-new-idle:Idle EC2:us-east-1:1",
        id: "i-new-idle",
        type: "Idle EC2",
        save: "$150.00/mo",
      }),
    ];

    // Before triage: both findings visible and $150 savings in StatsPanel
    const initialDismissed = new Set<string>();
    const initialActive = findings.filter((f) => !initialDismissed.has(f.uid));
    const initialStatsHtml = renderToStaticMarkup(
      React.createElement(StatsPanel, {
        findings,
        dismissed: initialDismissed,
        totalSavings: sumSavings(initialActive),
        approved: new Set<string>(),
        alertConfigs: [],
        triggeredAlerts: [],
        onAlertTabClick: vi.fn(),
      }),
    );
    expect(initialStatsHtml).toContain("$150");

    // Simulate DriftDrawer snoozing i-new-idle -> MainPage matches UIDs and updates dismissed
    const matchedUids = findMatchingFindingUids(findings, "i-new-idle", "Idle EC2");
    expect(matchedUids).toEqual(["i-new-idle:Idle EC2:us-east-1:1"]);
    const nextDismissed = new Set<string>([...initialDismissed, ...matchedUids]);

    const updatedFindingsHtml = renderToStaticMarkup(
      React.createElement(FindingsPanel, {
        findings,
        dismissed: nextDismissed,
        approved: new Set<string>(),
        selectedFinding: null,
        activeTab: "all",
        onSelectFinding: vi.fn(),
        onApprove: vi.fn(),
        onDismiss: vi.fn(),
        setActiveTab: vi.fn(),
      }),
    );
    expect(updatedFindingsHtml).toContain("bucket-public-1");
    expect(updatedFindingsHtml).not.toContain("i-new-idle");

    const updatedActive = findings.filter((f) => !nextDismissed.has(f.uid));
    const updatedStatsHtml = renderToStaticMarkup(
      React.createElement(StatsPanel, {
        findings,
        dismissed: nextDismissed,
        totalSavings: sumSavings(updatedActive),
        approved: new Set<string>(),
        alertConfigs: [],
        triggeredAlerts: [],
        onAlertTabClick: vi.fn(),
      }),
    );
    expect(updatedStatsHtml).not.toContain("$150");

    // Simulate full page reload hydration with persisted Snoozed log (still active)
    const now = Date.parse("2026-06-15T12:00:00Z");
    const hydratedActive = hydrateTriageState(
      findings,
      [
        {
          id: "log-1",
          resourceId: "i-new-idle",
          action: "Snoozed",
          type: "Idle EC2",
          timestamp: "2026-06-15T11:55:00Z",
          expires_at: "2026-06-22T11:55:00Z",
        },
      ],
      now,
    );
    expect(hydratedActive.dismissed.has("i-new-idle:Idle EC2:us-east-1:1")).toBe(true);

    // After snooze expires, reload brings the finding back into the active queue
    const afterExpiry = Date.parse("2026-06-23T00:00:00Z");
    const hydratedExpired = hydrateTriageState(
      findings,
      [
        {
          id: "log-1",
          resourceId: "i-new-idle",
          action: "Snoozed",
          type: "Idle EC2",
          timestamp: "2026-06-15T11:55:00Z",
          expires_at: "2026-06-22T11:55:00Z",
        },
      ],
      afterExpiry,
    );
    expect(hydratedExpired.dismissed.has("i-new-idle:Idle EC2:us-east-1:1")).toBe(false);
  });
});
