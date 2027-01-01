import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { ActionRecord, SuppressionRecord } from "@/app/lib/types";
import { suppressionKey } from "@/app/lib/suppressions";

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: { uid: "test-user", email: "test@example.com" },
    getIdToken: vi.fn().mockResolvedValue("mock-token"),
  }),
}));

import LogsPanel, { neutralizeCsvCell } from "../LogsPanel";

describe("LogsPanel Action History restore controls", () => {
  it("renders Restore button only on currently suppressed rows while preserving Approved/Dismissed rendering", () => {
    const history: ActionRecord[] = [
      {
        id: "log-snooze-current",
        resourceId: "i-snoozed",
        action: "Snoozed",
        type: "Idle EC2",
        timestamp: "2026-12-31T10:00:00Z",
        reason: "Planned migration",
        expires_at: "2099-01-30T10:00:00Z",
      },
      {
        id: "log-dismiss-current",
        resourceId: "vol-dismissed",
        action: "Dismissed",
        type: "EBS Volume",
        timestamp: "2026-12-31T09:00:00Z",
      },
      {
        id: "log-dismiss-older",
        resourceId: "i-snoozed",
        action: "Dismissed",
        type: "Idle EC2",
        timestamp: "2026-12-30T09:00:00Z",
      },
      {
        id: "log-approved",
        resourceId: "i-approved",
        action: "Approved",
        type: "Idle EC2",
        timestamp: "2026-12-29T09:00:00Z",
      },
    ];

    const suppressions: Record<string, SuppressionRecord> = {
      [suppressionKey("i-snoozed", "Idle EC2")]: {
        id: "log-snooze-current",
        resource_id: "i-snoozed",
        resource_type: "Idle EC2",
        action: "Snoozed",
        reason: "Planned migration",
        expires_at: "2099-01-30T10:00:00Z",
      },
      [suppressionKey("vol-dismissed", "EBS Volume")]: {
        id: "log-dismiss-current",
        resource_id: "vol-dismissed",
        resource_type: "EBS Volume",
        action: "Dismissed",
      },
    };

    const html = renderToStaticMarkup(
      React.createElement(LogsPanel, {
        actionHistory: history,
        suppressions,
        onRestore: vi.fn(),
      }),
    );

    // Restore button appears once for i-snoozed (latest row only) and once for vol-dismissed
    const restoreMatches = html.match(/aria-label="Restore /g) ?? [];
    expect(restoreMatches).toHaveLength(2);
    expect(html).toContain('aria-label="Restore Idle EC2 on i-snoozed"');
    expect(html).toContain('aria-label="Restore EBS Volume on vol-dismissed"');
    expect(html).not.toContain('aria-label="Restore Idle EC2 on i-approved"');
    expect(html).toContain("Approved");
    expect(html).toContain("Dismissed");
    expect(html).toContain("Snoozed");
    expect(html).toContain("Planned migration");
  });

  it("keeps CSV formula neutralization intact", () => {
    expect(neutralizeCsvCell("=CMD()")).toBe("\"'=CMD()\"");
    expect(neutralizeCsvCell("Snoozed")).toBe("\"Snoozed\"");
  });
});
