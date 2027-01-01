import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import HelpPanel from "../HelpPanel";
import LogsPanel from "../LogsPanel";
import GlobalError from "@/app/error";

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: {
      uid: "test-user",
      email: "test@example.com",
      getIdToken: vi.fn().mockResolvedValue("mock-token"),
    },
  }),
}));

describe("LogsPanel accessible error details", () => {
  it("renders a keyboard-accessible toggle button instead of hover-only error title on scan history rows", () => {
    const html = renderToStaticMarkup(
      React.createElement(LogsPanel, {
        actionHistory: [],
        initialSubTab: "scans",
        initialScanLogs: [
          {
            scan_id: "scan-partial-1",
            region: "all",
            findings_count: 3,
            status: "partial",
            timestamp: "2026-01-01T00:00:00Z",
            error: "Could not scan: eu-west-1, ap-south-1",
          },
        ],
      }),
    );

    expect(html).toContain("View error");
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain("aria-controls=");
    expect(html).not.toContain('title="Could not scan: eu-west-1, ap-south-1"');
  });

  it("renders a keyboard-accessible toggle button instead of hover-only error title on remediation audit rows", () => {
    const html = renderToStaticMarkup(
      React.createElement(LogsPanel, {
        actionHistory: [],
        initialSubTab: "executions",
        initialExecutionLogs: [
          {
            id: "exec-1",
            resource_id: "vol-0123456789abcdef0",
            action_type: "delete_volume",
            status: "failed",
            result: { message: "Volume is currently attached to an instance." },
            timestamp: "2026-01-01T00:00:00Z",
          },
        ],
      }),
    );

    expect(html).toContain("View error");
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain("aria-controls=");
    expect(html).not.toContain('title="Volume is currently attached to an instance."');
  });
});

describe("HelpPanel support and troubleshooting", () => {
  it("renders direct support link, service status link, and recovery steps for IAM, region scan, and billing errors", () => {
    const html = renderToStaticMarkup(
      React.createElement(HelpPanel, { onUpgradeClick: vi.fn() }),
    );

    expect(html).toContain("Support &amp; Troubleshooting");
    expect(html).toContain("mailto:support@tuffcloud.dev");
    expect(html).toContain("https://status.tuffcloud.dev");
    expect(html).toContain("Service Status");
    expect(html).toContain("IAM Permission Errors");
    expect(html).toContain("Region Scan Errors");
    expect(html).toContain("Billing &amp; Payment Errors");
  });
});

describe("app/error.tsx direct support link", () => {
  it("renders a direct Contact Support link alongside the error reference digest", () => {
    const err = Object.assign(new Error("Render boom"), { digest: "DIGEST-98765" });
    const html = renderToStaticMarkup(
      React.createElement(GlobalError, { error: err, reset: vi.fn() }),
    );

    expect(html).toContain("Reference: DIGEST-98765");
    expect(html).toContain("Contact Support");
    expect(html).toContain("mailto:support@tuffcloud.dev");
    expect(html).toContain("DIGEST-98765");
    expect(html).not.toContain("Render boom");
  });
});
