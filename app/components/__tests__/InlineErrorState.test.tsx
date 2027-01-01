import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import InlineErrorState from "@/app/components/InlineErrorState";
import {
  fetchNotificationChannels,
  fetchScanSchedules,
} from "@/app/components/AlertsPanel";
import { fetchLogTabData } from "@/app/components/LogsPanel";
import { fetchBillingStatus } from "@/app/components/PricingModal";
import {
  fetchBootstrapAlerts,
  fetchBootstrapLogs,
} from "@/app/lib/bootstrapLoaders";
import { networkErrorMessage } from "@/app/lib/config";

describe("InlineErrorState", () => {
  it("renders with role=alert, message text, and an enabled Retry button", () => {
    const onRetry = vi.fn();
    const html = renderToStaticMarkup(
      <InlineErrorState
        message="Could not load notification channels."
        onRetry={onRetry}
      />,
    );

    expect(html).toContain('role="alert"');
    expect(html).toContain("Could not load notification channels.");
    expect(html).toContain("<button");
    expect(html).toContain('type="button"');
    expect(html).toContain(">Retry</button>");
    expect(html).not.toContain("disabled");
  });

  it("disables the Retry button and shows retrying copy while a retry is in flight", () => {
    const html = renderToStaticMarkup(
      <InlineErrorState
        message="Could not load scan history."
        onRetry={vi.fn()}
        retrying={true}
      />,
    );

    expect(html).toContain('role="alert"');
    expect(html).toContain("disabled");
    expect(html).toContain('aria-busy="true"');
    expect(html).toContain(">Retrying…</button>");
  });

  it("supports custom className and buttonClassName for CSS Modules and modal styles", () => {
    const onRetry = vi.fn();
    const element = InlineErrorState({
      message: "Could not load your billing status.",
      onRetry,
      className: "tuff-pricing-error tuff-pricing-billing-error",
      buttonClassName: "tuff-pill-btn tuff-pricing-retry-btn",
    });

    const html = renderToStaticMarkup(element);
    expect(html).toContain('class="tuff-pricing-error tuff-pricing-billing-error"');
    expect(html).toContain('class="tuff-pill-btn tuff-pricing-retry-btn"');

    // Verify the button onClick is wired directly to onRetry
    const children = React.Children.toArray(element.props.children);
    const button = children.find(
      (child): child is React.ReactElement<{ onClick?: () => void }> =>
        React.isValidElement(child) && child.type === "button",
    );
    expect(button).toBeDefined();
    button?.props.onClick?.();
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});

describe("AlertsPanel loaders (channels and schedules)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("surfaces sanitized error on HTTP 500 and recovers on retry for channels", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("Traceback (most recent call last): OperationalError", { status: 500 }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            channels: [
              { id: 1, channel_type: "slack", webhook_url_preview: "https://hooks.slack.com/...", enabled: true },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const first = await fetchNotificationChannels("tok-1");
    expect(first).toEqual({
      ok: false,
      aborted: false,
      error: "Could not load notification channels.",
    });

    const retry = await fetchNotificationChannels("tok-1");
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.data).toHaveLength(1);
      expect(retry.data[0]?.channel_type).toBe("slack");
    }
    expect(fetchSpy).toHaveBeenCalledTimes(2);
  });

  it("surfaces networkErrorMessage on network failure and handles abort for schedules", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            schedules: [{ id: 7, cadence: "daily", regions: ["us-east-1"], enabled: true }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const failed = await fetchScanSchedules("tok-2");
    expect(failed).toEqual({
      ok: false,
      aborted: false,
      error: networkErrorMessage(),
    });

    const retry = await fetchScanSchedules("tok-2");
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.data).toHaveLength(1);
      expect(retry.data[0]?.cadence).toBe("daily");
    }

    const controller = new AbortController();
    controller.abort();
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new DOMException("Aborted", "AbortError"));
    const aborted = await fetchScanSchedules("tok-2", controller.signal);
    expect(aborted).toEqual({ ok: false, aborted: true });
  });
});

describe("LogsPanel loader (scans and executions)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("surfaces HTTP 500 error for scans and succeeds on in-place retry", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify({ detail: "Service temporarily down" }), { status: 500 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            logs: [
              {
                scan_id: "scan-1",
                timestamp: "2026-01-01T00:00:00Z",
                region: "us-east-1",
                findings_count: 3,
                status: "completed",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const first = await fetchLogTabData("scans", "tok-3");
    expect(first).toEqual({
      ok: false,
      aborted: false,
      error: "Service temporarily down",
    });

    const retry = await fetchLogTabData("scans", "tok-3");
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.data).toHaveLength(1);
    }
  });

  it("surfaces networkErrorMessage on network rejection for executions and succeeds on retry", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockRejectedValueOnce(new TypeError("NetworkError"))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            logs: [
              {
                id: "exec-1",
                timestamp: "2026-01-01T00:00:00Z",
                resource_id: "i-123",
                action_type: "stop",
                status: "completed",
                result: "Stopped",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const first = await fetchLogTabData("executions", "tok-4");
    expect(first).toEqual({
      ok: false,
      aborted: false,
      error: networkErrorMessage(),
    });

    const retry = await fetchLogTabData("executions", "tok-4");
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.data).toHaveLength(1);
    }
  });
});

describe("PricingModal billing loader", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("returns plain-language copy without reopen-modal instructions on failure and clears on retry", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("", { status: 500 }))
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            status: "active",
            cancel_requested: false,
            has_access: true,
            tier: "indie",
            plan: "monthly",
            currency: "USD",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const httpFail = await fetchBillingStatus("tok-5");
    expect(httpFail).toEqual({
      ok: false,
      aborted: false,
      error: "Could not load your billing status.",
    });
    if (!httpFail.ok && !httpFail.aborted) {
      expect(httpFail.error.toLowerCase()).not.toContain("reopen");
    }

    const netFail = await fetchBillingStatus("tok-5");
    expect(netFail).toEqual({
      ok: false,
      aborted: false,
      error: networkErrorMessage(),
    });

    const retry = await fetchBillingStatus("tok-5");
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.data?.tier).toBe("indie");
      expect(retry.data?.status).toBe("active");
    }
  });
});

describe("main_page bootstrap loaders (alerts and logs)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("catches network rejections and malformed JSON for alerts bootstrap and succeeds on retry", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce(new Response("not-valid-json", { status: 200 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            alerts: {
              configs: [{ id: "a1", resource_type: "EC2", metric: "cpu", threshold: 10, threshold_type: "below" }],
              triggered: [],
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const netFail = await fetchBootstrapAlerts("tok-6");
    expect(netFail).toEqual({
      ok: false,
      aborted: false,
      error: networkErrorMessage(),
    });

    const parseFail = await fetchBootstrapAlerts("tok-6");
    expect(parseFail).toEqual({
      ok: false,
      aborted: false,
      error: "Could not load your alerts.",
    });

    const retry = await fetchBootstrapAlerts("tok-6");
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.data.alerts?.configs).toHaveLength(1);
    }
  });

  it("catches HTTP 500 and network rejections for logs bootstrap and succeeds on retry", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("", { status: 500 }))
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            logs: [{ id: "l1", resource_id: "vol-1", type: "EBS", action: "approved", timestamp: "2026-01-01T00:00:00Z" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const httpFail = await fetchBootstrapLogs("tok-7");
    expect(httpFail).toEqual({
      ok: false,
      aborted: false,
      error: "Could not load your action history.",
    });

    const netFail = await fetchBootstrapLogs("tok-7");
    expect(netFail).toEqual({
      ok: false,
      aborted: false,
      error: networkErrorMessage(),
    });

    const retry = await fetchBootstrapLogs("tok-7");
    expect(retry.ok).toBe(true);
    if (retry.ok) {
      expect(retry.data.logs).toHaveLength(1);
    }
  });
});
