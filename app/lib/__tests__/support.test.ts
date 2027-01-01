import { describe, expect, it } from "vitest";
import { buildSupportHref, getSupportConfig, sanitizeLogErrorText } from "../support";

describe("support helpers", () => {
  it("falls back to safe default support email and status URL when env vars are unset", () => {
    const cfg = getSupportConfig({});
    expect(cfg.supportEmail).toBe("support@tuffcloud.dev");
    expect(cfg.supportPortalUrl).toBeNull();
    expect(cfg.statusUrl).toBe("https://status.tuffcloud.dev");
  });

  it("builds a mailto link with safe subject and reference digest by default", () => {
    const href = buildSupportHref(
      { subject: "Tuff Billing Support", reference: "BILL-123ABC" },
      {},
    );
    expect(href.startsWith("mailto:support@tuffcloud.dev?")).toBe(true);
    expect(href).toContain("subject=Tuff+Billing+Support");
    expect(href).toContain("BILL-123ABC");
  });

  it("uses configured support portal URL and rejects unsafe protocols", () => {
    const portalHref = buildSupportHref(
      { reference: "ERR-42" },
      { NEXT_PUBLIC_SUPPORT_URL: "https://support.example.com/tickets" },
    );
    expect(portalHref).toBe("https://support.example.com/tickets?ref=ERR-42");

    const unsafeCfg = getSupportConfig({
      NEXT_PUBLIC_SUPPORT_URL: "javascript:alert(1)",
      NEXT_PUBLIC_STATUS_URL: "javascript:alert(2)",
    });
    expect(unsafeCfg.supportPortalUrl).toBeNull();
    expect(unsafeCfg.statusUrl).toBe("https://status.tuffcloud.dev");
  });

  it("redacts AWS credentials, tokens, IAM ARNs, and Python tracebacks in log error text", () => {
    const leaked =
      "AccessDenied for arn:aws:iam::123456789012:role/Admin using AKIAIOSFODNN7EXAMPLE and ghp_1234567890abcdefghij123456";
    const sanitized = sanitizeLogErrorText(leaked);
    expect(sanitized).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(sanitized).not.toContain("123456789012");
    expect(sanitized).not.toContain("ghp_1234567890abcdefghij123456");
    expect(sanitized).toContain("[REDACTED_AWS_KEY]");
    expect(sanitized).toContain("[REDACTED_IAM_ARN]");
    expect(sanitized).toContain("[REDACTED_TOKEN]");

    const trace = 'Traceback (most recent call last):\n  File "/app/backend/app.py", line 42, in run\nRuntimeError: boom';
    const traceSanitized = sanitizeLogErrorText(trace);
    expect(traceSanitized).not.toContain("Traceback");
    expect(traceSanitized).not.toContain("/app/backend/app.py");
  });
});
