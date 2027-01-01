import { describe, expect, it } from "vitest";
import {
  api,
  extractFeatureUpgradeContext,
  extractSafeErrorMessageFromBody,
  isTuffAccountLimitReached,
  isTuffCreditsExhausted,
  isTuffFeatureRequiresUpgrade,
  sanitizeErrorText,
} from "../config";

describe("api endpoints", () => {
  it("exposes Wave 2 launch endpoints", () => {
    expect(api.endpoints.subscriptionsUpgrade).toMatch(/\/api\/subscriptions\/upgrade$/);
    expect(api.endpoints.subscriptionsScheduledChange).toMatch(/\/api\/subscriptions\/scheduled-change$/);
    expect(api.endpoints.billingProfile).toMatch(/\/api\/billing\/profile$/);
    expect(api.endpoints.billingInvoices).toMatch(/\/api\/billing\/invoices$/);
    expect(api.endpoints.billingInvoicePdf("inv 1/2")).toMatch(/\/api\/billing\/invoices\/inv%201%2F2\/pdf$/);
    expect(api.endpoints.billingPaymentMethod).toMatch(/\/api\/billing\/payment-method$/);
    expect(api.endpoints.executeConfirm).toMatch(/\/api\/execute\/confirm$/);
    expect(api.endpoints.executeJob("job 1/2")).toMatch(/\/api\/execute\/jobs\/job%201%2F2$/);
    expect(api.endpoints.awsWebhookToken(42)).toMatch(/\/api\/aws\/connection\/42\/webhook-token$/);
    expect(api.endpoints.schedules).toMatch(/\/api\/schedules$/);
    expect(api.endpoints.scheduleById(7)).toMatch(/\/api\/schedules\/7$/);
    expect(api.endpoints.portfolioSummary).toMatch(/\/api\/portfolio\/summary$/);
    expect(api.endpoints.healthLive).toMatch(/\/api\/health\/live$/);
  });
});

describe("sanitizeErrorText", () => {
  const fallback = "Something went wrong.";

  it("returns fallback on empty or whitespace input", () => {
    expect(sanitizeErrorText("", fallback)).toBe(fallback);
    expect(sanitizeErrorText("   ", fallback)).toBe(fallback);
  });

  it("maps known AWS/auth errors to friendly copy", () => {
    expect(sanitizeErrorText("NoCredentialsError: unable to locate credentials", fallback)).toMatch(
      /not finished|isn't finished/i,
    );
    expect(sanitizeErrorText("ExpiredToken: token has expired", fallback)).toMatch(
      /invalid or expired/i,
    );
    expect(sanitizeErrorText("AccessDenied: user is not authorized to perform ec2:Describe", fallback)).toMatch(
      /permissions and External ID/i,
    );
    expect(sanitizeErrorText("OptInRequired for region me-central-1", fallback)).toMatch(
      /region isn't turned on/i,
    );
    expect(sanitizeErrorText("ReadTimeoutError waiting for endpoint", fallback)).toMatch(
      /couldn't reach AWS/i,
    );
    expect(sanitizeErrorText("Throttling: RequestLimitExceeded", fallback)).toMatch(
      /temporarily busy/i,
    );
    expect(sanitizeErrorText("Missing DATABASE_URL env var", fallback)).toMatch(
      /temporarily unavailable/i,
    );
  });

  it("redacts stack traces, SQL, HTML, ARNs, and secrets", () => {
    expect(sanitizeErrorText("Traceback (most recent call last): File app.py", fallback)).toBe(fallback);
    expect(sanitizeErrorText("sqlalchemy.exc.OperationalError: relation \"users\"", fallback)).toBe(fallback);
    expect(sanitizeErrorText("<!DOCTYPE html><html><body>502</body></html>", fallback)).toBe(fallback);
    expect(sanitizeErrorText("Bad key AKIAIOSFODNN7EXAMPLE in request", fallback)).toBe(fallback);
    expect(sanitizeErrorText("Token ghp_abcdefghijklmnopqrstuvwxyz123456 failed", fallback)).toBe(fallback);
    expect(sanitizeErrorText("postgres://user:pass@host/db", fallback)).toBe(fallback);
    expect(sanitizeErrorText("arn:aws:iam::123456789012:role/SecretRole denied", fallback)).toBe(fallback);
  });

  it("rejects raw JSON payloads and overly long strings", () => {
    expect(sanitizeErrorText('{"error":"internal"}', fallback)).toBe(fallback);
    expect(sanitizeErrorText('["a","b"]', fallback)).toBe(fallback);
    expect(sanitizeErrorText("x".repeat(261), fallback)).toBe(fallback);
  });

  it("preserves short plain-English error messages", () => {
    expect(sanitizeErrorText("Please enter a valid region.", fallback)).toBe(
      "Please enter a valid region.",
    );
  });
});

describe("extractSafeErrorMessageFromBody", () => {
  const fallback = "Request failed.";

  it("handles 401 and 429 specially", () => {
    expect(extractSafeErrorMessageFromBody(401, "", fallback)).toMatch(/session has expired/i);
    expect(extractSafeErrorMessageFromBody(429, "Please retry in 12s", fallback)).toMatch(
      /retry in 12s/i,
    );
    expect(extractSafeErrorMessageFromBody(429, "", fallback)).toMatch(/Too many requests/i);
  });

  it("extracts string, structured object, and FastAPI validation list details", () => {
    expect(
      extractSafeErrorMessageFromBody(400, JSON.stringify({ detail: "Invalid cadence." }), fallback),
    ).toBe("Invalid cadence.");

    expect(
      extractSafeErrorMessageFromBody(
        402,
        JSON.stringify({ detail: { code: "FEATURE_LOCKED", message: "Upgrade required." } }),
        fallback,
      ),
    ).toBe("Upgrade required.");

    expect(
      extractSafeErrorMessageFromBody(
        422,
        JSON.stringify({
          detail: [{ loc: ["body", "role_arn"], msg: "Value error, must be a valid IAM Role ARN" }],
        }),
        fallback,
      ),
    ).toBe("Role Arn: must be a valid IAM Role ARN");
  });

  it("never leaks raw 5xx non-JSON bodies or technical JSON details", () => {
    expect(extractSafeErrorMessageFromBody(502, "upstream gateway crash", fallback)).toBe(fallback);
    expect(
      extractSafeErrorMessageFromBody(
        500,
        JSON.stringify({ detail: "Traceback (most recent call last): psycopg error" }),
        fallback,
      ),
    ).toBe(fallback);
  });
});

describe("quota helpers", () => {
  it("distinguishes Tuff credits exhaustion from upstream provider 402s", () => {
    expect(isTuffCreditsExhausted(402, { code: "TUFF_CREDITS_EXHAUSTED", message: "Limit hit" })).toBe(true);
    expect(isTuffCreditsExhausted(402, { code: "UPSTREAM_BILLING", message: "Provider empty" })).toBe(false);
    expect(isTuffCreditsExhausted(400, { code: "TUFF_CREDITS_EXHAUSTED" })).toBe(false);
  });

  it("detects AWS account limit errors", () => {
    expect(isTuffAccountLimitReached(402, { code: "TUFF_ACCOUNT_LIMIT_REACHED" })).toBe(true);
    expect(isTuffAccountLimitReached(402, "TUFF_ACCOUNT_LIMIT_REACHED")).toBe(true);
    expect(isTuffAccountLimitReached(402, { code: "OTHER" })).toBe(false);
  });

  it("detects TUFF_FEATURE_REQUIRES_UPGRADE and extracts contextual upgrade metadata", () => {
    const payload = {
      code: "TUFF_FEATURE_REQUIRES_UPGRADE",
      feature: "github_pr",
      message: "Upgrade your plan to unlock this feature.",
    };
    expect(isTuffFeatureRequiresUpgrade(402, payload)).toBe(true);
    expect(isTuffFeatureRequiresUpgrade(403, payload)).toBe(false);
    expect(isTuffFeatureRequiresUpgrade(402, { code: "TUFF_CREDITS_EXHAUSTED" })).toBe(false);

    const ctx = extractFeatureUpgradeContext(402, payload);
    expect(ctx).toEqual({
      feature: "github_pr",
      featureLabel: "GitHub Fix-as-a-PR proposals",
      requiredTier: "startup",
      message: "GitHub Fix-as-a-PR proposals requires the Startup plan or higher.",
    });

    const whiteLabelCtx = extractFeatureUpgradeContext(402, {
      code: "TUFF_FEATURE_REQUIRES_UPGRADE",
      feature: "white_label_reports",
    });
    expect(whiteLabelCtx?.requiredTier).toBe("agency");
    expect(whiteLabelCtx?.featureLabel).toBe("White-label branded reports");
  });
});
