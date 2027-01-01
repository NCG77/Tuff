import { describe, expect, it } from "vitest";
import {
  buildDashboardUrlWithPlanIntent,
  buildSignupUrlWithPlanIntent,
  formatPlanIntentSummary,
  parsePlanIntent,
} from "../planIntent";

describe("planIntent helpers", () => {
  it("builds signup URLs with validated query parameters for paid tiers", () => {
    expect(
      buildSignupUrlWithPlanIntent({ tier: "startup", cycle: "yearly", currency: "INR" }),
    ).toBe("/src/signup_page?tier=startup&cycle=yearly&currency=INR");

    expect(
      buildSignupUrlWithPlanIntent({ tier: "indie", cycle: "monthly", currency: "USD" }),
    ).toBe("/src/signup_page?tier=indie&cycle=monthly&currency=USD");
  });

  it("omits query parameters for the free tier", () => {
    expect(
      buildSignupUrlWithPlanIntent({ tier: "free", cycle: "yearly", currency: "INR" }),
    ).toBe("/src/signup_page");
  });

  it("parses valid tier, cycle, and currency query parameters case-insensitively", () => {
    expect(parsePlanIntent("?tier=Startup&cycle=YEARLY&currency=inr")).toEqual({
      tier: "startup",
      cycle: "yearly",
      currency: "INR",
    });
  });

  it("rejects unknown tiers and falls back to safe defaults for unknown cycle/currency", () => {
    expect(parsePlanIntent("?tier=enterprise&cycle=yearly&currency=INR")).toBeNull();
    expect(parsePlanIntent("?tier=free&cycle=yearly&currency=INR")).toBeNull();
    expect(parsePlanIntent("?cycle=yearly&currency=INR")).toBeNull();

    expect(parsePlanIntent("?tier=agency&cycle=weekly&currency=EUR")).toEqual({
      tier: "agency",
      cycle: "monthly",
      currency: "USD",
    });
  });

  it("builds dashboard redirect URLs preserving plan intent", () => {
    expect(buildDashboardUrlWithPlanIntent(null)).toBe("/src/main_page");
    expect(
      buildDashboardUrlWithPlanIntent({ tier: "startup", cycle: "yearly", currency: "INR" }),
    ).toBe("/src/main_page?tier=startup&cycle=yearly&currency=INR");
  });

  it("formats a human-readable plan intent summary", () => {
    expect(
      formatPlanIntentSummary({ tier: "startup", cycle: "yearly", currency: "INR" }),
    ).toBe("Startup · Yearly · INR");
  });
});
