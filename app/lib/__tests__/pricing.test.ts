import { afterEach, describe, expect, it, vi } from "vitest";
import { PRICING_TIERS, detectDefaultCurrency } from "../pricing";

function mockTimeZone(timeZone: string) {
  vi.spyOn(Intl, "DateTimeFormat").mockImplementation(
    (() => ({
      resolvedOptions: () => ({ timeZone }),
    })) as unknown as typeof Intl.DateTimeFormat,
  );
}

describe("PRICING_TIERS", () => {
  it("defines the four canonical subscription tiers in order", () => {
    expect(PRICING_TIERS.map((tier) => tier.id)).toEqual([
      "free",
      "indie",
      "startup",
      "agency",
    ]);
  });

  it("marks only the indie tier as recommended", () => {
    const recommendedIds = PRICING_TIERS.filter((tier) => tier.recommended).map(
      (tier) => tier.id,
    );
    expect(recommendedIds).toEqual(["indie"]);
  });

  it("preserves exact USD and INR prices, default CTA labels, and non-empty unique features", () => {
    expect(
      PRICING_TIERS.map((tier) => ({
        id: tier.id,
        name: tier.name,
        prices: tier.prices,
        ctaLabel: tier.ctaLabel,
      })),
    ).toEqual([
      {
        id: "free",
        name: "Free / Local MCP",
        prices: {
          USD: { monthly: "$0", yearly: "$0" },
          INR: { monthly: "₹0", yearly: "₹0" },
        },
        ctaLabel: "Continue on Free",
      },
      {
        id: "indie",
        name: "Indie / Builder",
        prices: {
          USD: { monthly: "$19", yearly: "$190" },
          INR: { monthly: "₹999", yearly: "₹9,999" },
        },
        ctaLabel: "Choose Indie",
      },
      {
        id: "startup",
        name: "Startup / Team",
        prices: {
          USD: { monthly: "$49", yearly: "$490" },
          INR: { monthly: "₹2,999", yearly: "₹29,999" },
        },
        ctaLabel: "Choose Startup",
      },
      {
        id: "agency",
        name: "Agency / Consultant",
        prices: {
          USD: { monthly: "$129", yearly: "$1,290" },
          INR: { monthly: "₹7,999", yearly: "₹79,999" },
        },
        ctaLabel: "Choose Agency",
      },
    ]);

    for (const tier of PRICING_TIERS) {
      expect(tier.tagline.trim().length).toBeGreaterThan(0);
      expect(tier.features.length).toBeGreaterThan(0);
      expect(new Set(tier.features).size).toBe(tier.features.length);
    }
  });
});

describe("detectDefaultCurrency", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("returns INR for Asia/Kolkata timezone", () => {
    mockTimeZone("Asia/Kolkata");
    vi.stubGlobal("navigator", { language: "en-US" });
    expect(detectDefaultCurrency()).toBe("INR");
  });

  it("returns INR for legacy Asia/Calcutta timezone", () => {
    mockTimeZone("Asia/Calcutta");
    vi.stubGlobal("navigator", { language: "en-US" });
    expect(detectDefaultCurrency()).toBe("INR");
  });

  it("returns INR for en-IN locale even outside Indian timezones", () => {
    mockTimeZone("America/New_York");
    vi.stubGlobal("navigator", { language: "en-IN" });
    expect(detectDefaultCurrency()).toBe("INR");
  });

  it("falls back to USD for non-Indian timezones and locales", () => {
    mockTimeZone("America/New_York");
    vi.stubGlobal("navigator", { language: "en-US" });
    expect(detectDefaultCurrency()).toBe("USD");
  });

  it("falls back to USD when navigator is undefined", () => {
    mockTimeZone("Europe/London");
    vi.stubGlobal("navigator", undefined);
    expect(detectDefaultCurrency()).toBe("USD");
  });

  it("falls back to USD when Intl APIs throw", () => {
    vi.spyOn(Intl, "DateTimeFormat").mockImplementation(() => {
      throw new Error("Intl unavailable");
    });
    vi.stubGlobal("navigator", { language: "en-IN" });
    expect(detectDefaultCurrency()).toBe("USD");
  });
});
