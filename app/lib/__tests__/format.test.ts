import { afterEach, describe, expect, it, vi } from "vitest";
import {
  formatCurrency,
  formatRelativeTime,
  formatTimestamp,
  parseMetric,
  sumSavings,
} from "../format";

describe("parseMetric", () => {
  it("parses numbers, currency strings, percentages, and commas", () => {
    expect(parseMetric(42.5)).toBe(42.5);
    expect(parseMetric(Number.NaN)).toBe(0);
    expect(parseMetric("$1,234.50/mo")).toBe(1234.5);
    expect(parseMetric("3.2%")).toBe(3.2);
    expect(parseMetric("-12.30")).toBe(-12.3);
    expect(parseMetric("$-12.30")).toBe(-12.3);
    expect(parseMetric("no number here")).toBe(0);
    expect(parseMetric(null)).toBe(0);
  });
});

describe("formatCurrency", () => {
  it("formats small, medium, large, negative, and non-finite amounts without collapsing", () => {
    expect(formatCurrency(0)).toBe("$0.00");
    expect(formatCurrency(40)).toBe("$40.00");
    expect(formatCurrency(99.95)).toBe("$99.95");
    expect(formatCurrency(450)).toBe("$450");
    expect(formatCurrency(12_500)).toBe("$12.5K");
    expect(formatCurrency(2_340_000)).toBe("$2.3M");
    expect(formatCurrency(-45.5)).toBe("-$45.50");
    expect(formatCurrency(Number.POSITIVE_INFINITY)).toBe("$0.00");
  });
});

describe("formatTimestamp", () => {
  it("returns em dash for missing or invalid non-string input", () => {
    expect(formatTimestamp(null)).toBe("—");
    expect(formatTimestamp(undefined)).toBe("—");
    expect(formatTimestamp("")).toBe("—");
    expect(formatTimestamp(new Date("invalid"))).toBe("—");
  });

  it("returns raw string when unparseable and formats valid ISO timestamps", () => {
    expect(formatTimestamp("not-a-date")).toBe("not-a-date");
    const formatted = formatTimestamp("2026-01-15T12:30:00");
    expect(formatted).toContain("2026");
  });
});

describe("formatRelativeTime", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("formats recent and older UTC timestamps", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-06-01T12:00:00Z"));

    expect(formatRelativeTime(null)).toBe("");
    expect(formatRelativeTime("invalid")).toBe("");
    expect(formatRelativeTime("2026-06-01T11:59:30Z")).toBe("just now");
    expect(formatRelativeTime("2026-06-01T11:55:00")).toMatch(/5 minutes ago/i);
    expect(formatRelativeTime("2026-05-30T12:00:00Z")).toMatch(/2 days ago/i);
  });
});

describe("sumSavings", () => {
  it("sums formatted savings strings and rounds to 2 decimals", () => {
    expect(
      sumSavings([
        { save: "$120.10/mo" },
        { save: "$45.22/mo" },
        { save: "N/A" },
        { save: undefined },
      ]),
    ).toBe(165.32);
  });
});
