import { describe, expect, it } from "vitest";
import {
  buildSuppressionMap,
  computeSnoozeExpiryIso,
  getFindingSuppression,
  isSuppressionActive,
  suppressionKey,
} from "../suppressions";
import type { SuppressionRecord } from "../types";

describe("suppressions utilities", () => {
  const nowMs = Date.parse("2026-12-31T12:00:00Z");

  it("keys suppressions by both resource_id and resource_type", () => {
    const k1 = suppressionKey("i-123", "Idle EC2");
    const k2 = suppressionKey("i-123", "Scaling Candidate (EC2)");
    expect(k1).not.toBe(k2);
  });

  it("treats Dismissed as active and Snoozed as active only while expires_at is in the future", () => {
    const dismissed: SuppressionRecord = {
      resource_id: "i-1",
      resource_type: "Idle EC2",
      action: "Dismissed",
    };
    const activeSnooze: SuppressionRecord = {
      resource_id: "i-2",
      resource_type: "Idle EC2",
      action: "Snoozed",
      expires_at: "2027-01-07T12:00:00Z",
    };
    const expiredSnooze: SuppressionRecord = {
      resource_id: "i-3",
      resource_type: "Idle EC2",
      action: "Snoozed",
      expires_at: "2026-12-31T11:59:59Z",
    };
    const missingExpirySnooze: SuppressionRecord = {
      resource_id: "i-4",
      resource_type: "Idle EC2",
      action: "Snoozed",
      expires_at: null,
    };

    expect(isSuppressionActive(dismissed, nowMs)).toBe(true);
    expect(isSuppressionActive(activeSnooze, nowMs)).toBe(true);
    expect(isSuppressionActive(expiredSnooze, nowMs)).toBe(false);
    expect(isSuppressionActive(missingExpirySnooze, nowMs)).toBe(false);
  });

  it("builds a suppression map and matches findings independently by (resource_id, resource_type)", () => {
    const map = buildSuppressionMap(
      [
        {
          id: "log-1",
          resource_id: "i-123",
          resource_type: "Idle EC2",
          action: "Snoozed",
          reason: "Maintenance",
          expires_at: "2027-01-30T12:00:00Z",
        },
        {
          id: "log-2",
          resource_id: "i-old",
          resource_type: "Idle EC2",
          action: "Snoozed",
          expires_at: "2026-12-01T00:00:00Z",
        },
      ],
      nowMs,
    );

    expect(
      getFindingSuppression(map, { id: "i-123", type: "Idle EC2" }, nowMs)?.reason,
    ).toBe("Maintenance");
    expect(
      getFindingSuppression(map, { id: "i-123", type: "Scaling Candidate (EC2)" }, nowMs),
    ).toBeUndefined();
    expect(
      getFindingSuppression(map, { id: "i-old", type: "Idle EC2" }, nowMs),
    ).toBeUndefined();
  });

  it("computes future UTC ISO timestamps for 7, 30, and 90 day snoozes", () => {
    expect(computeSnoozeExpiryIso(7, nowMs)).toBe("2027-01-07T12:00:00.000Z");
    expect(computeSnoozeExpiryIso(30, nowMs)).toBe("2027-01-30T12:00:00.000Z");
    expect(computeSnoozeExpiryIso(90, nowMs)).toBe("2027-03-31T12:00:00.000Z");
  });
});
