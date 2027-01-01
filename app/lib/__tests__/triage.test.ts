import { describe, expect, it } from "vitest";
import {
  computeHandledTriageKeys,
  findMatchingFindingUids,
  hydrateTriageState,
  isActiveSnooze,
  triageKey,
} from "../triage";
import type { ActionRecord, Finding } from "../types";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    uid: "i-111:Idle EC2:us-east-1:0",
    id: "i-111",
    type: "Idle EC2",
    inst: "t3.medium",
    region: "us-east-1",
    cur: "$30.00/mo",
    save: "$30.00/mo",
    cpu: "1.0%",
    ...overrides,
  };
}

describe("triageKey", () => {
  it("normalizes whitespace and resource type casing while keeping resource id exact", () => {
    expect(triageKey("  i-AbC123 ", " Idle EC2 ")).toBe("i-AbC123::idle ec2");
    expect(triageKey("i-AbC123", "IDLE EC2")).toBe("i-AbC123::idle ec2");
    expect(triageKey("i-abc123", "Idle EC2")).not.toBe(triageKey("i-AbC123", "Idle EC2"));
  });
});

describe("isActiveSnooze", () => {
  const now = Date.parse("2026-06-15T12:00:00Z");

  it("returns true only for Snoozed records with a future expires_at", () => {
    expect(
      isActiveSnooze({ action: "Snoozed", expires_at: "2026-06-22T12:00:00Z" }, now),
    ).toBe(true);
    expect(
      isActiveSnooze({ action: "Snoozed", expires_at: "2026-06-15T12:00:00Z" }, now),
    ).toBe(false);
    expect(
      isActiveSnooze({ action: "Snoozed", expires_at: "2026-06-14T12:00:00Z" }, now),
    ).toBe(false);
    expect(isActiveSnooze({ action: "Snoozed", expires_at: null }, now)).toBe(false);
    expect(isActiveSnooze({ action: "Snoozed", expires_at: "not-a-date" }, now)).toBe(false);
    expect(
      isActiveSnooze({ action: "Dismissed", expires_at: "2026-06-22T12:00:00Z" }, now),
    ).toBe(false);
  });
});

describe("hydrateTriageState", () => {
  const now = Date.parse("2026-06-15T12:00:00Z");

  it("matches persisted dismissed, approved, and active snoozed logs even when uid indices shift", () => {
    const findings: Finding[] = [
      // Shifted positional indices compared to an earlier scan
      makeFinding({ uid: "i-dismissed:Idle EC2:us-east-1:5", id: "i-dismissed", type: "Idle EC2" }),
      makeFinding({ uid: "vol-approved:Unattached Volume:us-east-1:6", id: "vol-approved", type: "Unattached Volume" }),
      makeFinding({ uid: "s3-snoozed:S3 Public Bucket:us-east-1:7", id: "s3-snoozed", type: "S3 Public Bucket" }),
      makeFinding({ uid: "i-expired:Idle EC2:us-east-1:8", id: "i-expired", type: "Idle EC2" }),
      makeFinding({ uid: "i-open:Idle EC2:us-east-1:9", id: "i-open", type: "Idle EC2" }),
    ];

    const actionHistory: ActionRecord[] = [
      {
        id: "log-1",
        resourceId: "i-dismissed",
        action: "Dismissed",
        type: "Idle EC2",
        timestamp: "2026-06-14T10:00:00Z",
      },
      {
        id: "log-2",
        resourceId: "vol-approved",
        action: "Approved",
        type: "Unattached Volume",
        timestamp: "2026-06-14T09:00:00Z",
      },
      {
        id: "log-3",
        resourceId: "s3-snoozed",
        action: "Snoozed",
        type: "S3 Public Bucket",
        timestamp: "2026-06-14T08:00:00Z",
        expires_at: "2026-07-14T08:00:00Z",
      },
      {
        id: "log-4",
        resourceId: "i-expired",
        action: "Snoozed",
        type: "Idle EC2",
        timestamp: "2026-06-01T08:00:00Z",
        expires_at: "2026-06-10T08:00:00Z",
      },
    ];

    const hydrated = hydrateTriageState(findings, actionHistory, now);

    // Dismissed, Approved, and actively Snoozed are hidden from the active queue
    expect(hydrated.dismissed.has("i-dismissed:Idle EC2:us-east-1:5")).toBe(true);
    expect(hydrated.dismissed.has("vol-approved:Unattached Volume:us-east-1:6")).toBe(true);
    expect(hydrated.dismissed.has("s3-snoozed:S3 Public Bucket:us-east-1:7")).toBe(true);

    // Expired snooze and untouched finding remain active
    expect(hydrated.dismissed.has("i-expired:Idle EC2:us-east-1:8")).toBe(false);
    expect(hydrated.dismissed.has("i-open:Idle EC2:us-east-1:9")).toBe(false);

    // Approved set only tracks Approved findings
    expect(Array.from(hydrated.approved)).toEqual(["vol-approved:Unattached Volume:us-east-1:6"]);

    // Handled drift keys include active triage items but exclude expired snoozes
    expect(hydrated.handledDriftKeys.has(triageKey("i-dismissed", "Idle EC2"))).toBe(true);
    expect(hydrated.handledDriftKeys.has(triageKey("vol-approved", "Unattached Volume"))).toBe(true);
    expect(hydrated.handledDriftKeys.has(triageKey("s3-snoozed", "S3 Public Bucket"))).toBe(true);
    expect(hydrated.handledDriftKeys.has(triageKey("i-expired", "Idle EC2"))).toBe(false);
  });

  it("keeps distinct finding types on the same resource independent", () => {
    const findings: Finding[] = [
      makeFinding({ uid: "i-shared:Idle EC2:us-east-1:0", id: "i-shared", type: "Idle EC2" }),
      makeFinding({ uid: "i-shared:Scaling Candidate (EC2):us-east-1:1", id: "i-shared", type: "Scaling Candidate (EC2)" }),
    ];
    const actionHistory: ActionRecord[] = [
      {
        id: "log-1",
        resourceId: "i-shared",
        action: "Dismissed",
        type: "Idle EC2",
        timestamp: "2026-06-14T10:00:00Z",
      },
    ];

    const hydrated = hydrateTriageState(findings, actionHistory, now);
    expect(hydrated.dismissed.has("i-shared:Idle EC2:us-east-1:0")).toBe(true);
    expect(hydrated.dismissed.has("i-shared:Scaling Candidate (EC2):us-east-1:1")).toBe(false);
  });

  it("uses the latest action record when multiple logs exist for the same resource and type", () => {
    const findings: Finding[] = [
      makeFinding({ uid: "i-re-dismissed:Idle EC2:us-east-1:0", id: "i-re-dismissed", type: "Idle EC2" }),
    ];
    const actionHistory: ActionRecord[] = [
      // Older expired snooze listed first (unsorted)
      {
        id: "log-old",
        resourceId: "i-re-dismissed",
        action: "Snoozed",
        type: "Idle EC2",
        timestamp: "2026-06-01T00:00:00Z",
        expires_at: "2026-06-08T00:00:00Z",
      },
      // Newer dismissal
      {
        id: "log-new",
        resourceId: "i-re-dismissed",
        action: "Dismissed",
        type: "Idle EC2",
        timestamp: "2026-06-12T00:00:00Z",
      },
    ];

    const hydrated = hydrateTriageState(findings, actionHistory, now);
    expect(hydrated.dismissed.has("i-re-dismissed:Idle EC2:us-east-1:0")).toBe(true);
    expect(computeHandledTriageKeys(actionHistory, now).has(triageKey("i-re-dismissed", "Idle EC2"))).toBe(true);
  });
});

describe("findMatchingFindingUids", () => {
  it("returns all finding uids matching resource_id and resource_type", () => {
    const findings: Finding[] = [
      makeFinding({ uid: "s3-1:S3 Public Bucket:us-east-1:0", id: "s3-1", type: "S3 Public Bucket" }),
      makeFinding({ uid: "s3-1:S3 Public Bucket:us-west-2:1", id: "s3-1", type: "S3 Public Bucket", region: "us-west-2" }),
      makeFinding({ uid: "s3-2:S3 Public Bucket:us-east-1:2", id: "s3-2", type: "S3 Public Bucket" }),
    ];

    expect(findMatchingFindingUids(findings, "s3-1", "s3 public bucket")).toEqual([
      "s3-1:S3 Public Bucket:us-east-1:0",
      "s3-1:S3 Public Bucket:us-west-2:1",
    ]);
  });
});
