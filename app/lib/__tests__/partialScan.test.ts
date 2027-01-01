import { describe, expect, it } from "vitest";
import {
  extractPartialScanWarning,
  mergeRetriedFindings,
  parseAnalyzeWarningFields,
} from "../partialScan";
import type { Finding } from "../types";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    uid: "uid-1",
    id: "i-1234567890abcdef0",
    type: "Idle EC2 (EC2)",
    inst: "t3.medium",
    region: "us-east-1",
    cur: "$30.00/mo",
    save: "$30.00/mo",
    cpu: "1.0%",
    ...overrides,
  };
}

describe("partialScan helpers", () => {
  it("extracts failed_regions, degraded_count, and deferred_count from raw analyze responses", () => {
    const parsed = parseAnalyzeWarningFields({
      failed_regions: ["eu-west-1", "ap-south-1", "eu-west-1", "  "],
      degraded_count: 2,
      deferred_count: 5,
    });
    expect(parsed).toEqual({
      failedRegions: ["eu-west-1", "ap-south-1"],
      degradedCount: 2,
      deferredCount: 5,
    });
  });

  it("returns null from extractPartialScanWarning when a scan has zero warnings", () => {
    expect(
      extractPartialScanWarning({
        failedRegions: [],
        degradedCount: 0,
        deferredCount: 0,
      }),
    ).toBeNull();
  });

  it("returns a persistent warning when any failed region, degraded count, or deferred count is present", () => {
    expect(
      extractPartialScanWarning({
        failedRegions: ["eu-west-1"],
        degradedCount: 0,
        deferredCount: 0,
        roleArn: "arn:aws:iam::123456789012:role/TuffReadOnlyAuditRole",
      }),
    ).toEqual({
      failedRegions: ["eu-west-1"],
      degradedCount: 0,
      deferredCount: 0,
      roleArn: "arn:aws:iam::123456789012:role/TuffReadOnlyAuditRole",
      useAi: undefined,
      services: undefined,
    });

    expect(
      extractPartialScanWarning({
        failedRegions: [],
        degradedCount: 3,
        deferredCount: 0,
      }),
    ).toMatchObject({ degradedCount: 3 });

    expect(
      extractPartialScanWarning({
        failedRegions: [],
        degradedCount: 0,
        deferredCount: 4,
      }),
    ).toMatchObject({ deferredCount: 4 });
  });

  it("merges retried region findings without duplicating findings from already-succeeded regions", () => {
    const existing = [
      makeFinding({ uid: "uid-us-1", id: "i-us-1", region: "us-east-1" }),
      makeFinding({ uid: "uid-global-1", id: "my-bucket", region: "global", type: "Public S3 (S3)" }),
    ];
    const incoming = [
      makeFinding({ uid: "uid-eu-1", id: "i-eu-1", region: "eu-west-1" }),
      // Even if a duplicate global or us-east-1 finding arrives, it must not duplicate.
      makeFinding({ uid: "uid-us-1", id: "i-us-1", region: "us-east-1" }),
    ];

    const merged = mergeRetriedFindings(existing, incoming, ["eu-west-1"], []);
    expect(merged.map((f) => `${f.uid}@${f.region}`)).toEqual([
      "uid-us-1@us-east-1",
      "uid-global-1@global",
      "uid-eu-1@eu-west-1",
    ]);
  });

  it("replaces stale findings only for retried regions that succeeded and keeps still-failed regions intact", () => {
    const existing = [
      makeFinding({ uid: "uid-us-1", id: "i-us-1", region: "us-east-1" }),
      makeFinding({ uid: "uid-eu-old", id: "i-eu-old", region: "eu-west-1" }),
      makeFinding({ uid: "uid-ap-old", id: "i-ap-old", region: "ap-south-1" }),
    ];
    const incoming = [
      makeFinding({ uid: "uid-eu-new", id: "i-eu-new", region: "eu-west-1" }),
    ];

    const merged = mergeRetriedFindings(
      existing,
      incoming,
      ["eu-west-1", "ap-south-1"],
      ["ap-south-1"],
    );
    expect(merged.map((f) => f.uid)).toEqual(["uid-us-1", "uid-ap-old", "uid-eu-new"]);
  });
});
