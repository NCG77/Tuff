import { describe, expect, it } from "vitest";
import {
  buildFindingsQueryString,
  cycleSortState,
  deriveFindingService,
  filterFindings,
  parseFindingsQueryParams,
  sortFindings,
} from "@/app/lib/findingsQueue";
import type { Finding } from "@/app/lib/types";

function makeFinding(overrides: Partial<Finding>): Finding {
  return {
    uid: "uid-1",
    id: "i-1",
    type: "Idle EC2",
    inst: "t3.medium",
    region: "us-east-1",
    cur: "$30.00/mo",
    save: "$30.00/mo",
    cpu: "1.2%",
    severity: "medium",
    ...overrides,
  };
}

describe("deriveFindingService", () => {
  it("maps common AWS finding types to normalized service names", () => {
    expect(deriveFindingService("Over-provisioned EC2")).toBe("EC2");
    expect(deriveFindingService("Unattached EBS Volume")).toBe("EBS");
    expect(deriveFindingService("Old EBS Snapshot")).toBe("EBS");
    expect(deriveFindingService("Idle RDS Instance")).toBe("RDS");
    expect(deriveFindingService("Public S3 Bucket")).toBe("S3");
    expect(deriveFindingService("Over-permissive IAM Role")).toBe("IAM");
    expect(deriveFindingService("Unused VPC")).toBe("VPC");
    expect(deriveFindingService("Idle NAT Gateway")).toBe("NAT");
  });
});

describe("filterFindings", () => {
  const findings: Finding[] = [
    makeFinding({
      uid: "u1",
      id: "i-001",
      inst: "c5.2xlarge",
      type: "Over-provisioned EC2",
      region: "us-east-1",
      severity: "high",
      explanation: "Average CPU is below 5% over 14 days",
    }),
    makeFinding({
      uid: "u2",
      id: "vol-002",
      inst: "gp3 200GB",
      type: "Unattached EBS Volume",
      region: "us-west-2",
      severity: "medium",
      explanation: "Detached volume incurring monthly storage charges",
    }),
    makeFinding({
      uid: "u3",
      id: "prod-public-bucket",
      inst: "S3 Bucket",
      type: "Public S3 Bucket",
      region: "global",
      severity: "critical",
      explanation: "Bucket allows anonymous read access",
    }),
  ];

  it("filters across id, inst, type, region, severity, and explanation", () => {
    const base = { tab: "all" as const, region: "all", severity: "all" as const, service: "all" };
    expect(filterFindings(findings, { ...base, search: "i-001" }).map((f) => f.uid)).toEqual(["u1"]);
    expect(filterFindings(findings, { ...base, search: "c5.2xlarge" }).map((f) => f.uid)).toEqual(["u1"]);
    expect(filterFindings(findings, { ...base, search: "ebs volume" }).map((f) => f.uid)).toEqual(["u2"]);
    expect(filterFindings(findings, { ...base, search: "us-west-2" }).map((f) => f.uid)).toEqual(["u2"]);
    expect(filterFindings(findings, { ...base, search: "critical" }).map((f) => f.uid)).toEqual(["u3"]);
    expect(filterFindings(findings, { ...base, search: "anonymous read" }).map((f) => f.uid)).toEqual(["u3"]);
  });

  it("combines tab, region, severity, service, and search filters", () => {
    const result = filterFindings(findings, {
      search: "cpu",
      tab: "cost",
      region: "us-east-1",
      severity: "high",
      service: "EC2",
    });
    expect(result.map((f) => f.uid)).toEqual(["u1"]);
  });
});

describe("sortFindings and cycleSortState", () => {
  const findings: Finding[] = [
    makeFinding({ uid: "a", id: "i-b", cur: "$100/mo", save: "$9/mo", cpu: "12.5%" }),
    makeFinding({ uid: "b", id: "i-a", cur: "$20/mo", save: "$120/mo", cpu: "2.1%" }),
    makeFinding({ uid: "c", id: "i-c", cur: "$1,200/mo", save: "$45.50/mo", cpu: "85%" }),
  ];

  it("sorts Cost, Savings, and CPU numerically rather than lexicographically", () => {
    expect(
      sortFindings(findings, { columnId: "savings", direction: "desc" }).map((f) => f.uid),
    ).toEqual(["b", "c", "a"]);

    expect(
      sortFindings(findings, { columnId: "cost", direction: "asc" }).map((f) => f.uid),
    ).toEqual(["b", "a", "c"]);

    expect(
      sortFindings(findings, { columnId: "cpu", direction: "desc" }).map((f) => f.uid),
    ).toEqual(["c", "a", "b"]);
  });

  it("cycles numeric columns desc -> asc -> null and text columns asc -> desc -> null", () => {
    const s1 = cycleSortState(null, "savings");
    expect(s1).toEqual({ columnId: "savings", direction: "desc" });
    const s2 = cycleSortState(s1, "savings");
    expect(s2).toEqual({ columnId: "savings", direction: "asc" });
    const s3 = cycleSortState(s2, "savings");
    expect(s3).toBeNull();

    const t1 = cycleSortState(null, "resource-id");
    expect(t1).toEqual({ columnId: "resource-id", direction: "asc" });
    const t2 = cycleSortState(t1, "resource-id");
    expect(t2).toEqual({ columnId: "resource-id", direction: "desc" });
    const t3 = cycleSortState(t2, "resource-id");
    expect(t3).toBeNull();
  });
});

describe("URL query param sync", () => {
  it("round-trips queue state while preserving unrelated query parameters", () => {
    const qs = buildFindingsQueryString("?utm_source=slack&old=1", {
      search: "c5.2xlarge",
      tab: "cost",
      region: "us-east-1",
      severity: "high",
      service: "EC2",
      sort: { columnId: "savings", direction: "desc" },
    });

    expect(qs).toContain("utm_source=slack");
    expect(qs).toContain("q=c5.2xlarge");
    expect(qs).toContain("tab=cost");
    expect(qs).toContain("region=us-east-1");
    expect(qs).toContain("severity=high");
    expect(qs).toContain("service=EC2");
    expect(qs).toContain("sort=savings");
    expect(qs).toContain("dir=desc");

    const parsed = parseFindingsQueryParams(qs);
    expect(parsed).toEqual({
      search: "c5.2xlarge",
      tab: "cost",
      region: "us-east-1",
      severity: "high",
      service: "EC2",
      sort: { columnId: "savings", direction: "desc" },
    });
  });

  it("ignores invalid severity, tab, and sort values gracefully", () => {
    const parsed = parseFindingsQueryParams("?tab=invalid&severity=extreme&sort=unknown&dir=sideways");
    expect(parsed).toEqual({
      search: "",
      tab: null,
      region: "all",
      severity: "all",
      service: "all",
      sort: null,
    });
  });
});
