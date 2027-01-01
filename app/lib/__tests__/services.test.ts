import { describe, expect, it } from "vitest";
import {
  getFindingServiceCategory,
  getServiceLabel,
  matchesServiceCategory,
  mergeSingleServiceFindings,
} from "@/app/lib/services";
import type { Finding } from "@/app/lib/types";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    uid: "i-1::Idle Instance",
    id: "i-1",
    type: "Idle Instance (EC2)",
    inst: "t3.medium",
    region: "us-east-1",
    cur: "$30/mo",
    save: "$30/mo",
    cpu: "1.2%",
    ...overrides,
  };
}

describe("service category mapping", () => {
  it("maps all 12 AWS services accurately and never confuses ebs_snapshot with ebs", () => {
    const cases: Array<[Partial<Finding>, string]> = [
      [{ type: "Idle Instance (EC2)" }, "ec2"],
      [{ type: "Unattached Volume (EBS_Volume)" }, "ebs"],
      [{ type: "gp2 to gp3 Upgrade (ebs_volume)" }, "ebs"],
      [{ type: "Aged Snapshot (ebs_snapshot)" }, "snapshots"],
      [{ type: "Public S3 Bucket (S3_Bucket)" }, "s3"],
      [{ type: "Unused VPC (VPC)" }, "vpc"],
      [{ type: "Idle RDS (RDS)" }, "rds"],
      [{ type: "Idle NAT Gateway (nat_gateway)" }, "nat"],
      [{ type: "Unattached Elastic IP (elastic_ip)" }, "eip"],
      [{ type: "Idle Load Balancer (load_balancer)" }, "elb"],
      [{ type: "Unbounded Log Retention (cloudwatch_log_group)" }, "logs"],
      [{ type: "Open SSH (security_group)" }, "sg"],
      [{ type: "Idle Endpoint (sagemaker_endpoint)" }, "ai"],
      [{ type: "Idle Model (bedrock_provisioned_model)" }, "ai"],
    ];

    for (const [finding, expected] of cases) {
      expect(getFindingServiceCategory(makeFinding(finding))).toBe(expected);
      expect(matchesServiceCategory(makeFinding(finding), expected)).toBe(true);
    }

    // Critical regression check: ebs_snapshot must NOT match ebs
    const snapshot = makeFinding({ type: "Aged Snapshot (ebs_snapshot)" });
    expect(matchesServiceCategory(snapshot, "ebs")).toBe(false);
    expect(matchesServiceCategory(snapshot, "snapshots")).toBe(true);
  });

  it("returns human-readable labels for canonical service keys", () => {
    expect(getServiceLabel("ec2")).toBe("EC2 Instances");
    expect(getServiceLabel("s3")).toBe("S3 Buckets");
    expect(getServiceLabel("snapshots")).toBe("Aged Snapshots");
  });
});

describe("mergeSingleServiceFindings", () => {
  const ec2Old = makeFinding({ uid: "i-old::Idle", id: "i-old", type: "Idle Instance (EC2)", service: "ec2" });
  const ec2New = makeFinding({ uid: "i-new::Idle", id: "i-new", type: "Idle Instance (EC2)", service: "ec2" });
  const rdsFinding = makeFinding({ uid: "db-1::Idle RDS", id: "db-1", type: "Idle RDS (RDS)", service: "rds" });
  const s3Finding = makeFinding({
    uid: "bucket-1::Public S3",
    id: "bucket-1",
    type: "Public S3 Bucket (S3_Bucket)",
    service: "s3",
    region: "global",
  });

  it("replaces only scanned service findings and preserves unscanned findings + approval/dismissal states", () => {
    const result = mergeSingleServiceFindings({
      existingFindings: [ec2Old, rdsFinding, s3Finding],
      incomingFindings: [ec2New],
      scannedService: "ec2",
      existingRegion: "us-east-1",
      scanRegion: "us-east-1",
      existingRoleArn: "arn:aws:iam::123456789012:role/Audit",
      scanRoleArn: "arn:aws:iam::123456789012:role/Audit",
      existingApproved: new Set([ec2Old.uid, rdsFinding.uid]),
      existingDismissed: new Set([s3Finding.uid]),
    });

    expect(result.merged).toBe(true);
    expect(result.preservedCount).toBe(2);
    expect(result.findings.map((f) => f.id)).toEqual(["db-1", "bucket-1", "i-new"]);
    expect(result.serviceFindings.map((f) => f.id)).toEqual(["i-new"]);
    // Approved state for unscanned RDS is preserved; replaced EC2 approval is cleared
    expect(result.approved.has(rdsFinding.uid)).toBe(true);
    expect(result.approved.has(ec2Old.uid)).toBe(false);
    // Dismissed state for unscanned S3 is preserved
    expect(result.dismissed.has(s3Finding.uid)).toBe(true);
  });

  it("clears stale findings for scanned service when zero findings are returned while preserving others", () => {
    const result = mergeSingleServiceFindings({
      existingFindings: [ec2Old, rdsFinding, s3Finding],
      incomingFindings: [],
      scannedService: "s3",
      existingRegion: "us-east-1",
      scanRegion: "us-east-1",
      existingRoleArn: "arn:aws:iam::123456789012:role/Audit",
      scanRoleArn: "arn:aws:iam::123456789012:role/Audit",
      existingApproved: new Set([rdsFinding.uid]),
      existingDismissed: new Set([ec2Old.uid, s3Finding.uid]),
    });

    expect(result.merged).toBe(true);
    expect(result.serviceFindings).toEqual([]);
    expect(result.preservedCount).toBe(2);
    expect(result.findings.map((f) => f.id)).toEqual(["i-old", "db-1"]);
    expect(result.approved.has(rdsFinding.uid)).toBe(true);
    expect(result.dismissed.has(ec2Old.uid)).toBe(true);
    expect(result.dismissed.has(s3Finding.uid)).toBe(false);
  });

  it("does not mix findings across incompatible regions or different AWS roles", () => {
    const regionMismatch = mergeSingleServiceFindings({
      existingFindings: [rdsFinding],
      incomingFindings: [makeFinding({ uid: "i-eu::Idle", id: "i-eu", region: "eu-west-1" })],
      scannedService: "ec2",
      existingRegion: "us-east-1",
      scanRegion: "eu-west-1",
      existingRoleArn: "arn:aws:iam::123456789012:role/Audit",
      scanRoleArn: "arn:aws:iam::123456789012:role/Audit",
      existingApproved: new Set([rdsFinding.uid]),
      existingDismissed: new Set(),
    });
    expect(regionMismatch.merged).toBe(false);
    expect(regionMismatch.findings.map((f) => f.id)).toEqual(["i-eu"]);
    expect(regionMismatch.approved.size).toBe(0);

    const roleMismatch = mergeSingleServiceFindings({
      existingFindings: [rdsFinding],
      incomingFindings: [ec2New],
      scannedService: "ec2",
      existingRegion: "us-east-1",
      scanRegion: "us-east-1",
      existingRoleArn: "arn:aws:iam::111111111111:role/RoleA",
      scanRoleArn: "arn:aws:iam::222222222222:role/RoleB",
      existingApproved: new Set([rdsFinding.uid]),
      existingDismissed: new Set(),
    });
    expect(roleMismatch.merged).toBe(false);
    expect(roleMismatch.findings.map((f) => f.id)).toEqual(["i-new"]);
    expect(roleMismatch.approved.size).toBe(0);
  });

  it("narrowing from all regions replaces only the scanned region for regional services", () => {
    const ec2Eu = makeFinding({
      uid: "i-eu::Idle",
      id: "i-eu",
      type: "Idle Instance (EC2)",
      service: "ec2",
      region: "eu-west-1",
    });

    const result = mergeSingleServiceFindings({
      existingFindings: [ec2Old, ec2Eu, rdsFinding],
      incomingFindings: [ec2New],
      scannedService: "ec2",
      existingRegion: "all",
      scanRegion: "us-east-1",
      existingRoleArn: "arn:aws:iam::123456789012:role/Audit",
      scanRoleArn: "arn:aws:iam::123456789012:role/Audit",
      existingApproved: new Set([ec2Eu.uid]),
      existingDismissed: new Set(),
    });

    expect(result.merged).toBe(true);
    expect(result.region).toBe("all");
    expect(result.findings.map((f) => f.id)).toEqual(["i-eu", "db-1", "i-new"]);
    expect(result.approved.has(ec2Eu.uid)).toBe(true);
  });
});
