import { describe, expect, it } from "vitest";
import {
  DEMO_FINDINGS,
  DEMO_DRIFT_SUMMARY,
  getDemoAccountSnapshot,
} from "@/app/lib/demoData";
import { sumSavings } from "@/app/lib/format";

describe("demoData client-side demo dataset", () => {
  it("provides realistic cost and security findings with positive total savings", () => {
    expect(DEMO_FINDINGS.length).toBeGreaterThanOrEqual(5);
    const totalSavings = sumSavings([...DEMO_FINDINGS]);
    expect(totalSavings).toBeGreaterThan(0);

    const hasSecurity = DEMO_FINDINGS.some(
      (f) => f.type.toLowerCase().includes("s3") || f.type.toLowerCase().includes("security group"),
    );
    const hasCost = DEMO_FINDINGS.some(
      (f) => f.type.toLowerCase().includes("ec2") || f.type.toLowerCase().includes("rds"),
    );
    expect(hasSecurity).toBe(true);
    expect(hasCost).toBe(true);

    for (const finding of DEMO_FINDINGS) {
      expect(finding.uid).toMatch(/^demo:/);
      expect(finding.cli_command).toBeTruthy();
      expect(finding.terraform_diff).toBeTruthy();
      expect(finding.explanation).toBeTruthy();
    }
  });

  it("provides a valid drift summary with comparison enabled", () => {
    expect(DEMO_DRIFT_SUMMARY.has_comparison).toBe(true);
    expect(DEMO_DRIFT_SUMMARY.new_findings_count).toBeGreaterThan(0);
    expect(DEMO_DRIFT_SUMMARY.new_findings.length).toBe(DEMO_DRIFT_SUMMARY.new_findings_count);
    expect(DEMO_DRIFT_SUMMARY.resolved_findings.length).toBe(
      DEMO_DRIFT_SUMMARY.resolved_findings_count,
    );
  });

  it("returns isolated snapshot copies so mutations do not leak across sessions", () => {
    const snap1 = getDemoAccountSnapshot();
    const snap2 = getDemoAccountSnapshot();

    snap1.findings[0].region = "mutated-region";
    snap1.alertConfigs.pop();

    expect(snap2.findings[0].region).not.toBe("mutated-region");
    expect(snap2.alertConfigs.length).toBeGreaterThan(snap1.alertConfigs.length);
  });
});
