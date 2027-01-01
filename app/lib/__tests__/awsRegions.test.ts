import { describe, expect, it } from "vitest";
import {
  ALL_COMMERCIAL_AWS_REGIONS,
  ALL_REGIONS_OPTION,
  OPT_IN_COMMERCIAL_AWS_REGIONS,
  STANDARD_COMMERCIAL_AWS_REGIONS,
} from "@/app/lib/awsRegions";

describe("awsRegions catalog", () => {
  it("includes All Regions option with value 'all'", () => {
    expect(ALL_REGIONS_OPTION.value).toBe("all");
    expect(ALL_REGIONS_OPTION.label).toContain("All Regions");
  });

  it("includes all standard commercial AWS regions including previously missing regions", () => {
    const standardValues = STANDARD_COMMERCIAL_AWS_REGIONS.map((r) => r.value);
    const requiredStandardRegions = [
      "us-east-1",
      "us-east-2",
      "us-west-1",
      "us-west-2",
      "ca-central-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "eu-central-1",
      "eu-north-1",
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-southeast-1",
      "ap-southeast-2",
      "ap-south-1",
      "sa-east-1",
    ];

    for (const region of requiredStandardRegions) {
      expect(standardValues).toContain(region);
    }
    expect(new Set(standardValues).size).toBe(standardValues.length);
  });

  it("labels opt-in commercial regions clearly and keeps them separate from standard regions", () => {
    const standardSet = new Set(STANDARD_COMMERCIAL_AWS_REGIONS.map((r) => r.value));
    for (const optInRegion of OPT_IN_COMMERCIAL_AWS_REGIONS) {
      expect(optInRegion.optIn).toBe(true);
      expect(optInRegion.label).toContain("Opt-in");
      expect(standardSet.has(optInRegion.value)).toBe(false);
    }
  });

  it("combines standard and opt-in regions with unique region codes matching backend pattern", () => {
    const backendRegionPattern = /^[a-z]{2}(?:-[a-z]+)+-\d$/;
    const allValues = ALL_COMMERCIAL_AWS_REGIONS.map((r) => r.value);
    expect(new Set(allValues).size).toBe(allValues.length);
    for (const code of allValues) {
      expect(code).toMatch(backendRegionPattern);
    }
  });
});
