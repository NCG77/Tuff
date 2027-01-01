import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: { uid: "test-user", email: "test@example.com", getIdToken: vi.fn().mockResolvedValue("tok") },
  }),
}));

vi.mock("@/app/context/LiveAnnouncerContext", () => ({
  useLiveAnnouncer: () => ({
    announce: vi.fn(),
  }),
}));

import AwsConnectForm from "../AwsConnectForm";
import ResourceScanner from "../ResourceScanner";

const REQUIRED_REGIONS = [
  "us-west-1",
  "eu-west-2",
  "ap-northeast-1",
  "ap-southeast-2",
  "ca-central-1",
  "sa-east-1",
];

describe("AwsConnectForm onboarding improvements", () => {
  it("renders TuffReadOnlyAuditRole placeholder, Verify & Save Role action, and all standard commercial AWS regions", () => {
    const html = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: vi.fn(),
      }),
    );

    expect(html).toContain('placeholder="arn:aws:iam::123456789012:role/TuffReadOnlyAuditRole"');
    expect(html).not.toContain("role/TuffAuditRole");
    expect(html).toContain("Verify &amp; Save Role");
    expect(html).toContain("Save Role &amp; Run Scan");
    expect(html).toContain("Standard Commercial Regions");
    expect(html).toContain("Opt-in Regions");
    for (const region of REQUIRED_REGIONS) {
      expect(html).toContain(`value="${region}"`);
    }
  });
});

describe("ResourceScanner region coverage", () => {
  it("lists All Regions plus all standard commercial AWS regions and opt-in regions", () => {
    const html = renderToStaticMarkup(
      React.createElement(ResourceScanner, {
        scanningResource: null,
        onScanResourceType: vi.fn(),
      }),
    );

    expect(html).toContain('value="all"');
    expect(html).toContain("Standard Commercial Regions");
    expect(html).toContain("Opt-in Regions");
    for (const region of REQUIRED_REGIONS) {
      expect(html).toContain(`value="${region}"`);
    }
  });
});
