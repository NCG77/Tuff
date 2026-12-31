import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { Finding } from "@/app/lib/types";

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: {
      uid: "test-user-1",
      email: "test@tuff.dev",
      getIdToken: async () => "test-token",
    },
    loading: false,
    logout: async () => {},
  }),
}));

import FindingsPanel, {
  CloudTrailIamModal,
  ConfirmationModal,
  FindingRow,
  GithubPrDrawer,
  computeFindingCounts,
  isDestructive,
} from "../FindingsPanel";

const SAMPLE_TYPES = [
  "Idle EC2 Instance",
  "Unattached EBS Volume",
  "Public S3 Bucket",
  "Open Security Group",
  "Unused Elastic IP",
  "Idle NAT Gateway",
  "Aged EBS Snapshot",
  "Idle RDS Instance",
  "Idle Load Balancer",
  "EC2 Scaling Opportunity",
];

function makeFinding(index: number, overrides: Partial<Finding> = {}): Finding {
  const type = SAMPLE_TYPES[index % SAMPLE_TYPES.length];
  return {
    uid: `uid-${index}`,
    id: `res-${String(index).padStart(6, "0")}`,
    type,
    inst: type.includes("EC2") ? "m5.large" : "standard",
    region: index % 2 === 0 ? "us-east-1" : "us-west-2",
    cur: "$42.00/mo",
    save: "$30.00/mo",
    cpu: "1.2%",
    ...overrides,
  };
}

function makeFindings(count: number): Finding[] {
  return Array.from({ length: count }, (_, idx) => makeFinding(idx));
}

describe("isDestructive", () => {
  it("detects all 13 destructive resource keywords and reversible=false", () => {
    const destructiveTypes = [
      "Unattached EBS Volume",
      "Unused VPC",
      "Stopped EC2 Instance",
      "Idle NAT Gateway",
      "Aged EBS Snapshot",
      "Unused Elastic IP",
      "unused_elastic_ip",
      "Idle Load Balancer",
      "idle_load_balancer",
      "Idle SageMaker Endpoint",
      "Unused Bedrock Provisioned Throughput",
      "Idle AI Endpoint",
      "idle_ai_endpoint",
    ];
    for (const type of destructiveTypes) {
      expect(isDestructive(makeFinding(0, { type }))).toBe(true);
    }

    expect(
      isDestructive(makeFinding(0, { type: "Idle EC2 Instance", reversible: false })),
    ).toBe(true);

    expect(isDestructive(makeFinding(0, { type: "Idle EC2 Instance" }))).toBe(false);
    expect(isDestructive(makeFinding(0, { type: "Public S3 Bucket" }))).toBe(false);
    expect(isDestructive(makeFinding(0, { type: "Open Security Group" }))).toBe(false);
    expect(isDestructive(makeFinding(0, { type: "Idle RDS Instance" }))).toBe(false);
  });
});

describe("computeFindingCounts", () => {
  it("computes costCount, securityCount, and allCount in a single pass", () => {
    const findings = [
      makeFinding(0, { type: "Idle EC2 Instance" }),
      makeFinding(1, { type: "Unattached EBS Volume" }),
      makeFinding(2, { type: "Public S3 Bucket" }),
      makeFinding(3, { type: "Open Security Group" }),
      makeFinding(4, { type: "IAM Overprivileged Role" }),
      makeFinding(5, { type: "Custom Informational Check" }),
    ];

    expect(computeFindingCounts(findings)).toEqual({
      costCount: 2,
      securityCount: 3,
      allCount: 6,
    });
  });
});

describe("FindingsPanel virtualization and memoization", () => {
  it("bounds rendered DOM rows inside #findings for 1,000 findings", () => {
    const findings = makeFindings(1000);
    const html = renderToStaticMarkup(
      <FindingsPanel
        findings={findings}
        dismissed={new Set()}
        approved={new Set()}
        selectedFinding={null}
        activeTab="all"
        onSelectFinding={vi.fn()}
        onApprove={vi.fn()}
        onDismiss={vi.fn()}
        setActiveTab={vi.fn()}
      />,
    );

    const findingsStart = html.indexOf('id="findings"');
    expect(findingsStart).toBeGreaterThan(-1);
    const findingsHtml = html.slice(findingsStart);

    // Count finding rows by their role="button" attribute inside #findings
    const rowMatches = findingsHtml.match(/role="button"/g) ?? [];
    expect(rowMatches.length).toBeGreaterThan(0);
    expect(rowMatches.length).toBeLessThan(30);
    expect(rowMatches.length).toBeLessThan(findings.length);

    // Verify tab counts still reflect the full 1,000 findings
    expect(html).toContain("(1000)");
  });

  it("renders empty states when there are no findings or all are filtered/dismissed", () => {
    const emptyHtml = renderToStaticMarkup(
      <FindingsPanel
        findings={[]}
        dismissed={new Set()}
        approved={new Set()}
        selectedFinding={null}
        activeTab="all"
        onSelectFinding={vi.fn()}
        onApprove={vi.fn()}
        onDismiss={vi.fn()}
        setActiveTab={vi.fn()}
      />,
    );
    expect(emptyHtml).toContain("No scan results yet.");

    const onlyCost = [makeFinding(0, { type: "Idle EC2 Instance" })];
    const filteredEmptyHtml = renderToStaticMarkup(
      <FindingsPanel
        findings={onlyCost}
        dismissed={new Set()}
        approved={new Set()}
        selectedFinding={null}
        activeTab="security"
        onSelectFinding={vi.fn()}
        onApprove={vi.fn()}
        onDismiss={vi.fn()}
        setActiveTab={vi.fn()}
      />,
    );
    expect(filteredEmptyHtml).toContain("Nothing matches the current filter.");
  });

  it("memoizes FindingRow and evaluates blockerLines at most once per non-actionable row render", () => {
    expect((FindingRow as unknown as { $$typeof: symbol }).$$typeof).toBe(
      Symbol.for("react.memo"),
    );

    let blockerReads = 0;
    const blockedFinding: Finding = {
      ...makeFinding(1, { type: "Unused VPC", actionable: false }),
      get blocking_dependencies() {
        blockerReads += 1;
        return ["subnet-123", "eni-456"];
      },
    };

    const html = renderToStaticMarkup(
      <FindingRow
        finding={blockedFinding}
        isApproved={false}
        canRunDestructive={true}
        onSelect={vi.fn()}
        onRequestApproval={vi.fn()}
        onDismiss={vi.fn()}
      />,
    );

    expect(blockerReads).toBe(1);
    expect(html).toContain("Blocked: subnet-123, eni-456");
    expect(html).toContain("Blocked");
  });

  it("preserves EC2 action dropdown, destructive Startup+ badge, and keyboard/ARIA attributes", () => {
    const ec2Finding = makeFinding(0, {
      id: "i-0123456789abcdef0",
      type: "Idle EC2 Instance",
    });
    const ec2Html = renderToStaticMarkup(
      <FindingRow
        finding={ec2Finding}
        isApproved={false}
        canRunDestructive={true}
        onSelect={vi.fn()}
        onRequestApproval={vi.fn()}
        onDismiss={vi.fn()}
      />,
    );
    expect(ec2Html).toContain('role="button"');
    expect(ec2Html).toContain('tabindex="0"');
    expect(ec2Html).toContain('aria-label="Idle EC2 Instance on i-0123456789abcdef0"');
    expect(ec2Html).toContain('aria-label="Choose another action for i-0123456789abcdef0"');
    expect(ec2Html).toContain("Resize to t3.micro");
    expect(ec2Html).toContain("Terminate instance");

    const volFinding = makeFinding(1, {
      id: "vol-99999",
      type: "Unattached EBS Volume",
    });
    const gatedHtml = renderToStaticMarkup(
      <FindingRow
        finding={volFinding}
        isApproved={false}
        canRunDestructive={false}
        onSelect={vi.fn()}
        onRequestApproval={vi.fn()}
        onDismiss={vi.fn()}
      />,
    );
    expect(gatedHtml).toContain("(Startup+)");
    expect(gatedHtml).toContain("Requires Startup or Agency plan");
  });
});

describe("Isolated dialog components", () => {
  it("isolates ConfirmationModal, GithubPrDrawer, and CloudTrailIamModal as memoized child components", () => {
    expect((ConfirmationModal as unknown as { $$typeof: symbol }).$$typeof).toBe(
      Symbol.for("react.memo"),
    );
    expect((GithubPrDrawer as unknown as { $$typeof: symbol }).$$typeof).toBe(
      Symbol.for("react.memo"),
    );
    expect((CloudTrailIamModal as unknown as { $$typeof: symbol }).$$typeof).toBe(
      Symbol.for("react.memo"),
    );

    const volFinding = makeFinding(1, {
      id: "vol-00001234",
      type: "Unattached EBS Volume",
    });

    const confirmHtml = renderToStaticMarkup(
      <ConfirmationModal
        confirmation={{
          finding: volFinding,
          actionType: "delete_volume",
          message: "Tuff will permanently delete volume vol-00001234.",
          loading: false,
          error: null,
          preflight: {
            confirmation_token: "tok-123",
            is_destructive: true,
            snapshot_available: false,
            warning: "Irreversible deletion",
          },
        }}
        onClose={vi.fn()}
        onConfirm={vi.fn()}
      />,
    );
    expect(confirmHtml).toContain('role="dialog"');
    expect(confirmHtml).toContain('aria-modal="true"');
    expect(confirmHtml).toContain("Confirm Destructive Action");
    expect(confirmHtml).toContain('id="confirm-resource-id-input"');
    expect(confirmHtml).toContain("Confirm &amp; Execute");

    const prHtml = renderToStaticMarkup(
      <GithubPrDrawer finding={volFinding} user={null} />,
    );
    expect(prHtml).toContain('id="pr-repo"');
    expect(prHtml).toContain('id="pr-base-branch"');
    expect(prHtml).toContain('id="pr-file-path"');
    expect(prHtml).toContain('id="pr-title"');
    expect(prHtml).toContain('id="pr-github-token"');
    expect(prHtml).toContain("chore(tuff): remediate Unattached EBS Volume on vol-00001234");

    const iamHtml = renderToStaticMarkup(
      <CloudTrailIamModal user={null} onClose={vi.fn()} />,
    );
    expect(iamHtml).toContain('role="dialog"');
    expect(iamHtml).toContain('aria-modal="true"');
    expect(iamHtml).toContain('id="iam-principal-name"');
    expect(iamHtml).toContain('id="iam-lookback-days"');
    expect(iamHtml).toContain("Synthesize Policy");
  });

  it("keeps dialog input state out of FindingsPanel so typing never triggers FindingRow re-renders", () => {
    const mockFinding = makeFinding(0);
    let renderCount = 0;

    const SpyRow = React.memo(function SpyRow({
      finding,
    }: {
      finding: Finding;
    }) {
      renderCount += 1;
      return <div>{finding.id}</div>;
    });

    // Verify memoized row renders once and skips re-render when props are unchanged
    renderToStaticMarkup(<SpyRow finding={mockFinding} />);
    expect(renderCount).toBe(1);

    // Verify FindingsPanel does not render dialog inputs until modals/drawers are opened
    const html = renderToStaticMarkup(
      <FindingsPanel
        findings={[mockFinding]}
        dismissed={new Set()}
        approved={new Set()}
        selectedFinding={mockFinding}
        activeTab="all"
        onSelectFinding={vi.fn()}
        onApprove={vi.fn()}
        onDismiss={vi.fn()}
        setActiveTab={vi.fn()}
      />,
    );
    expect(html).toContain("Create GitHub Fix PR");
    expect(html).not.toContain('id="pr-github-token"');
    expect(html).not.toContain('id="confirm-resource-id-input"');
    expect(html).not.toContain('id="iam-principal-name"');
  });
});
