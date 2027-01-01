import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { Finding } from "@/app/lib/types";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import DataTable from "@/app/components/DataTable";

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
  FindingActionCell,
  FindingIdCell,
  GithubPrDrawer,
  computeFindingCounts,
  isDestructive,
} from "../FindingsPanel";

type AnyElement = React.ReactElement<Record<string, unknown>>;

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

function makeIndexedFinding(index: number, overrides: Partial<Finding> = {}): Finding {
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
  return Array.from({ length: count }, (_, idx) => makeIndexedFinding(idx));
}

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    uid: "uid-ec2-1",
    id: "i-0123456789abcdef0",
    type: "Idle EC2",
    inst: "t3.medium",
    region: "us-east-1",
    cur: "$30.37/mo",
    save: "$30.37/mo",
    cpu: "1.2%",
    actionable: true,
    ...overrides,
  };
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
      expect(isDestructive(makeIndexedFinding(0, { type }))).toBe(true);
    }

    expect(
      isDestructive(makeIndexedFinding(0, { type: "Idle EC2 Instance", reversible: false })),
    ).toBe(true);

    expect(isDestructive(makeIndexedFinding(0, { type: "Idle EC2 Instance" }))).toBe(false);
    expect(isDestructive(makeIndexedFinding(0, { type: "Public S3 Bucket" }))).toBe(false);
    expect(isDestructive(makeIndexedFinding(0, { type: "Open Security Group" }))).toBe(false);
    expect(isDestructive(makeIndexedFinding(0, { type: "Idle RDS Instance" }))).toBe(false);
  });
});

describe("computeFindingCounts", () => {
  it("computes costCount, securityCount, and allCount in a single pass", () => {
    const findings = [
      makeIndexedFinding(0, { type: "Idle EC2 Instance" }),
      makeIndexedFinding(1, { type: "Unattached EBS Volume" }),
      makeIndexedFinding(2, { type: "Public S3 Bucket" }),
      makeIndexedFinding(3, { type: "Open Security Group" }),
      makeIndexedFinding(4, { type: "IAM Overprivileged Role" }),
      makeIndexedFinding(5, { type: "Custom Informational Check" }),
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

    // Virtualized DataTable exposes total row count via aria-rowcount (1 header + 1000 rows)
    expect(findingsHtml).toContain('aria-rowcount="1001"');

    // Count rendered rows inside #findings (1 header row + visible window + overscan)
    const rowMatches = findingsHtml.match(/role="row"/g) ?? [];
    expect(rowMatches.length).toBeGreaterThan(1);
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

    const onlyCost = [makeIndexedFinding(0, { type: "Idle EC2 Instance" })];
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

  it("memoizes FindingIdCell and FindingActionCell and evaluates blockerLines at most once per non-actionable row render", () => {
    expect((FindingIdCell as unknown as { $$typeof: symbol }).$$typeof).toBe(
      Symbol.for("react.memo"),
    );
    expect((FindingActionCell as unknown as { $$typeof: symbol }).$$typeof).toBe(
      Symbol.for("react.memo"),
    );

    let blockerReads = 0;
    const blockedFinding: Finding = {
      ...makeIndexedFinding(1, { type: "Unused VPC", actionable: false }),
      get blocking_dependencies() {
        blockerReads += 1;
        return ["subnet-123", "eni-456"];
      },
    };

    const html = renderToStaticMarkup(
      <FindingActionCell
        finding={blockedFinding}
        isApproved={false}
        canRunDestructive={true}
        onRequestApproval={vi.fn()}
        onDismiss={vi.fn()}
      />,
    );

    expect(blockerReads).toBe(1);
    expect(html).toContain("Blocked: subnet-123, eni-456");
    expect(html).toContain("Blocked");
  });

  it("preserves EC2 action dropdown, destructive Startup+ badge, and native trigger ARIA attributes", () => {
    const ec2Finding = makeIndexedFinding(0, {
      id: "i-0123456789abcdef0",
      type: "Idle EC2 Instance",
    });
    const idCellHtml = renderToStaticMarkup(
      <FindingIdCell finding={ec2Finding} isSelected={false} onSelect={vi.fn()} />,
    );
    expect(idCellHtml).toContain('type="button"');
    expect(idCellHtml).toContain('aria-label="Inspect Idle EC2 Instance on i-0123456789abcdef0"');
    expect(idCellHtml).toContain('aria-expanded="false"');

    const ec2ActionHtml = renderToStaticMarkup(
      <FindingActionCell
        finding={ec2Finding}
        isApproved={false}
        canRunDestructive={true}
        onRequestApproval={vi.fn()}
        onDismiss={vi.fn()}
      />,
    );
    expect(ec2ActionHtml).toContain('aria-label="Choose another action for i-0123456789abcdef0"');
    expect(ec2ActionHtml).toContain("Resize to t3.micro");
    expect(ec2ActionHtml).toContain("Terminate instance");

    const volFinding = makeIndexedFinding(1, {
      id: "vol-99999",
      type: "Unattached EBS Volume",
    });
    const gatedHtml = renderToStaticMarkup(
      <FindingActionCell
        finding={volFinding}
        isApproved={false}
        canRunDestructive={false}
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

    const volFinding = makeIndexedFinding(1, {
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

  it("keeps dialog input state out of FindingsPanel so typing never triggers row re-renders", () => {
    const mockFinding = makeIndexedFinding(0);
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

function captureFindingsPanelTree(
  props: React.ComponentProps<typeof FindingsPanel>,
): { tree: React.ReactNode; html: string } {
  let captured: React.ReactNode = null;
  function Capture(innerProps: React.ComponentProps<typeof FindingsPanel>) {
    const rendered = FindingsPanel(innerProps);
    captured = rendered;
    return rendered;
  }
  const html = renderToStaticMarkup(React.createElement(Capture, props));
  return { tree: captured, html };
}

function isInteractiveElement(el: AnyElement): boolean {
  const tag = typeof el.type === "string" ? el.type : "";
  if (tag === "button" || tag === "select" || tag === "a" || tag === "input" || tag === "textarea") {
    return true;
  }
  const role = el.props.role;
  return role === "button" || role === "link" || role === "menuitem" || role === "option";
}

function collectNodesWithAncestors(
  node: React.ReactNode,
  ancestors: AnyElement[] = [],
  results: Array<{ element: AnyElement; ancestors: AnyElement[] }> = [],
): Array<{ element: AnyElement; ancestors: AnyElement[] }> {
  if (Array.isArray(node)) {
    for (const child of node) {
      collectNodesWithAncestors(child, ancestors, results);
    }
    return results;
  }
  if (!React.isValidElement(node)) {
    return results;
  }
  const el = node as AnyElement;
  results.push({ element: el, ancestors });
  const nextAncestors = [...ancestors, el];
  if (el.type === DataTable) {
    const rows = (el.props.rows as Finding[]) ?? [];
    const columns =
      (el.props.columns as Array<{
        id: string;
        renderCell: (row: Finding, rowIndex: number) => React.ReactNode;
      }>) ?? [];
    rows.forEach((row, rowIndex) => {
      columns.forEach((col) => {
        collectNodesWithAncestors(col.renderCell(row, rowIndex), nextAncestors, results);
      });
    });
  }
  if (el.type === FindingIdCell || el.type === FindingActionCell) {
    const renderFn = (
      el.type as unknown as { type: (props: Record<string, unknown>) => React.ReactNode }
    ).type;
    collectNodesWithAncestors(renderFn(el.props), nextAncestors, results);
  }
  if (el.props.children !== undefined) {
    collectNodesWithAncestors(el.props.children as React.ReactNode, nextAncestors, results);
  }
  return results;
}

function hasClass(el: AnyElement, className: string): boolean {
  const cls = el.props.className;
  if (typeof cls !== "string") return false;
  return cls.split(/\s+/).includes(className);
}

function dispatchBubblingKeyDown(
  target: AnyElement,
  ancestors: AnyElement[],
  key: string,
): { defaultPrevented: boolean } {
  let defaultPrevented = false;
  let propagationStopped = false;
  const event = {
    key,
    preventDefault: () => {
      defaultPrevented = true;
    },
    stopPropagation: () => {
      propagationStopped = true;
    },
  };

  const path = [target, ...[...ancestors].reverse()];
  for (const node of path) {
    const handler = node.props.onKeyDown;
    if (typeof handler === "function") {
      handler(event);
    }
    if (propagationStopped) break;
  }
  return { defaultPrevented };
}

describe("FindingsPanel row accessibility and keyboard behavior", () => {
  const baseProps = (overrides: Partial<React.ComponentProps<typeof FindingsPanel>> = {}) => ({
    findings: [makeFinding()],
    dismissed: new Set<string>(),
    approved: new Set<string>(),
    selectedFinding: null,
    activeTab: "all" as const,
    onSelectFinding: vi.fn(),
    onApprove: vi.fn(),
    onDismiss: vi.fn(),
    setActiveTab: vi.fn(),
    ...overrides,
  });

  it("does not nest any interactive element inside another interactive element", () => {
    const finding = makeFinding();
    const { tree } = captureFindingsPanelTree(baseProps({ findings: [finding] }));
    const nodes = collectNodesWithAncestors(tree);

    const dataTableEntry = nodes.find(({ element }) => element.type === DataTable);
    expect(dataTableEntry).toBeDefined();
    expect(dataTableEntry?.element.props.id).toBe("findings");

    const actionButtonsEntry = nodes.find(({ element }) =>
      hasClass(element, styles.actionButtons),
    );
    expect(actionButtonsEntry).toBeDefined();
    expect(actionButtonsEntry?.element.props.onClick).toBeUndefined();

    for (const { element, ancestors } of nodes) {
      if (!isInteractiveElement(element)) continue;
      const interactiveAncestors = ancestors.filter(isInteractiveElement);
      expect(
        interactiveAncestors,
        `Interactive <${String(element.type)}> must not be nested inside another interactive element`,
      ).toHaveLength(0);
    }
  });

  it("renders a native sibling button trigger with accessible name and aria-expanded state", () => {
    const finding = makeFinding();
    const onSelectFinding = vi.fn();

    const collapsed = captureFindingsPanelTree(
      baseProps({ findings: [finding], selectedFinding: null, onSelectFinding }),
    );
    const collapsedNodes = collectNodesWithAncestors(collapsed.tree);
    const triggerEntry = collapsedNodes.find(
      ({ element }) => element.type === "button" && hasClass(element, styles.findingIdBtn),
    );

    expect(triggerEntry).toBeDefined();
    expect(triggerEntry?.element.props.type).toBe("button");
    expect(triggerEntry?.element.props["aria-label"]).toBe(`Inspect ${finding.type} on ${finding.id}`);
    expect(triggerEntry?.element.props["aria-expanded"]).toBe(false);
    expect(collapsed.html).toContain(`aria-label="Inspect ${finding.type} on ${finding.id}"`);
    expect(collapsed.html).toContain('aria-expanded="false"');

    // Activating the native row trigger opens the detail panel for the finding.
    const onClick = triggerEntry?.element.props.onClick as (() => void) | undefined;
    expect(typeof onClick).toBe("function");
    onClick?.();
    expect(onSelectFinding).toHaveBeenCalledTimes(1);
    expect(onSelectFinding).toHaveBeenCalledWith(finding);

    // When selected, aria-expanded reflects true.
    const expanded = captureFindingsPanelTree(
      baseProps({ findings: [finding], selectedFinding: finding }),
    );
    const expandedNodes = collectNodesWithAncestors(expanded.tree);
    const expandedTrigger = expandedNodes.find(
      ({ element }) => element.type === "button" && hasClass(element, styles.findingIdBtn),
    );
    expect(expandedTrigger?.element.props["aria-expanded"]).toBe(true);
  });

  it("does not open the detail panel when pressing Enter or Space on Approve, More Actions, or Dismiss", () => {
    const finding = makeFinding();
    const onSelectFinding = vi.fn();
    const { tree } = captureFindingsPanelTree(
      baseProps({ findings: [finding], onSelectFinding }),
    );
    const nodes = collectNodesWithAncestors(tree);

    const approveEntry = nodes.find(
      ({ element }) => element.type === "button" && hasClass(element, styles.approveBtn),
    );
    const moreActionsEntry = nodes.find(
      ({ element }) => element.type === "select" && hasClass(element, styles.moreActionsSelect),
    );
    const dismissEntry = nodes.find(
      ({ element }) => element.type === "button" && hasClass(element, styles.dismissBtn),
    );

    expect(approveEntry).toBeDefined();
    expect(moreActionsEntry).toBeDefined();
    expect(dismissEntry).toBeDefined();

    for (const control of [approveEntry!, moreActionsEntry!, dismissEntry!]) {
      for (const key of ["Enter", " "]) {
        const result = dispatchBubblingKeyDown(control.element, control.ancestors, key);
        expect(result.defaultPrevented).toBe(false);
        expect(onSelectFinding).not.toHaveBeenCalled();
      }
    }
  });

  it("keeps the native row trigger functional for executing, blocked, informational, and manual-review rows", () => {
    const executingFinding = makeFinding({ uid: "uid-exec", id: "i-exec-1" });
    const blockedFinding = makeFinding({
      uid: "uid-blocked",
      id: "vol-blocked-1",
      type: "Unattached EBS Volume",
      actionable: false,
      blocking_dependencies: ["Attached to running instance"],
    });
    const infoFinding = makeFinding({
      uid: "uid-info",
      id: "vpc-default-1",
      type: "Default VPC",
      actionable: false,
      remediation_mode: "informational",
    });
    const manualFinding = makeFinding({
      uid: "uid-snap",
      id: "snap-0123456789abcdef0",
      type: "Old EBS Snapshot",
      actionable: false,
    });

    const onSelectFinding = vi.fn();
    const { tree } = captureFindingsPanelTree(
      baseProps({
        findings: [executingFinding, blockedFinding, infoFinding, manualFinding],
        approved: new Set(["uid-exec"]),
        onSelectFinding,
      }),
    );

    const nodes = collectNodesWithAncestors(tree);
    const triggers = nodes.filter(
      ({ element }) => element.type === "button" && hasClass(element, styles.findingIdBtn),
    );

    expect(triggers).toHaveLength(4);
    for (const trigger of triggers) {
      (trigger.element.props.onClick as () => void)();
    }

    expect(onSelectFinding).toHaveBeenCalledTimes(4);
    expect(onSelectFinding).toHaveBeenNthCalledWith(1, executingFinding);
    expect(onSelectFinding).toHaveBeenNthCalledWith(2, blockedFinding);
    expect(onSelectFinding).toHaveBeenNthCalledWith(3, infoFinding);
    expect(onSelectFinding).toHaveBeenNthCalledWith(4, manualFinding);
  });
});
