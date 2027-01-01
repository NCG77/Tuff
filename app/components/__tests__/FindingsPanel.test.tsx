import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { Finding } from "@/app/lib/types";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import DataTable from "@/app/components/DataTable";

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: { uid: "test-user", email: "test@example.com" },
    getIdToken: vi.fn().mockResolvedValue("mock-token"),
  }),
}));

import FindingsPanel from "../FindingsPanel";

type AnyElement = React.ReactElement<Record<string, unknown>>;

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

describe("FindingsPanel unified tabs and Scan Again trigger", () => {
  const costFinding = makeFinding({
    uid: "uid-ec2-cost",
    id: "i-cost-1",
    type: "Idle EC2",
  });
  const securityFinding = makeFinding({
    uid: "uid-s3-sec",
    id: "bucket-public-1",
    type: "Public S3 Bucket",
    save: "$0/mo",
  });

  const baseProps = (overrides: Partial<React.ComponentProps<typeof FindingsPanel>> = {}) => ({
    findings: [costFinding, securityFinding],
    dismissed: new Set<string>(),
    approved: new Set<string>(),
    selectedFinding: null,
    activeTab: "all" as const,
    onSelectFinding: vi.fn(),
    onApprove: vi.fn(),
    onDismiss: vi.fn(),
    setActiveTab: vi.fn(),
    onScanAgain: vi.fn(),
    ...overrides,
  });

  it("renders TabFilters with labels matching sidebar navigation and item counts", () => {
    const { html } = captureFindingsPanelTree(baseProps());

    expect(html).toContain("Overview (2)");
    expect(html).toContain("Cost Explorer (1)");
    expect(html).toContain("Security (1)");
    expect(html).not.toContain("All Targets");
    expect(html).not.toContain("FinOps Leaks");
    expect(html).not.toContain("Security Vectors");
  });

  it("wires TabFilters directly to setActiveTab without local override divergence", () => {
    const setActiveTab = vi.fn();
    const { tree } = captureFindingsPanelTree(
      baseProps({ activeTab: "cost", setActiveTab }),
    );
    const nodes = collectNodesWithAncestors(tree);

    const tabFiltersEntry = nodes.find(
      ({ element }) =>
        typeof element.type === "function" && element.type.name === "TabFilters",
    );
    expect(tabFiltersEntry).toBeDefined();
    expect(tabFiltersEntry?.element.props.activeTab).toBe("cost");
    expect(tabFiltersEntry?.element.props.setActiveTab).toBe(setActiveTab);

    (tabFiltersEntry?.element.props.setActiveTab as (tab: string) => void)("security");
    expect(setActiveTab).toHaveBeenCalledTimes(1);
    expect(setActiveTab).toHaveBeenCalledWith("security");
  });

  it("shows Scan Again button on Overview, Cost Explorer, and Security tabs and calls onScanAgain", () => {
    for (const tab of ["all", "cost", "security"] as const) {
      const onScanAgain = vi.fn();
      const { tree, html } = captureFindingsPanelTree(
        baseProps({ activeTab: tab, onScanAgain }),
      );
      expect(html).toContain("Scan Again");

      const nodes = collectNodesWithAncestors(tree);
      const scanAgainBtn = nodes.find(
        ({ element }) => element.type === "button" && hasClass(element, styles.scanAgainBtn),
      );
      expect(scanAgainBtn).toBeDefined();
      (scanAgainBtn?.element.props.onClick as () => void)();
      expect(onScanAgain).toHaveBeenCalledTimes(1);
    }
  });
});
