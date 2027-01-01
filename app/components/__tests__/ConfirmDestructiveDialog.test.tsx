import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import AccessibleDialog from "../AccessibleDialog";
import ConfirmDestructiveDialog from "../ConfirmDestructiveDialog";

type AnyElement = React.ReactElement<Record<string, unknown>>;

function captureDialogTree(
  props: React.ComponentProps<typeof ConfirmDestructiveDialog>,
): { tree: React.ReactNode; html: string } {
  let captured: React.ReactNode = null;
  function Capture(innerProps: React.ComponentProps<typeof ConfirmDestructiveDialog>) {
    const rendered = ConfirmDestructiveDialog(innerProps);
    captured = rendered;
    return rendered;
  }
  const html = renderToStaticMarkup(React.createElement(Capture, props));
  return { tree: captured, html };
}

function collectElements(node: React.ReactNode, results: AnyElement[] = []): AnyElement[] {
  if (Array.isArray(node)) {
    for (const child of node) collectElements(child, results);
    return results;
  }
  if (!React.isValidElement(node)) return results;
  const el = node as AnyElement;
  results.push(el);
  if (el.props.children !== undefined) {
    collectElements(el.props.children as React.ReactNode, results);
  }
  return results;
}

describe("ConfirmDestructiveDialog", () => {
  it("renders nothing when closed", () => {
    const html = renderToStaticMarkup(
      <ConfirmDestructiveDialog
        isOpen={false}
        title="Remove AWS Workspace?"
        targetSummary="prod-account (arn:aws:iam::123456789012:role/TuffReadOnly)"
        description="This permanently removes this saved AWS workspace."
        onCancel={() => {}}
        onConfirm={() => {}}
      />,
    );
    expect(html).toBe("");
  });

  it("renders accessible dialog semantics, target summary, and focuses Cancel initially", () => {
    const onCancel = vi.fn();
    const onConfirm = vi.fn();

    const { tree, html } = captureDialogTree({
      isOpen: true,
      title: "Remove AWS Workspace?",
      targetSummary: "prod-account (arn:aws:iam::123456789012:role/TuffReadOnly)",
      description: "This permanently removes this saved AWS workspace from Tuff.",
      confirmLabel: "Remove workspace",
      onCancel,
      onConfirm,
    });

    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain("aria-labelledby=");
    expect(html).toContain("aria-describedby=");
    expect(html).toContain("Remove AWS Workspace?");
    expect(html).toContain("prod-account (arn:aws:iam::123456789012:role/TuffReadOnly)");
    expect(html).toContain("This permanently removes this saved AWS workspace from Tuff.");

    const elements = collectElements(tree);
    const dialogEl = elements.find((el) => el.type === AccessibleDialog);
    expect(dialogEl).toBeDefined();
    expect(dialogEl?.props.closeOnEscape).toBe(true);
    expect(dialogEl?.props.closeOnBackdropClick).toBe(true);
    expect(dialogEl?.props.initialFocusRef).toBeDefined();

    const buttons = elements.filter((el) => el.type === "button");
    expect(buttons).toHaveLength(2);
    const [cancelBtn, confirmBtn] = buttons;
    expect(cancelBtn.props.children).toBe("Cancel");
    expect(confirmBtn.props.children).toBe("Remove workspace");

    // Verify the Cancel button receives the same ref passed to AccessibleDialog.initialFocusRef
    expect(cancelBtn.props.ref).toBe(dialogEl?.props.initialFocusRef);

    // Invoke Cancel and Confirm handlers
    (cancelBtn.props.onClick as () => void)();
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onConfirm).not.toHaveBeenCalled();

    (confirmBtn.props.onClick as () => void)();
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });

  it("disables controls and blocks Escape/backdrop close while confirming", () => {
    const { tree, html } = captureDialogTree({
      isOpen: true,
      title: "Delete Scheduled Scan?",
      targetSummary: "DAILY scan — us-east-1",
      description: "Automated scans will stop running.",
      confirmLabel: "Delete schedule",
      isConfirming: true,
      onCancel: vi.fn(),
      onConfirm: vi.fn(),
    });

    expect(html).toContain("Removing…");
    const elements = collectElements(tree);
    const dialogEl = elements.find((el) => el.type === AccessibleDialog);
    expect(dialogEl?.props.closeOnEscape).toBe(false);
    expect(dialogEl?.props.closeOnBackdropClick).toBe(false);

    const buttons = elements.filter((el) => el.type === "button");
    expect(buttons.every((btn) => btn.props.disabled === true)).toBe(true);
  });
});
