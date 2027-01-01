import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import AccessibleDialog from "../AccessibleDialog";
import { RESOURCE_TYPES } from "../ResourceScanner";
import ResourceScannerDrawer from "../ResourceScannerDrawer";

type AnyElement = React.ReactElement<Record<string, unknown>>;

function captureDrawerTree(
  props: React.ComponentProps<typeof ResourceScannerDrawer>,
): { tree: React.ReactNode; html: string } {
  let captured: React.ReactNode = null;
  function Capture(innerProps: React.ComponentProps<typeof ResourceScannerDrawer>) {
    const rendered = ResourceScannerDrawer(innerProps);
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

describe("ResourceScannerDrawer", () => {
  const baseProps = (
    overrides: Partial<React.ComponentProps<typeof ResourceScannerDrawer>> = {},
  ): React.ComponentProps<typeof ResourceScannerDrawer> => ({
    isOpen: true,
    onClose: vi.fn(),
    scanningResource: null,
    useAi: true,
    onToggleUseAi: vi.fn(),
    onScanResourceType: vi.fn(),
    ...overrides,
  });

  it("renders nothing when closed", () => {
    const { html } = captureDrawerTree(baseProps({ isOpen: false }));
    expect(html).toBe("");
  });

  it("wraps ResourceScanner inside AccessibleDialog with focus trap, scroll lock, and all 13 resource types", () => {
    const { tree, html } = captureDrawerTree(baseProps());
    const elements = collectElements(tree);

    const dialog = elements.find((el) => el.type === AccessibleDialog);
    expect(dialog).toBeDefined();
    expect(dialog?.props.isOpen).toBe(true);
    expect(dialog?.props.ariaLabelledBy).toBe("resource-scanner-drawer-title");
    expect(dialog?.props.lockBodyScroll).toBe(true);
    expect(dialog?.props.closeOnBackdropClick).toBe(true);
    expect(dialog?.props.closeOnEscape).toBe(true);

    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain('aria-labelledby="resource-scanner-drawer-title"');
    expect(html).toContain("Scan AWS Resources");

    expect(RESOURCE_TYPES).toHaveLength(13);
    for (const resource of RESOURCE_TYPES) {
      expect(html).toContain(resource.title);
    }
  });

  it("allows closing via close button when no scan is running", () => {
    const onClose = vi.fn();
    const { tree } = captureDrawerTree(baseProps({ onClose, scanningResource: null }));
    const elements = collectElements(tree);

    const closeBtn = elements.find(
      (el) => el.type === "button" && el.props["aria-label"] === "Close scanner drawer",
    );
    expect(closeBtn).toBeDefined();
    expect(closeBtn?.props.disabled).toBe(false);
    (closeBtn?.props.onClick as () => void)();
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("prevents accidental dismissal and shows status indicator while a scan is in progress", () => {
    const onClose = vi.fn();
    const { tree, html } = captureDrawerTree(baseProps({ onClose, scanningResource: "s3" }));
    const elements = collectElements(tree);

    const dialog = elements.find((el) => el.type === AccessibleDialog);
    expect(dialog?.props.closeOnBackdropClick).toBe(false);
    expect(dialog?.props.closeOnEscape).toBe(false);

    // Invoking onClose guard while scanning must not dismiss the drawer.
    (dialog?.props.onClose as () => void)();
    expect(onClose).not.toHaveBeenCalled();

    const closeBtn = elements.find(
      (el) => el.type === "button" && el.props["aria-label"] === "Close scanner drawer",
    );
    expect(closeBtn?.props.disabled).toBe(true);

    expect(html).toContain("Scanning S3 Buckets");
    expect(html).toContain("This drawer will close automatically when the scan completes.");
  });

  it("displays an error alert inside the drawer when a scan error occurs", () => {
    const onDismissError = vi.fn();
    const { html } = captureDrawerTree(
      baseProps({
        error: "Unable to assume IAM role.",
        onDismissError,
      }),
    );

    expect(html).toContain('role="alert"');
    expect(html).toContain("Unable to assume IAM role.");
  });
});
