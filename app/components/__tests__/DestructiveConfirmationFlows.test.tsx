import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import DataTable from "@/app/components/DataTable";
import ConfirmDestructiveDialog from "@/app/components/ConfirmDestructiveDialog";
import type { AlertConfig } from "@/app/lib/types";

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: { uid: "test-user", email: "test@example.com", getIdToken: vi.fn().mockResolvedValue("tok") },
  }),
}));

import AlertsPanel from "../AlertsPanel";

type AnyElement = React.ReactElement<Record<string, unknown>>;

function collectElements(node: React.ReactNode, results: AnyElement[] = []): AnyElement[] {
  if (Array.isArray(node)) {
    for (const child of node) collectElements(child, results);
    return results;
  }
  if (!React.isValidElement(node)) return results;
  const el = node as AnyElement;
  results.push(el);
  if (el.type === DataTable) {
    const rows = (el.props.rows as AlertConfig[]) ?? [];
    const columns =
      (el.props.columns as Array<{
        id: string;
        renderCell: (row: AlertConfig, rowIndex: number) => React.ReactNode;
      }>) ?? [];
    rows.forEach((row, idx) => {
      columns.forEach((col) => {
        collectElements(col.renderCell(row, idx), results);
      });
    });
  }
  if (el.props.children !== undefined) {
    collectElements(el.props.children as React.ReactNode, results);
  }
  return results;
}

describe("AlertsPanel destructive confirmation guard", () => {
  it("does not invoke onRemoveAlert immediately on Remove click and mounts ConfirmDestructiveDialog", () => {
    const onRemoveAlert = vi.fn();
    const alert: AlertConfig = {
      id: "alert-1",
      resourceType: "EC2",
      metric: "cpu",
      threshold: 10,
      thresholdType: "below",
    };

    let captured: React.ReactNode = null;
    function Capture(props: React.ComponentProps<typeof AlertsPanel>) {
      const rendered = AlertsPanel(props);
      captured = rendered;
      return rendered;
    }

    renderToStaticMarkup(
      React.createElement(Capture, {
        alertConfigs: [alert],
        triggeredAlerts: [],
        onAddAlert: vi.fn(),
        onRemoveAlert,
      }),
    );

    const elements = collectElements(captured);
    const confirmDialog = elements.find((el) => el.type === ConfirmDestructiveDialog);
    expect(confirmDialog).toBeDefined();
    expect(confirmDialog?.props.isOpen).toBe(false);

    const removeBtn = elements.find(
      (el) => el.type === "button" && el.props["aria-label"] === "Remove EC2 cpu alert",
    );
    expect(removeBtn).toBeDefined();

    // Clicking Remove must only schedule dialog confirmation, never call onRemoveAlert directly.
    (removeBtn?.props.onClick as () => void)();
    expect(onRemoveAlert).not.toHaveBeenCalled();
  });
});
