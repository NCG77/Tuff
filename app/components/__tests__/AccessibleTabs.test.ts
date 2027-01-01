import { describe, expect, it } from "vitest";
import {
  getAccessiblePanelId,
  getAccessibleTabId,
  getNextTabIndex,
} from "../AccessibleTabs";

describe("AccessibleTabs helpers", () => {
  it("generates deterministic tab and panel IDs", () => {
    expect(getAccessibleTabId("findings", "cost")).toBe("findings-tab-cost");
    expect(getAccessiblePanelId("findings", "cost")).toBe("findings-panel-cost");
  });

  it("navigates forward with ArrowRight and wraps at the end", () => {
    expect(getNextTabIndex(0, "ArrowRight", 3)).toBe(1);
    expect(getNextTabIndex(1, "ArrowRight", 3)).toBe(2);
    expect(getNextTabIndex(2, "ArrowRight", 3)).toBe(0);
  });

  it("navigates backward with ArrowLeft and wraps at the start", () => {
    expect(getNextTabIndex(2, "ArrowLeft", 3)).toBe(1);
    expect(getNextTabIndex(1, "ArrowLeft", 3)).toBe(0);
    expect(getNextTabIndex(0, "ArrowLeft", 3)).toBe(2);
  });

  it("jumps to first and last tab with Home and End", () => {
    expect(getNextTabIndex(2, "Home", 3)).toBe(0);
    expect(getNextTabIndex(0, "End", 3)).toBe(2);
  });

  it("skips disabled tabs when navigating", () => {
    const disabled = [false, true, false];
    expect(getNextTabIndex(0, "ArrowRight", 3, disabled)).toBe(2);
    expect(getNextTabIndex(2, "ArrowLeft", 3, disabled)).toBe(0);
    expect(getNextTabIndex(0, "Home", 3, [true, false, false])).toBe(1);
    expect(getNextTabIndex(0, "End", 3, [false, false, true])).toBe(1);
  });

  it("returns null for unhandled keys or empty tablists", () => {
    expect(getNextTabIndex(0, "Enter", 3)).toBeNull();
    expect(getNextTabIndex(0, "Tab", 3)).toBeNull();
    expect(getNextTabIndex(0, "ArrowRight", 0)).toBeNull();
    expect(getNextTabIndex(0, "ArrowRight", 2, [true, true])).toBeNull();
  });
});
