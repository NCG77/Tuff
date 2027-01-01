import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import AccessibleDialog from "../AccessibleDialog";
import {
  applyInertToBackground,
  focusInitialElement,
  getFocusableElements,
  getInertRefCount,
  getTopmostTrap,
  getTrapStackSize,
  handleTrapKeyDown,
  isTopmostTrap,
  lockBodyScroll,
  registerTrap,
  resetTrapStackForTests,
  restoreFocus,
  unregisterTrap,
  updateTrap,
  type TrapEntry,
} from "../focusTrapCore";

/**
 * Lightweight mock HTMLElement tree for testing DOM focus-trap and `inert`
 * behavior in Vitest's node environment without adding jsdom.
 */
class MockElement {
  tagName: string;
  id: string;
  parentElement: MockElement | null = null;
  children: MockElement[] = [];
  inert = false;
  disabled = false;
  isConnected = true;
  focused = false;
  style: Record<string, string> = {};
  private attrs = new Map<string, string>();
  private focusable = false;

  constructor(
    tagName: string,
    opts?: {
      id?: string;
      focusable?: boolean;
      disabled?: boolean;
      inert?: boolean;
      attrs?: Record<string, string>;
      isConnected?: boolean;
    },
  ) {
    this.tagName = tagName.toUpperCase();
    this.id = opts?.id ?? "";
    this.focusable = opts?.focusable ?? false;
    this.disabled = opts?.disabled ?? false;
    this.inert = opts?.inert ?? false;
    this.isConnected = opts?.isConnected ?? true;
    if (opts?.attrs) {
      for (const [k, v] of Object.entries(opts.attrs)) {
        this.attrs.set(k, v);
      }
    }
    if (this.disabled) {
      this.attrs.set("disabled", "");
    }
  }

  append(...nodes: MockElement[]): void {
    for (const node of nodes) {
      node.parentElement = this;
      this.children.push(node);
    }
  }

  hasAttribute(name: string): boolean {
    if (name === "inert") return this.inert || this.attrs.has("inert");
    return this.attrs.has(name);
  }

  getAttribute(name: string): string | null {
    if (name === "inert") return this.inert ? "" : this.attrs.get("inert") ?? null;
    return this.attrs.get(name) ?? null;
  }

  setAttribute(name: string, value: string): void {
    if (name === "inert") this.inert = true;
    this.attrs.set(name, value);
  }

  removeAttribute(name: string): void {
    if (name === "inert") this.inert = false;
    this.attrs.delete(name);
  }

  contains(other: unknown): boolean {
    if (other === this) return true;
    let cur = (other as MockElement | null)?.parentElement ?? null;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentElement;
    }
    return false;
  }

  closest(selector: string): MockElement | null {
    const checks = selector.split(",").map((s) => s.trim());
    const matches = (el: MockElement) =>
      checks.some(
        (check) =>
          (check === "[inert]" && el.inert) ||
          (check === '[aria-hidden="true"]' && el.getAttribute("aria-hidden") === "true"),
      );
    if (matches(this)) return this;
    let cur: MockElement | null = this.parentElement;
    while (cur) {
      if (matches(cur)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }

  querySelectorAll(): MockElement[] {
    const result: MockElement[] = [];
    const walk = (node: MockElement) => {
      for (const child of node.children) {
        if (child.focusable) {
          result.push(child);
        }
        walk(child);
      }
    };
    walk(this);
    return result;
  }

  focus(): void {
    this.focused = true;
  }
}

function makeKeyEvent(key: string, shiftKey = false) {
  return {
    key,
    shiftKey,
    preventDefault: vi.fn(),
    stopPropagation: vi.fn(),
  };
}

afterEach(() => {
  resetTrapStackForTests();
});

describe("focusTrapCore: focusable discovery & initial focus", () => {
  it("filters out disabled, hidden, tabindex=-1, inert, and aria-hidden elements", () => {
    const dialog = new MockElement("div", { id: "dialog" });
    const closeBtn = new MockElement("button", { id: "close", focusable: true });
    const disabledBtn = new MockElement("button", { id: "disabled", focusable: true, disabled: true });
    const hiddenBtn = new MockElement("button", { id: "hidden", focusable: true, attrs: { hidden: "" } });
    const negTab = new MockElement("div", { id: "neg-tab", focusable: true, attrs: { tabindex: "-1" } });
    const inertWrap = new MockElement("div", { id: "inert-wrap", inert: true });
    const inertBtn = new MockElement("button", { id: "inert-btn", focusable: true });
    inertWrap.append(inertBtn);
    const ariaHiddenWrap = new MockElement("div", { id: "ah-wrap", attrs: { "aria-hidden": "true" } });
    const ariaHiddenBtn = new MockElement("button", { id: "ah-btn", focusable: true });
    ariaHiddenWrap.append(ariaHiddenBtn);
    const confirmBtn = new MockElement("button", { id: "confirm", focusable: true });

    dialog.append(closeBtn, disabledBtn, hiddenBtn, negTab, inertWrap, ariaHiddenWrap, confirmBtn);

    const found = getFocusableElements(dialog as unknown as HTMLElement);
    expect(found.map((el) => el.id)).toEqual(["close", "confirm"]);
  });

  it("moves initial focus to initialFocusEl, first focusable element, or falls back to container", () => {
    const dialog = new MockElement("div", { id: "dialog" });
    const first = new MockElement("button", { id: "first", focusable: true });
    const second = new MockElement("button", { id: "second", focusable: true });
    dialog.append(first, second);

    const chosenExplicit = focusInitialElement(
      dialog as unknown as HTMLElement,
      second as unknown as HTMLElement,
    );
    expect(chosenExplicit.id).toBe("second");
    expect(second.focused).toBe(true);

    const chosenDefault = focusInitialElement(dialog as unknown as HTMLElement);
    expect(chosenDefault.id).toBe("first");
    expect(first.focused).toBe(true);

    const emptyDialog = new MockElement("div", { id: "empty-dialog" });
    const chosenContainer = focusInitialElement(emptyDialog as unknown as HTMLElement);
    expect(chosenContainer.id).toBe("empty-dialog");
    expect(emptyDialog.getAttribute("tabindex")).toBe("-1");
    expect(emptyDialog.focused).toBe(true);
  });
});

describe("focusTrapCore: Tab cycling, stacked dialogs, Escape, and pauseFocusTrap", () => {
  it("cycles Tab forward and Shift+Tab backward strictly inside the topmost dialog", () => {
    const dialog = new MockElement("div", { id: "dialog" });
    const first = new MockElement("button", { id: "first", focusable: true });
    const middle = new MockElement("input", { id: "middle", focusable: true });
    const last = new MockElement("button", { id: "last", focusable: true });
    dialog.append(first, middle, last);

    const entry: TrapEntry = {
      id: Symbol("d1"),
      container: dialog as unknown as HTMLElement,
      paused: false,
    };
    registerTrap(entry);

    // Tab from last wraps to first
    const tabLast = makeKeyEvent("Tab", false);
    expect(handleTrapKeyDown(tabLast, entry, last as unknown as Element)).toBe(true);
    expect(tabLast.preventDefault).toHaveBeenCalledTimes(1);
    expect(first.focused).toBe(true);

    // Shift+Tab from first wraps to last
    first.focused = false;
    last.focused = false;
    const shiftTabFirst = makeKeyEvent("Tab", true);
    expect(handleTrapKeyDown(shiftTabFirst, entry, first as unknown as Element)).toBe(true);
    expect(shiftTabFirst.preventDefault).toHaveBeenCalledTimes(1);
    expect(last.focused).toBe(true);

    // Tab from middle lets browser move naturally
    const tabMiddle = makeKeyEvent("Tab", false);
    expect(handleTrapKeyDown(tabMiddle, entry, middle as unknown as Element)).toBe(false);
    expect(tabMiddle.preventDefault).not.toHaveBeenCalled();

    // Tab when focus somehow escaped outside pulls back to first
    first.focused = false;
    const outside = new MockElement("button", { id: "outside", focusable: true });
    const tabOutside = makeKeyEvent("Tab", false);
    expect(handleTrapKeyDown(tabOutside, entry, outside as unknown as Element)).toBe(true);
    expect(first.focused).toBe(true);
  });

  it("closes only the topmost dialog on Escape in stacked overlays", () => {
    const detailPanel = new MockElement("div", { id: "detail-panel" });
    const confirmModal = new MockElement("div", { id: "confirm-modal" });

    const onDetailClose = vi.fn();
    const onConfirmClose = vi.fn();

    const detailEntry: TrapEntry = {
      id: Symbol("detail"),
      container: detailPanel as unknown as HTMLElement,
      onEscape: onDetailClose,
      paused: false,
    };
    const confirmEntry: TrapEntry = {
      id: Symbol("confirm"),
      container: confirmModal as unknown as HTMLElement,
      onEscape: onConfirmClose,
      paused: false,
    };

    registerTrap(detailEntry);
    registerTrap(confirmEntry);

    expect(getTrapStackSize()).toBe(2);
    expect(isTopmostTrap(confirmEntry.id)).toBe(true);
    expect(isTopmostTrap(detailEntry.id)).toBe(false);

    // Escape reaches both listeners; only topmost handles it
    const esc1 = makeKeyEvent("Escape");
    expect(handleTrapKeyDown(esc1, detailEntry, null)).toBe(false);
    expect(handleTrapKeyDown(esc1, confirmEntry, null)).toBe(true);
    expect(onConfirmClose).toHaveBeenCalledTimes(1);
    expect(onDetailClose).not.toHaveBeenCalled();

    // After topmost closes, second Escape closes detail panel
    unregisterTrap(confirmEntry.id);
    expect(isTopmostTrap(detailEntry.id)).toBe(true);

    const esc2 = makeKeyEvent("Escape");
    expect(handleTrapKeyDown(esc2, detailEntry, null)).toBe(true);
    expect(onDetailClose).toHaveBeenCalledTimes(1);
  });

  it("ignores Tab and Escape when paused (e.g. external Razorpay checkout)", () => {
    const pricing = new MockElement("div", { id: "pricing" });
    const btn = new MockElement("button", { id: "btn", focusable: true });
    pricing.append(btn);

    const onClose = vi.fn();
    const entry: TrapEntry = {
      id: Symbol("pricing"),
      container: pricing as unknown as HTMLElement,
      onEscape: onClose,
      paused: false,
    };
    registerTrap(entry);

    updateTrap(entry.id, { paused: true });
    expect(getTopmostTrap()).toBeNull();

    const esc = makeKeyEvent("Escape");
    const tab = makeKeyEvent("Tab");
    expect(handleTrapKeyDown(esc, entry, null)).toBe(false);
    expect(handleTrapKeyDown(tab, entry, btn as unknown as Element)).toBe(false);
    expect(onClose).not.toHaveBeenCalled();
  });
});

describe("focusTrapCore: reference-counted background inertness", () => {
  it("marks background siblings inert and keeps them inert until the last stacked overlay closes", () => {
    const body = new MockElement("body");
    const layout = new MockElement("div", { id: "layout" });
    const sidebar = new MockElement("aside", { id: "sidebar" });
    const main = new MockElement("main", { id: "main" });
    const findingsList = new MockElement("div", { id: "findings-list" });
    const detailPanel = new MockElement("div", { id: "detail-panel" });
    const confirmOverlay = new MockElement("div", { id: "confirm-overlay" });
    const preInertBanner = new MockElement("div", {
      id: "pre-inert",
      inert: true,
      attrs: { "aria-hidden": "true" },
    });

    main.append(findingsList, detailPanel, confirmOverlay);
    layout.append(sidebar, main, preInertBanner);
    body.append(layout);

    // Open detail panel
    const releaseDetail = applyInertToBackground(detailPanel as unknown as Element);
    expect(findingsList.inert).toBe(true);
    expect(findingsList.getAttribute("aria-hidden")).toBe("true");
    expect(sidebar.inert).toBe(true);
    expect(detailPanel.inert).toBe(false);
    expect(getInertRefCount(findingsList as unknown as Element)).toBe(1);
    expect(getInertRefCount(sidebar as unknown as Element)).toBe(1);

    // Open confirmation modal stacked above detail panel
    const releaseConfirm = applyInertToBackground(confirmOverlay as unknown as Element);
    expect(detailPanel.inert).toBe(true);
    expect(getInertRefCount(detailPanel as unknown as Element)).toBe(1);
    expect(getInertRefCount(findingsList as unknown as Element)).toBe(2);
    expect(getInertRefCount(sidebar as unknown as Element)).toBe(2);

    // Close confirmation modal: detail panel becomes interactive, background stays inert
    releaseConfirm();
    expect(detailPanel.inert).toBe(false);
    expect(detailPanel.getAttribute("aria-hidden")).toBeNull();
    expect(findingsList.inert).toBe(true);
    expect(sidebar.inert).toBe(true);
    expect(getInertRefCount(findingsList as unknown as Element)).toBe(1);

    // Calling releaseConfirm again is a safe no-op
    releaseConfirm();
    expect(getInertRefCount(findingsList as unknown as Element)).toBe(1);

    // Close detail panel: background is restored, pre-existing inert node stays inert
    releaseDetail();
    expect(findingsList.inert).toBe(false);
    expect(findingsList.getAttribute("aria-hidden")).toBeNull();
    expect(sidebar.inert).toBe(false);
    expect(preInertBanner.inert).toBe(true);
    expect(preInertBanner.getAttribute("aria-hidden")).toBe("true");
  });

  it("skips excluded sibling elements (e.g. mobile sidebar backdrop)", () => {
    const body = new MockElement("body");
    const layout = new MockElement("div", { id: "layout" });
    const backdrop = new MockElement("div", { id: "backdrop", attrs: { "aria-hidden": "true" } });
    const sidebar = new MockElement("aside", { id: "sidebar" });
    const main = new MockElement("main", { id: "main" });

    layout.append(backdrop, sidebar, main);
    body.append(layout);

    const release = applyInertToBackground(sidebar as unknown as Element, [
      backdrop as unknown as Element,
    ]);
    expect(main.inert).toBe(true);
    expect(backdrop.inert).toBe(false);
    release();
    expect(main.inert).toBe(false);
  });
});

describe("focusTrapCore: focus restoration & body scroll lock", () => {
  it("restores focus to connected trigger, or falls back to safe container when trigger unmounted", () => {
    const trigger = new MockElement("button", { id: "row-1", focusable: true });
    const fallback = new MockElement("div", { id: "findings", attrs: { tabindex: "-1" } });

    const restored1 = restoreFocus(
      trigger as unknown as HTMLElement,
      fallback as unknown as HTMLElement,
    );
    expect(restored1?.id).toBe("row-1");
    expect(trigger.focused).toBe(true);

    // Simulate dismissed finding row unmounting
    trigger.isConnected = false;
    trigger.focused = false;
    const restored2 = restoreFocus(
      trigger as unknown as HTMLElement,
      fallback as unknown as HTMLElement,
    );
    expect(restored2?.id).toBe("findings");
    expect(fallback.focused).toBe(true);
  });

  it("reference-counts body scroll lock across stacked modals", () => {
    const fakeDoc = { body: { style: { overflow: "auto" } } } as unknown as Document;
    const unlock1 = lockBodyScroll(fakeDoc);
    expect(fakeDoc.body.style.overflow).toBe("hidden");
    const unlock2 = lockBodyScroll(fakeDoc);
    expect(fakeDoc.body.style.overflow).toBe("hidden");

    unlock2();
    expect(fakeDoc.body.style.overflow).toBe("hidden");
    unlock1();
    expect(fakeDoc.body.style.overflow).toBe("auto");
  });
});

describe("AccessibleDialog semantics", () => {
  it("renders nothing when isOpen is false", () => {
    const html = renderToStaticMarkup(
      <AccessibleDialog isOpen={false} onClose={() => {}} ariaLabel="Test">
        <p>Body</p>
      </AccessibleDialog>,
    );
    expect(html).toBe("");
  });

  it("places role=dialog, aria-modal=true, and aria-labelledby on the inner dialog container, not the backdrop", () => {
    const html = renderToStaticMarkup(
      <AccessibleDialog
        isOpen
        onClose={() => {}}
        ariaLabelledBy="report-builder-title"
        backdropClassName="confirmOverlay"
        dialogClassName="iamModalDialog"
      >
        <h3 id="report-builder-title">Audit Report Builder</h3>
      </AccessibleDialog>,
    );

    expect(html).toContain('class="confirmOverlay" role="presentation"');
    expect(html).not.toMatch(/class="confirmOverlay"[^>]*role="dialog"/);
    expect(html).toContain(
      'class="iamModalDialog" role="dialog" aria-modal="true" aria-labelledby="report-builder-title" tabindex="-1"',
    );
  });
});
