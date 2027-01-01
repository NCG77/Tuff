"use client";

import {
  useId,
  useRef,
  type CSSProperties,
  type KeyboardEvent,
  type ReactNode,
} from "react";

export interface AccessibleTabItem<T extends string = string> {
  id: T;
  label: ReactNode;
  /** Optional inline panel content rendered inside a linked `role="tabpanel"`. */
  panel?: ReactNode;
  /** Optional external panel ID for `aria-controls` when panels are rendered outside `AccessibleTabs`. */
  panelId?: string;
  /** Optional per-tab base CSS class (overrides `tabClassName` if provided). */
  tabClassName?: string;
  /** Optional per-tab active CSS class (overrides `activeTabClassName` if provided). */
  activeTabClassName?: string;
  disabled?: boolean;
}

export interface AccessibleTabsProps<T extends string = string> {
  tabs: readonly AccessibleTabItem<T>[];
  activeTab: T;
  onChange: (tabId: T) => void;
  ariaLabel: string;
  /** Optional stable ID prefix for linking external tabpanels via `getAccessibleTabId`/`getAccessiblePanelId`. */
  idPrefix?: string;
  tabListClassName?: string;
  tabListStyle?: CSSProperties;
  tabClassName?: string;
  activeTabClassName?: string;
  panelClassName?: string;
  /** Optional trailing control rendered outside `role="tablist"` on the same row. */
  trailingAction?: ReactNode;
  /** Optional content rendered between the tablist row and the tab panels (e.g. an alert banner). */
  afterTabList?: ReactNode;
}

/** Deterministic tab button ID helper for external `aria-labelledby` linkage. */
export function getAccessibleTabId(prefix: string, tabId: string): string {
  return `${prefix}-tab-${tabId}`;
}

/** Deterministic tab panel ID helper for external `aria-controls` linkage. */
export function getAccessiblePanelId(prefix: string, tabId: string): string {
  return `${prefix}-panel-${tabId}`;
}

/**
 * Computes the next focused/active tab index for WAI-ARIA horizontal tablist
 * keyboard navigation (`ArrowRight`, `ArrowLeft`, `Home`, `End`).
 */
export function getNextTabIndex(
  currentIndex: number,
  key: string,
  count: number,
  disabledFlags?: readonly boolean[],
): number | null {
  if (count <= 0) return null;

  const isDisabled = (index: number) => Boolean(disabledFlags?.[index]);

  const findNextEnabled = (start: number, step: 1 | -1): number | null => {
    for (let offset = 0; offset < count; offset += 1) {
      const candidate = (start + step * offset + count) % count;
      if (!isDisabled(candidate)) return candidate;
    }
    return null;
  };

  switch (key) {
    case "ArrowRight":
      return findNextEnabled((currentIndex + 1) % count, 1);
    case "ArrowLeft":
      return findNextEnabled((currentIndex - 1 + count) % count, -1);
    case "Home":
      return findNextEnabled(0, 1);
    case "End":
      return findNextEnabled(count - 1, -1);
    default:
      return null;
  }
}

/**
 * Shared WAI-ARIA 1.2 horizontal tabs primitive with roving `tabIndex`,
 * `ArrowLeft`/`ArrowRight`/`Home`/`End` keyboard navigation, linked
 * `role="tabpanel"` containers, and an optional trailing action slot rendered
 * outside `role="tablist"`.
 */
export default function AccessibleTabs<T extends string = string>({
  tabs,
  activeTab,
  onChange,
  ariaLabel,
  idPrefix,
  tabListClassName,
  tabListStyle,
  tabClassName = "",
  activeTabClassName = "",
  panelClassName,
  trailingAction,
  afterTabList,
}: AccessibleTabsProps<T>) {
  const generatedId = useId();
  const baseId = idPrefix ?? generatedId;
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const hasInlinePanels = tabs.some((tab) => tab.panel !== undefined);

  const handleKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const disabledFlags = tabs.map((tab) => Boolean(tab.disabled));
    const nextIndex = getNextTabIndex(index, event.key, tabs.length, disabledFlags);
    if (nextIndex === null) return;

    event.preventDefault();
    const nextTab = tabs[nextIndex];
    if (!nextTab) return;

    onChange(nextTab.id);
    tabRefs.current[nextIndex]?.focus();
  };

  const tabButtons = tabs.map((tab, index) => {
    const isActive = tab.id === activeTab;
    const resolvedBaseClass = tab.tabClassName ?? tabClassName;
    const resolvedActiveClass = tab.activeTabClassName ?? activeTabClassName;
    const className = [resolvedBaseClass, isActive ? resolvedActiveClass : ""]
      .filter(Boolean)
      .join(" ");

    const tabId = getAccessibleTabId(baseId, tab.id);
    const controlsId =
      tab.panelId ?? (hasInlinePanels ? getAccessiblePanelId(baseId, tab.id) : undefined);

    return (
      <button
        key={tab.id}
        ref={(el) => {
          tabRefs.current[index] = el;
        }}
        id={tabId}
        type="button"
        role="tab"
        aria-selected={isActive}
        aria-controls={controlsId}
        tabIndex={isActive ? 0 : -1}
        disabled={tab.disabled}
        onClick={() => onChange(tab.id)}
        onKeyDown={(event) => handleKeyDown(event, index)}
        className={className || undefined}
      >
        {tab.label}
      </button>
    );
  });

  const tabListElement = trailingAction ? (
    <div className={tabListClassName} style={tabListStyle}>
      <div
        role="tablist"
        aria-label={ariaLabel}
        style={{ display: "flex", alignItems: "center", gap: "inherit", flexWrap: "wrap" }}
      >
        {tabButtons}
      </div>
      {trailingAction}
    </div>
  ) : (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={tabListClassName}
      style={tabListStyle}
    >
      {tabButtons}
    </div>
  );

  return (
    <>
      {tabListElement}
      {afterTabList}
      {hasInlinePanels &&
        tabs.map((tab) => {
          const isActive = tab.id === activeTab;
          const tabId = getAccessibleTabId(baseId, tab.id);
          const panelId = tab.panelId ?? getAccessiblePanelId(baseId, tab.id);
          return (
            <div
              key={tab.id}
              id={panelId}
              role="tabpanel"
              aria-labelledby={tabId}
              hidden={!isActive}
              className={panelClassName}
            >
              {isActive ? tab.panel : null}
            </div>
          );
        })}
    </>
  );
}
