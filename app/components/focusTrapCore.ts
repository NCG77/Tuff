/**
 * Core focus-trap, overlay stack, and reference-counted `inert` utilities.
 *
 * Kept framework-agnostic so every behavior (focusable-element discovery,
 * LIFO overlay stacking, Tab/Shift+Tab cycling, Escape handling, `inert`
 * reference counting, and focus restoration) can be unit-tested directly
 * in Vitest without adding third-party DOM libraries.
 */

export const FOCUSABLE_SELECTOR = [
  'a[href]',
  'area[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  'iframe',
  'audio[controls]',
  'video[controls]',
  '[contenteditable=""]',
  '[contenteditable="true"]',
  'details > summary:first-of-type',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

export interface TrapEntry {
  id: symbol;
  container: HTMLElement;
  onEscape?: () => void;
  paused: boolean;
}

interface InertRecord {
  count: number;
  hadInert: boolean;
  prevAriaHidden: string | null;
}

const trapStack: TrapEntry[] = [];
const inertRecords = new WeakMap<Element, InertRecord>();

let bodyScrollLockCount = 0;
let previousBodyOverflow: string | null = null;

/**
 * Returns true if an element is visibly focusable and not inside an inert or
 * aria-hidden subtree.
 */
export function isElementFocusable(el: HTMLElement): boolean {
  if (el.hasAttribute('disabled') || (el as HTMLButtonElement).disabled === true) {
    return false;
  }
  if (el.hasAttribute('hidden')) {
    return false;
  }
  const tabIndexAttr = el.getAttribute('tabindex');
  if (tabIndexAttr !== null && Number(tabIndexAttr) < 0) {
    return false;
  }
  if (typeof el.closest === 'function') {
    if (el.closest('[inert], [aria-hidden="true"]')) {
      return false;
    }
  }
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden') {
      return false;
    }
  }
  return true;
}

/**
 * Returns all keyboard-focusable descendants within `container` in DOM order.
 */
export function getFocusableElements(container: HTMLElement): HTMLElement[] {
  const candidates = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
  return candidates.filter((el) => isElementFocusable(el));
}

export function registerTrap(entry: TrapEntry): void {
  const existingIdx = trapStack.findIndex((item) => item.id === entry.id);
  if (existingIdx !== -1) {
    trapStack.splice(existingIdx, 1);
  }
  trapStack.push(entry);
}

export function unregisterTrap(id: symbol): void {
  const idx = trapStack.findIndex((item) => item.id === id);
  if (idx !== -1) {
    trapStack.splice(idx, 1);
  }
}

export function updateTrap(id: symbol, patch: Partial<Pick<TrapEntry, 'onEscape' | 'paused'>>): void {
  const entry = trapStack.find((item) => item.id === id);
  if (!entry) return;
  if ('onEscape' in patch) {
    entry.onEscape = patch.onEscape;
  }
  if (typeof patch.paused === 'boolean') {
    entry.paused = patch.paused;
  }
}

/**
 * Returns the topmost non-paused trap on the stack, or null if none is active.
 */
export function getTopmostTrap(): TrapEntry | null {
  for (let i = trapStack.length - 1; i >= 0; i -= 1) {
    if (!trapStack[i].paused) {
      return trapStack[i];
    }
  }
  return null;
}

export function isTopmostTrap(id: symbol): boolean {
  const top = getTopmostTrap();
  return top !== null && top.id === id;
}

export function getTrapStackSize(): number {
  return trapStack.length;
}

/**
 * Clears internal stack state. Intended for unit tests only.
 */
export function resetTrapStackForTests(): void {
  trapStack.length = 0;
}

function setNodeInert(el: Element): void {
  const htmlEl = el as HTMLElement;
  if ('inert' in htmlEl) {
    htmlEl.inert = true;
  } else {
    el.setAttribute('inert', '');
  }
  el.setAttribute('aria-hidden', 'true');
}

function restoreNodeInert(el: Element, record: InertRecord): void {
  const htmlEl = el as HTMLElement;
  if ('inert' in htmlEl) {
    htmlEl.inert = record.hadInert;
  } else if (record.hadInert) {
    el.setAttribute('inert', '');
  } else {
    el.removeAttribute('inert');
  }

  if (record.prevAriaHidden === null) {
    el.removeAttribute('aria-hidden');
  } else {
    el.setAttribute('aria-hidden', record.prevAriaHidden);
  }
}

function hasInertFlag(el: Element): boolean {
  const htmlEl = el as HTMLElement;
  if ('inert' in htmlEl) {
    return Boolean(htmlEl.inert);
  }
  return el.hasAttribute('inert');
}

/**
 * Applies `inert` (and `aria-hidden="true"` fallback) to all sibling subtrees
 * along the ancestor chain from `overlayRoot` up to `document.body`.
 *
 * Uses a shared reference counter so nested/stacked overlays keep background
 * nodes inert until the last overlay referencing them closes.
 */
export function applyInertToBackground(
  overlayRoot: Element,
  excludeElements: Iterable<Element | null | undefined> = [],
): () => void {
  const excluded = new Set<Element>();
  for (const item of excludeElements) {
    if (item) excluded.add(item);
  }

  const marked: Element[] = [];
  let current: Element | null = overlayRoot;

  while (current && current.parentElement) {
    const parent: Element = current.parentElement;
    const tagName = parent.tagName?.toUpperCase();
    if (tagName === 'HTML') {
      break;
    }

    const children = Array.from(parent.children);
    for (const sibling of children) {
      if (sibling === current || excluded.has(sibling)) {
        continue;
      }
      const existing = inertRecords.get(sibling);
      if (existing) {
        existing.count += 1;
      } else {
        inertRecords.set(sibling, {
          count: 1,
          hadInert: hasInertFlag(sibling),
          prevAriaHidden: sibling.getAttribute('aria-hidden'),
        });
        setNodeInert(sibling);
      }
      marked.push(sibling);
    }

    if (tagName === 'BODY') {
      break;
    }
    current = parent;
  }

  let released = false;
  return () => {
    if (released) return;
    released = true;
    for (const el of marked) {
      const record = inertRecords.get(el);
      if (!record) continue;
      record.count -= 1;
      if (record.count <= 0) {
        inertRecords.delete(el);
        restoreNodeInert(el, record);
      }
    }
  };
}

export function getInertRefCount(el: Element): number {
  return inertRecords.get(el)?.count ?? 0;
}

/**
 * Reference-counted body scroll lock so stacked modals do not prematurely
 * re-enable scrolling when an inner dialog closes.
 */
export function lockBodyScroll(doc: Document | undefined = typeof document !== 'undefined' ? document : undefined): () => void {
  if (!doc?.body) return () => {};
  if (bodyScrollLockCount === 0) {
    previousBodyOverflow = doc.body.style.overflow;
    doc.body.style.overflow = 'hidden';
  }
  bodyScrollLockCount += 1;

  let released = false;
  return () => {
    if (released) return;
    released = true;
    bodyScrollLockCount = Math.max(0, bodyScrollLockCount - 1);
    if (bodyScrollLockCount === 0 && doc.body) {
      doc.body.style.overflow = previousBodyOverflow ?? '';
      previousBodyOverflow = null;
    }
  };
}

/**
 * Moves initial focus inside `container`, preferring `initialFocusEl`, then
 * the first focusable descendant, and falling back to `container` itself.
 */
export function focusInitialElement(
  container: HTMLElement,
  initialFocusEl?: HTMLElement | null,
): HTMLElement {
  if (initialFocusEl && container.contains(initialFocusEl) && isElementFocusable(initialFocusEl)) {
    initialFocusEl.focus();
    return initialFocusEl;
  }
  const focusables = getFocusableElements(container);
  if (focusables.length > 0) {
    focusables[0].focus();
    return focusables[0];
  }
  if (!container.hasAttribute('tabindex')) {
    container.setAttribute('tabindex', '-1');
  }
  container.focus();
  return container;
}

/**
 * Handles `Escape` and `Tab` / `Shift+Tab` keydown events for a registered
 * focus trap. Only acts when the trap is the topmost active (non-paused) trap.
 */
export function handleTrapKeyDown(
  event: Pick<KeyboardEvent, 'key' | 'shiftKey' | 'preventDefault' | 'stopPropagation'>,
  entry: TrapEntry,
  activeElement: Element | null,
): boolean {
  if (entry.paused || !isTopmostTrap(entry.id)) {
    return false;
  }

  if (event.key === 'Escape') {
    if (entry.onEscape) {
      event.preventDefault();
      event.stopPropagation();
      entry.onEscape();
      return true;
    }
    return false;
  }

  if (event.key !== 'Tab') {
    return false;
  }

  const focusables = getFocusableElements(entry.container);
  if (focusables.length === 0) {
    event.preventDefault();
    if (!entry.container.hasAttribute('tabindex')) {
      entry.container.setAttribute('tabindex', '-1');
    }
    entry.container.focus();
    return true;
  }

  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const isInside = activeElement !== null && entry.container.contains(activeElement);

  if (event.shiftKey) {
    if (!isInside || activeElement === first || activeElement === entry.container) {
      event.preventDefault();
      last.focus();
      return true;
    }
  } else if (!isInside || activeElement === last) {
    event.preventDefault();
    first.focus();
    return true;
  }

  return false;
}

/**
 * Restores focus to `triggerEl` if it is still connected in the DOM and not
 * inert, otherwise falls back to `fallbackEl`.
 */
export function restoreFocus(
  triggerEl: HTMLElement | null | undefined,
  fallbackEl?: HTMLElement | null,
): HTMLElement | null {
  const canFocus = (el: HTMLElement | null | undefined): el is HTMLElement => {
    if (!el || !el.isConnected) return false;
    if (typeof el.closest === 'function' && el.closest('[inert]')) return false;
    return typeof el.focus === 'function';
  };

  if (canFocus(triggerEl)) {
    triggerEl.focus();
    return triggerEl;
  }
  if (canFocus(fallbackEl)) {
    fallbackEl.focus();
    return fallbackEl;
  }
  return null;
}
