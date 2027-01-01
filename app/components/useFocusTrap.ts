"use client";

import { useEffect, useRef, useState, type RefObject } from "react";
import {
  applyInertToBackground,
  focusInitialElement,
  handleTrapKeyDown,
  registerTrap,
  restoreFocus,
  unregisterTrap,
  updateTrap,
  type TrapEntry,
} from "./focusTrapCore";

export interface UseFocusTrapOptions {
  /** Whether the overlay is currently open. */
  isOpen: boolean;
  /** The dialog/drawer container element that traps focus. */
  containerRef: RefObject<HTMLElement | null>;
  /** Called when the user presses Escape while this overlay is topmost. */
  onEscape?: () => void;
  /**
   * Temporarily pauses focus trapping and background inertness without
   * restoring focus (e.g. while an external checkout iframe is open).
   */
  pauseFocusTrap?: boolean;
  /**
   * Root element whose background siblings should be marked `inert`.
   * Defaults to `containerRef`. For modals with a backdrop wrapper, pass the
   * backdrop ref so the backdrop itself is not marked inert.
   */
  inertRootRef?: RefObject<HTMLElement | null>;
  /**
   * Optional sibling element to exclude from `inert` (e.g. a sibling backdrop
   * click catcher that already has `aria-hidden="true"`).
   */
  excludeFromInertRef?: RefObject<HTMLElement | null>;
  /** Optional element inside the container to receive initial focus. */
  initialFocusRef?: RefObject<HTMLElement | null>;
  /**
   * Safe fallback element to focus on close if the original trigger unmounted
   * (e.g. after dismissing a finding row).
   */
  fallbackFocusRef?: RefObject<HTMLElement | null>;
  /** Whether to restore focus to the triggering element on close. Defaults to true. */
  restoreFocusOnClose?: boolean;
}

export function useFocusTrap({
  isOpen,
  containerRef,
  onEscape,
  pauseFocusTrap = false,
  inertRootRef,
  excludeFromInertRef,
  initialFocusRef,
  fallbackFocusRef,
  restoreFocusOnClose = true,
}: UseFocusTrapOptions): void {
  const [trapId] = useState<symbol>(() => Symbol("focus-trap"));

  const triggerRef = useRef<HTMLElement | null>(null);
  const onEscapeRef = useRef(onEscape);
  const fallbackRef = useRef(fallbackFocusRef);
  const restoreOnCloseRef = useRef(restoreFocusOnClose);

  useEffect(() => {
    onEscapeRef.current = onEscape;
    updateTrap(trapId, {
      onEscape: onEscape ? () => onEscapeRef.current?.() : undefined,
    });
  }, [onEscape, trapId]);

  useEffect(() => {
    fallbackRef.current = fallbackFocusRef;
  }, [fallbackFocusRef]);

  useEffect(() => {
    restoreOnCloseRef.current = restoreFocusOnClose;
  }, [restoreFocusOnClose]);

  // Effect 1: Active focus trap, stack registration, and background `inert`.
  // Declared before Effect 2 so that on close/unmount, `inert` is released
  // BEFORE Effect 2 attempts to restore focus to the triggering element.
  useEffect(() => {
    if (!isOpen || pauseFocusTrap) return;

    const container = containerRef.current;
    if (!container) return;

    // Capture the triggering element before moving focus inside the overlay.
    if (triggerRef.current === null && typeof document !== "undefined") {
      const active = document.activeElement;
      if (active instanceof HTMLElement && !container.contains(active)) {
        triggerRef.current = active;
      }
    }

    const entry: TrapEntry = {
      id: trapId,
      container,
      onEscape: onEscapeRef.current ? () => onEscapeRef.current?.() : undefined,
      paused: false,
    };
    registerTrap(entry);

    const inertRoot = inertRootRef?.current ?? container;
    const releaseInert = applyInertToBackground(inertRoot, [
      excludeFromInertRef?.current,
    ]);

    if (typeof document !== "undefined" && !container.contains(document.activeElement)) {
      focusInitialElement(container, initialFocusRef?.current);
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      handleTrapKeyDown(event, entry, document.activeElement);
    };

    document.addEventListener("keydown", handleKeyDown);

    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      unregisterTrap(trapId);
      releaseInert();
    };
  }, [isOpen, pauseFocusTrap, containerRef, inertRootRef, excludeFromInertRef, initialFocusRef, trapId]);

  // Effect 2: Restore focus when the overlay closes or unmounts.
  // Does not depend on `pauseFocusTrap`, so pausing for an external checkout
  // iframe does not steal focus back to the underlying trigger.
  useEffect(() => {
    if (!isOpen) return;

    return () => {
      const trigger = triggerRef.current;
      triggerRef.current = null;
      if (!restoreOnCloseRef.current) return;
      restoreFocus(trigger, fallbackRef.current?.current);
    };
  }, [isOpen]);
}
