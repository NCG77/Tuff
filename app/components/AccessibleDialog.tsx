"use client";

import { useEffect, useRef, type CSSProperties, type ReactNode, type RefObject } from "react";
import { lockBodyScroll } from "./focusTrapCore";
import { useFocusTrap } from "./useFocusTrap";

export interface AccessibleDialogProps {
  isOpen: boolean;
  onClose: () => void;
  children: ReactNode;
  ariaLabelledBy?: string;
  ariaDescribedBy?: string;
  ariaLabel?: string;
  backdropClassName?: string;
  backdropStyle?: CSSProperties;
  dialogClassName?: string;
  dialogStyle?: CSSProperties;
  dialogId?: string;
  closeOnBackdropClick?: boolean;
  closeOnEscape?: boolean;
  pauseFocusTrap?: boolean;
  lockBodyScroll?: boolean;
  initialFocusRef?: RefObject<HTMLElement | null>;
  fallbackFocusRef?: RefObject<HTMLElement | null>;
  restoreFocusOnClose?: boolean;
}

export default function AccessibleDialog({
  isOpen,
  onClose,
  children,
  ariaLabelledBy,
  ariaDescribedBy,
  ariaLabel,
  backdropClassName,
  backdropStyle,
  dialogClassName,
  dialogStyle,
  dialogId,
  closeOnBackdropClick = true,
  closeOnEscape = true,
  pauseFocusTrap = false,
  lockBodyScroll: shouldLockBodyScroll = false,
  initialFocusRef,
  fallbackFocusRef,
  restoreFocusOnClose = true,
}: AccessibleDialogProps) {
  const backdropRef = useRef<HTMLDivElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);

  useFocusTrap({
    isOpen,
    containerRef: dialogRef,
    inertRootRef: backdropRef,
    onEscape: closeOnEscape ? onClose : undefined,
    pauseFocusTrap,
    initialFocusRef,
    fallbackFocusRef,
    restoreFocusOnClose,
  });

  useEffect(() => {
    if (!isOpen || !shouldLockBodyScroll) return;
    return lockBodyScroll();
  }, [isOpen, shouldLockBodyScroll]);

  if (!isOpen) return null;

  return (
    <div
      ref={backdropRef}
      className={backdropClassName}
      style={backdropStyle}
      role="presentation"
      onClick={closeOnBackdropClick ? onClose : undefined}
    >
      <div
        ref={dialogRef}
        id={dialogId}
        className={dialogClassName}
        style={dialogStyle}
        role="dialog"
        aria-modal="true"
        aria-labelledby={ariaLabelledBy}
        aria-describedby={ariaDescribedBy}
        aria-label={ariaLabel}
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
      >
        {children}
      </div>
    </div>
  );
}
