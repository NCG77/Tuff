"use client";

import { useId, useRef } from "react";
import AccessibleDialog from "@/app/components/AccessibleDialog";
import styles from "@/app/src/(auth)/main_page/page.module.css";

export interface ConfirmDestructiveDialogProps {
  isOpen: boolean;
  title: string;
  targetSummary: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  isConfirming?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

/**
 * Reusable accessible confirmation dialog for permanent destructive actions.
 *
 * Focuses the Cancel button on open so accidental Enter presses cannot trigger
 * permanent deletions, traps focus, closes on Escape, and restores focus to the
 * trigger button on close via {@link AccessibleDialog}.
 */
export default function ConfirmDestructiveDialog({
  isOpen,
  title,
  targetSummary,
  description,
  confirmLabel = "Delete",
  cancelLabel = "Cancel",
  isConfirming = false,
  onConfirm,
  onCancel,
}: ConfirmDestructiveDialogProps) {
  const titleId = useId();
  const descriptionId = useId();
  const cancelButtonRef = useRef<HTMLButtonElement | null>(null);

  return (
    <AccessibleDialog
      isOpen={isOpen}
      onClose={isConfirming ? () => {} : onCancel}
      ariaLabelledBy={titleId}
      ariaDescribedBy={descriptionId}
      backdropClassName={styles.confirmOverlay}
      dialogClassName={styles.confirmDialog}
      closeOnBackdropClick={!isConfirming}
      closeOnEscape={!isConfirming}
      lockBodyScroll
      initialFocusRef={cancelButtonRef}
    >
      <h3 id={titleId} className={styles.confirmTitle}>
        {title}
      </h3>
      {targetSummary && (
        <div className={styles.confirmTargetSummary} title={targetSummary}>
          {targetSummary}
        </div>
      )}
      <p id={descriptionId} className={styles.confirmMessage}>
        {description}
      </p>
      <div className={styles.confirmActions}>
        <button
          ref={cancelButtonRef}
          type="button"
          onClick={onCancel}
          disabled={isConfirming}
          className={styles.confirmCancelBtn}
        >
          {cancelLabel}
        </button>
        <button
          type="button"
          onClick={onConfirm}
          disabled={isConfirming}
          className={styles.confirmProceedBtn}
        >
          {isConfirming ? "Removing…" : confirmLabel}
        </button>
      </div>
    </AccessibleDialog>
  );
}
