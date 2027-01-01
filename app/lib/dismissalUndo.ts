export const DISMISS_UNDO_WINDOW_MS = 5000;

export interface PendingDismissal<T> {
  uid: string;
  item: T;
}

export interface DismissalUndoControllerOptions<T> {
  windowMs?: number;
  onCommit: (pending: PendingDismissal<T>) => void;
  onUndo?: (pending: PendingDismissal<T>) => void;
  onChange?: (pending: PendingDismissal<T> | null) => void;
}

export interface DismissalUndoController<T> {
  /** Schedule a dismissal with an undo window; flushes any prior pending dismissal first. */
  schedule: (uid: string, item: T) => void;
  /** Cancel the active undo timer and restore the pending dismissal without committing. */
  undo: () => PendingDismissal<T> | null;
  /** Immediately commit any pending dismissal and clear its timer. */
  flush: () => void;
  /** Return the currently pending dismissal, if any. */
  getPending: () => PendingDismissal<T> | null;
}

/**
 * Coordinates a single active dismissal undo window.
 *
 * Ensures at most one pending timer exists at a time: dismissing another item
 * or leaving the page flushes the previous pending dismissal cleanly so no
 * timers leak and no audit logs are dropped.
 */
export function createDismissalUndoController<T>({
  windowMs = DISMISS_UNDO_WINDOW_MS,
  onCommit,
  onUndo,
  onChange,
}: DismissalUndoControllerOptions<T>): DismissalUndoController<T> {
  let pending: PendingDismissal<T> | null = null;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const clearTimer = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };

  const flush = () => {
    clearTimer();
    if (!pending) return;
    const current = pending;
    pending = null;
    onChange?.(null);
    onCommit(current);
  };

  const schedule = (uid: string, item: T) => {
    if (pending) {
      flush();
    }
    const next: PendingDismissal<T> = { uid, item };
    pending = next;
    onChange?.(next);
    timer = setTimeout(() => {
      timer = null;
      if (pending !== next) return;
      pending = null;
      onChange?.(null);
      onCommit(next);
    }, windowMs);
  };

  const undo = (): PendingDismissal<T> | null => {
    clearTimer();
    if (!pending) return null;
    const current = pending;
    pending = null;
    onChange?.(null);
    onUndo?.(current);
    return current;
  };

  const getPending = () => pending;

  return { schedule, undo, flush, getPending };
}
