"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

export const DEFAULT_ANNOUNCE_DEBOUNCE_MS = 100;
export const DEFAULT_ANNOUNCE_CLEAR_DELAY_MS = 30;

export interface LiveAnnouncerContextValue {
  /** Politely announce a dynamic status message to assistive technologies. */
  announce: (message: string) => void;
}

const LiveAnnouncerContext = createContext<LiveAnnouncerContextValue>({
  announce: () => {},
});

export interface AnnouncementSchedulerOptions {
  debounceMs?: number;
  clearDelayMs?: number;
  onUpdate: (message: string) => void;
}

export interface AnnouncementScheduler {
  announce: (message: string) => void;
  cancel: () => void;
}

/**
 * Schedules polite live-region updates with burst debouncing and a brief
 * clear-then-write cycle so repeated identical messages are reliably
 * re-announced by NVDA, JAWS, and VoiceOver.
 */
export function createAnnouncementScheduler({
  debounceMs = DEFAULT_ANNOUNCE_DEBOUNCE_MS,
  clearDelayMs = DEFAULT_ANNOUNCE_CLEAR_DELAY_MS,
  onUpdate,
}: AnnouncementSchedulerOptions): AnnouncementScheduler {
  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let clearTimer: ReturnType<typeof setTimeout> | null = null;

  const cancel = () => {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (clearTimer !== null) {
      clearTimeout(clearTimer);
      clearTimer = null;
    }
  };

  const announce = (rawMessage: string) => {
    const trimmed = rawMessage.trim();
    if (!trimmed) return;

    cancel();

    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      // Clear first so consecutive identical announcements still mutate the DOM.
      onUpdate("");
      clearTimer = setTimeout(() => {
        clearTimer = null;
        onUpdate(trimmed);
      }, clearDelayMs);
    }, debounceMs);
  };

  return { announce, cancel };
}

/**
 * Mounts a single persistent visually hidden polite live region (`role="status"`)
 * at the application root so assistive technologies reliably detect dynamic updates.
 */
export function LiveAnnouncerProvider({ children }: { children: ReactNode }) {
  const [message, setMessage] = useState("");
  const schedulerRef = useRef<AnnouncementScheduler | null>(null);

  useEffect(() => {
    const scheduler = createAnnouncementScheduler({
      onUpdate: setMessage,
    });
    schedulerRef.current = scheduler;
    return () => {
      scheduler.cancel();
      if (schedulerRef.current === scheduler) {
        schedulerRef.current = null;
      }
    };
  }, []);

  const announce = useCallback((nextMessage: string) => {
    schedulerRef.current?.announce(nextMessage);
  }, []);

  const contextValue = useMemo(() => ({ announce }), [announce]);

  return (
    <LiveAnnouncerContext.Provider value={contextValue}>
      {children}
      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className="sr-only"
        data-live-announcer="true"
      >
        {message}
      </div>
    </LiveAnnouncerContext.Provider>
  );
}

/**
 * Returns the shared polite `announce` function from {@link LiveAnnouncerProvider}.
 */
export function useLiveAnnouncer(): LiveAnnouncerContextValue {
  return useContext(LiveAnnouncerContext);
}
