import { describe, expect, it, vi } from "vitest";
import {
  REDUCED_MOTION_QUERY,
  SAVINGS_COUNTER_FINAL_TEXT,
  TERMINAL_LINES,
  createCompletedTerminalProgress,
  createInitialTerminalProgress,
  createMountedTerminalProgress,
  getReducedMotionMatches,
  isTerminalComplete,
  shouldAnimateSavingsCounter,
  stepTerminalProgress,
  subscribeReducedMotion,
  type MediaQueryListLike,
  type TerminalLine,
} from "../motion";

describe("terminal motion helpers", () => {
  const sampleLines: TerminalLine[] = [
    { t: "dim", s: "hi" },
    { t: "green", s: "ok" },
  ];

  it("initializes and completes terminal progress accurately", () => {
    const initial = createInitialTerminalProgress();
    expect(initial).toEqual({ li: 0, ci: 0, done: [] });
    expect(isTerminalComplete(initial, sampleLines.length)).toBe(false);

    const completed = createCompletedTerminalProgress(TERMINAL_LINES);
    expect(completed.li).toBe(20);
    expect(completed.done).toHaveLength(20);
    expect(isTerminalComplete(completed, TERMINAL_LINES.length)).toBe(true);
  });

  it("steps character-by-character and resumes from the exact paused character", () => {
    let progress = createInitialTerminalProgress();

    // First char step (ci: 0 -> 1) renders empty partial with cursor and 55ms delay
    const step0 = stepTerminalProgress(progress, sampleLines);
    expect(step0.partialLine).toEqual({ t: "dim", s: "", showCursor: true });
    expect(step0.delayMs).toBe(55);
    expect(step0.completed).toBe(false);
    progress = step0.next;

    // Pause happens here at { li: 0, ci: 1, done: [] }
    expect(progress).toEqual({ li: 0, ci: 1, done: [] });

    // Resuming continues from exact paused character index (ci: 1 -> 2)
    const step1 = stepTerminalProgress(progress, sampleLines);
    expect(step1.partialLine).toEqual({ t: "dim", s: "h", showCursor: true });
    expect(step1.delayMs).toBe(13);
    progress = step1.next;

    // Final char of line 0 hides cursor
    const step2 = stepTerminalProgress(progress, sampleLines);
    expect(step2.partialLine).toEqual({ t: "dim", s: "hi", showCursor: false });
    expect(step2.delayMs).toBe(13);
    progress = step2.next;

    // Commit line 0 and advance to line 1 with 70ms inter-line delay
    const commit0 = stepTerminalProgress(progress, sampleLines);
    expect(commit0.partialLine).toBeNull();
    expect(commit0.delayMs).toBe(70);
    expect(commit0.completed).toBe(false);
    expect(commit0.next).toEqual({ li: 1, ci: 0, done: [sampleLines[0]] });
    progress = commit0.next;

    // Finish line 1
    progress = stepTerminalProgress(progress, sampleLines).next; // ""
    progress = stepTerminalProgress(progress, sampleLines).next; // "o"
    progress = stepTerminalProgress(progress, sampleLines).next; // "ok"
    const finalCommit = stepTerminalProgress(progress, sampleLines);
    expect(finalCommit.completed).toBe(true);
    expect(finalCommit.delayMs).toBe(0);
    expect(finalCommit.next.done).toEqual(sampleLines);
    expect(isTerminalComplete(finalCommit.next, sampleLines.length)).toBe(true);

    // Calling stepTerminalProgress after completion is a safe no-op
    const afterDone = stepTerminalProgress(finalCommit.next, sampleLines);
    expect(afterDone.completed).toBe(true);
    expect(afterDone.partialLine).toBeNull();
    expect(afterDone.next).toBe(finalCommit.next);
  });

  it("can drive all 20 default TERMINAL_LINES to completion", () => {
    let progress = createInitialTerminalProgress();
    let steps = 0;
    while (!isTerminalComplete(progress, TERMINAL_LINES.length) && steps < 5000) {
      progress = stepTerminalProgress(progress, TERMINAL_LINES).next;
      steps++;
    }
    expect(isTerminalComplete(progress, TERMINAL_LINES.length)).toBe(true);
    expect(progress.done).toEqual(TERMINAL_LINES);
  });

  it("mounts with the first status line immediately visible and completes remaining lines", () => {
    const mounted = createMountedTerminalProgress(sampleLines);
    expect(mounted).toEqual({ li: 1, ci: 0, done: [sampleLines[0]] });
    expect(createMountedTerminalProgress([])).toEqual({ li: 0, ci: 0, done: [] });

    let progress = createMountedTerminalProgress(TERMINAL_LINES);
    expect(progress.done).toEqual([TERMINAL_LINES[0]]);
    expect(progress.li).toBe(1);

    let steps = 0;
    while (!isTerminalComplete(progress, TERMINAL_LINES.length) && steps < 5000) {
      progress = stepTerminalProgress(progress, TERMINAL_LINES).next;
      steps++;
    }
    expect(isTerminalComplete(progress, TERMINAL_LINES.length)).toBe(true);
    expect(progress.done).toEqual(TERMINAL_LINES);
  });
});

describe("reduced-motion helpers", () => {
  it("guards savings counter animation when reduced motion is enabled", () => {
    expect(shouldAnimateSavingsCounter(false)).toBe(true);
    expect(shouldAnimateSavingsCounter(true)).toBe(false);
    expect(SAVINGS_COUNTER_FINAL_TEXT).toBe("13+");
  });

  it("reads reduced-motion match state safely", () => {
    expect(getReducedMotionMatches(null)).toBe(false);
    expect(getReducedMotionMatches({})).toBe(false);
    expect(
      getReducedMotionMatches({
        matchMedia: (query) => {
          expect(query).toBe(REDUCED_MOTION_QUERY);
          return { matches: true };
        },
      }),
    ).toBe(true);
  });

  it("subscribes using addEventListener and unsubscribes cleanly", () => {
    let listener: ((event: MediaQueryListEvent) => void) | undefined;
    const addEventListener = vi.fn(
      (_type: "change", cb: (event: MediaQueryListEvent) => void) => {
        listener = cb;
      },
    );
    const removeEventListener = vi.fn();
    const mql: MediaQueryListLike = {
      matches: false,
      addEventListener,
      removeEventListener,
    };

    const onChange = vi.fn();
    const unsubscribe = subscribeReducedMotion(onChange, {
      matchMedia: () => mql,
    });

    expect(addEventListener).toHaveBeenCalledTimes(1);
    listener?.({ matches: true } as MediaQueryListEvent);
    expect(onChange).toHaveBeenCalledWith(true);

    unsubscribe();
    expect(removeEventListener).toHaveBeenCalledTimes(1);
  });

  it("falls back to legacy addListener/removeListener when addEventListener is unavailable", () => {
    let listener: ((event: MediaQueryListEvent) => void) | undefined;
    const addListener = vi.fn((cb: (event: MediaQueryListEvent) => void) => {
      listener = cb;
    });
    const removeListener = vi.fn();
    const mql: MediaQueryListLike = {
      matches: false,
      addListener,
      removeListener,
    };

    const onChange = vi.fn();
    const unsubscribe = subscribeReducedMotion(onChange, {
      matchMedia: () => mql,
    });

    expect(addListener).toHaveBeenCalledTimes(1);
    listener?.({ matches: true } as MediaQueryListEvent);
    expect(onChange).toHaveBeenCalledWith(true);

    unsubscribe();
    expect(removeListener).toHaveBeenCalledTimes(1);
  });
});
