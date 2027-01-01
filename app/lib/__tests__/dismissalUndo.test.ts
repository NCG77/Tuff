import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createDismissalUndoController,
  DISMISS_UNDO_WINDOW_MS,
} from "../dismissalUndo";

describe("createDismissalUndoController", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("delays onCommit until the undo window elapses", () => {
    const onCommit = vi.fn();
    const onChange = vi.fn();
    const controller = createDismissalUndoController({
      windowMs: DISMISS_UNDO_WINDOW_MS,
      onCommit,
      onChange,
    });

    controller.schedule("uid-1", { id: "i-111" });
    expect(controller.getPending()).toEqual({ uid: "uid-1", item: { id: "i-111" } });
    expect(onCommit).not.toHaveBeenCalled();

    vi.advanceTimersByTime(DISMISS_UNDO_WINDOW_MS - 1);
    expect(onCommit).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1);
    expect(onCommit).toHaveBeenCalledTimes(1);
    expect(onCommit).toHaveBeenCalledWith({ uid: "uid-1", item: { id: "i-111" } });
    expect(controller.getPending()).toBeNull();
  });

  it("cancels the pending commit when undo is called within the window", () => {
    const onCommit = vi.fn();
    const onUndo = vi.fn();
    const controller = createDismissalUndoController({
      windowMs: 5000,
      onCommit,
      onUndo,
    });

    controller.schedule("uid-1", { id: "i-111" });
    vi.advanceTimersByTime(2000);

    const undone = controller.undo();
    expect(undone).toEqual({ uid: "uid-1", item: { id: "i-111" } });
    expect(onUndo).toHaveBeenCalledWith({ uid: "uid-1", item: { id: "i-111" } });
    expect(controller.getPending()).toBeNull();

    vi.advanceTimersByTime(10000);
    expect(onCommit).not.toHaveBeenCalled();
  });

  it("flushes the previous pending dismissal immediately when another finding is dismissed", () => {
    const onCommit = vi.fn();
    const controller = createDismissalUndoController({
      windowMs: 5000,
      onCommit,
    });

    controller.schedule("uid-1", { id: "i-111" });
    vi.advanceTimersByTime(1500);
    controller.schedule("uid-2", { id: "i-222" });

    expect(onCommit).toHaveBeenCalledTimes(1);
    expect(onCommit).toHaveBeenCalledWith({ uid: "uid-1", item: { id: "i-111" } });
    expect(controller.getPending()).toEqual({ uid: "uid-2", item: { id: "i-222" } });

    // Undoing the second finding leaves only the first committed.
    controller.undo();
    vi.advanceTimersByTime(10000);
    expect(onCommit).toHaveBeenCalledTimes(1);
  });

  it("flushes cleanly on unmount/dispose without duplicate commits", () => {
    const onCommit = vi.fn();
    const controller = createDismissalUndoController({
      windowMs: 5000,
      onCommit,
    });

    controller.schedule("uid-1", { id: "i-111" });
    controller.flush();

    expect(onCommit).toHaveBeenCalledTimes(1);
    expect(onCommit).toHaveBeenCalledWith({ uid: "uid-1", item: { id: "i-111" } });
    expect(controller.getPending()).toBeNull();

    // Advancing timers and calling flush again must be no-ops.
    vi.advanceTimersByTime(10000);
    controller.flush();
    expect(onCommit).toHaveBeenCalledTimes(1);
  });
});
