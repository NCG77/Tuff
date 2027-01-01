import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createAnnouncementScheduler,
  DEFAULT_ANNOUNCE_CLEAR_DELAY_MS,
  DEFAULT_ANNOUNCE_DEBOUNCE_MS,
} from "../LiveAnnouncerContext";

describe("createAnnouncementScheduler", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("clears the live region before writing a message so repeated identical announcements fire", () => {
    const updates: string[] = [];
    const scheduler = createAnnouncementScheduler({
      onUpdate: (msg) => updates.push(msg),
    });

    scheduler.announce("Terraform HCL copied to clipboard");
    expect(updates).toEqual([]);

    vi.advanceTimersByTime(DEFAULT_ANNOUNCE_DEBOUNCE_MS);
    expect(updates).toEqual([""]);

    vi.advanceTimersByTime(DEFAULT_ANNOUNCE_CLEAR_DELAY_MS);
    expect(updates).toEqual(["", "Terraform HCL copied to clipboard"]);

    // Second identical announcement must also clear first, then write the same text.
    scheduler.announce("Terraform HCL copied to clipboard");
    vi.advanceTimersByTime(DEFAULT_ANNOUNCE_DEBOUNCE_MS);
    expect(updates).toEqual(["", "Terraform HCL copied to clipboard", ""]);

    vi.advanceTimersByTime(DEFAULT_ANNOUNCE_CLEAR_DELAY_MS);
    expect(updates).toEqual([
      "",
      "Terraform HCL copied to clipboard",
      "",
      "Terraform HCL copied to clipboard",
    ]);
  });

  it("debounces rapid bursts so only the latest announcement is delivered", () => {
    const updates: string[] = [];
    const scheduler = createAnnouncementScheduler({
      onUpdate: (msg) => updates.push(msg),
    });

    scheduler.announce("First message");
    vi.advanceTimersByTime(DEFAULT_ANNOUNCE_DEBOUNCE_MS / 2);
    scheduler.announce("Second message");
    vi.advanceTimersByTime(DEFAULT_ANNOUNCE_DEBOUNCE_MS / 2);
    scheduler.announce("Final message");

    vi.advanceTimersByTime(DEFAULT_ANNOUNCE_DEBOUNCE_MS + DEFAULT_ANNOUNCE_CLEAR_DELAY_MS);
    expect(updates).toEqual(["", "Final message"]);
  });

  it("ignores blank messages and cancels pending timers cleanly", () => {
    const updates: string[] = [];
    const scheduler = createAnnouncementScheduler({
      onUpdate: (msg) => updates.push(msg),
    });

    scheduler.announce("   ");
    vi.advanceTimersByTime(500);
    expect(updates).toEqual([]);

    scheduler.announce("Pending message");
    scheduler.cancel();
    vi.advanceTimersByTime(500);
    expect(updates).toEqual([]);
  });
});
