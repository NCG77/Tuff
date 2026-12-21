import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearDashboardCache,
  DASHBOARD_CACHE_TTL_MS,
  readDashboardCache,
  writeDashboardCache,
} from "../sessionCache";

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
  };
}

describe("sessionCache", () => {
  let mockStorage: Storage;

  beforeEach(() => {
    mockStorage = createMemoryStorage();
    vi.stubGlobal("window", {});
    vi.stubGlobal("sessionStorage", mockStorage);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("writes and reads typed data within TTL window", () => {
    writeDashboardCache("user-1", "profile", { tier: "indie", credits: 100 });
    expect(readDashboardCache<{ tier: string; credits: number }>("user-1", "profile")).toEqual({
      tier: "indie",
      credits: 100,
    });
    expect(readDashboardCache("user-2", "profile")).toBeNull();
  });

  it("expires and evicts entries past DASHBOARD_CACHE_TTL_MS", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-06-01T00:00:00Z"));
    writeDashboardCache("user-1", "alerts", { configs: [] });

    vi.advanceTimersByTime(DASHBOARD_CACHE_TTL_MS + 1);
    expect(readDashboardCache("user-1", "alerts")).toBeNull();
    expect(mockStorage.length).toBe(0);
  });

  it("ignores corrupted JSON safely", () => {
    mockStorage.setItem("tuff:dash:user-1:logs", "{bad json");
    expect(readDashboardCache("user-1", "logs")).toBeNull();
  });

  it("clears only matching user entries or all dashboard entries", () => {
    writeDashboardCache("user-1", "profile", { a: 1 });
    writeDashboardCache("user-1", "logs", [1, 2]);
    writeDashboardCache("user-2", "profile", { b: 2 });
    mockStorage.setItem("unrelated:key", "keep");

    clearDashboardCache("user-1");
    expect(readDashboardCache("user-1", "profile")).toBeNull();
    expect(readDashboardCache("user-1", "logs")).toBeNull();
    expect(readDashboardCache("user-2", "profile")).toEqual({ b: 2 });
    expect(mockStorage.getItem("unrelated:key")).toBe("keep");

    clearDashboardCache();
    expect(readDashboardCache("user-2", "profile")).toBeNull();
    expect(mockStorage.getItem("unrelated:key")).toBe("keep");
  });

  it("returns null safely when window is undefined (SSR)", () => {
    vi.unstubAllGlobals();
    expect(() => writeDashboardCache("u", "s", { ok: true })).not.toThrow();
    expect(readDashboardCache("u", "s")).toBeNull();
    expect(() => clearDashboardCache("u")).not.toThrow();
  });
});
