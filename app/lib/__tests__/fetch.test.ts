import { afterEach, describe, expect, it, vi } from "vitest";
import {
  FetchTimeoutError,
  fetchWithTimeout,
  getFriendlyFetchErrorMessage,
  isAbortOrTimeoutError,
  isColdStartLikely,
} from "../fetch";

describe("fetchWithTimeout", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it("returns the fetch response when it settles before timeout", async () => {
    const mockResponse = new Response(JSON.stringify({ ok: true }), { status: 200 });
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(mockResponse);

    const res = await fetchWithTimeout("https://example.com/api/health/live", {}, 1000);
    expect(res.status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const callInit = fetchSpy.mock.calls[0]?.[1];
    expect(callInit?.signal).toBeInstanceOf(AbortSignal);
  });

  it("throws FetchTimeoutError when the request exceeds timeoutMs", async () => {
    vi.useFakeTimers();
    vi.spyOn(globalThis, "fetch").mockImplementation((_url, init) => {
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(init.signal?.reason ?? new Error("aborted"));
        });
      });
    });

    const promise = fetchWithTimeout("https://example.com/slow", {}, 8500);
    const expectation = expect(promise).rejects.toBeInstanceOf(FetchTimeoutError);
    await vi.advanceTimersByTimeAsync(8500);
    await expectation;
  });

  it("detects cold-start likelihood on slow failures and formats friendly copy", () => {
    const timeoutErr = new FetchTimeoutError(10_000);
    expect(isAbortOrTimeoutError(timeoutErr)).toBe(true);
    expect(isColdStartLikely(timeoutErr, 10_000)).toBe(true);
    expect(getFriendlyFetchErrorMessage(timeoutErr, 10_000)).toMatch(/wake up/i);

    const networkErr = new TypeError("Failed to fetch");
    expect(isColdStartLikely(networkErr, 9_000)).toBe(true);
    expect(getFriendlyFetchErrorMessage(networkErr, 9_000)).toMatch(/cold start/i);

    expect(isColdStartLikely(networkErr, 200)).toBe(false);
    expect(getFriendlyFetchErrorMessage(networkErr, 200, "Fallback")).toBe("Fallback");
  });

  it("respects an already-aborted caller signal without calling fetch", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const controller = new AbortController();
    controller.abort(new DOMException("Cancelled", "AbortError"));

    await expect(
      fetchWithTimeout("https://example.com/cancelled", { signal: controller.signal }, 5000),
    ).rejects.toThrow();
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
