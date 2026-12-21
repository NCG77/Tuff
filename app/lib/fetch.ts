/**
 * Shared fetch wrapper with AbortController timeout and friendly cold-start
 * detection for Render Free / Neon serverless wake-up latency.
 */

export const DEFAULT_FETCH_TIMEOUT_MS = 30_000;
export const COLD_START_HINT_MS = 8_000;

export class FetchTimeoutError extends Error {
  public readonly timeoutMs: number;
  public readonly isColdStartLikely: boolean;

  constructor(timeoutMs: number, message?: string) {
    const isColdStartLikely = timeoutMs >= COLD_START_HINT_MS;
    super(
      message ??
        (isColdStartLikely
          ? "The service is taking longer than usual to wake up. Please try again in a few seconds."
          : `Request timed out after ${Math.round(timeoutMs / 1000)}s.`),
    );
    this.name = "FetchTimeoutError";
    this.timeoutMs = timeoutMs;
    this.isColdStartLikely = isColdStartLikely;
  }
}

export function isAbortOrTimeoutError(error: unknown): boolean {
  if (error instanceof FetchTimeoutError) return true;
  if (!error || typeof error !== "object") return false;
  const name = (error as { name?: unknown }).name;
  return name === "AbortError" || name === "TimeoutError";
}

export function isColdStartLikely(error: unknown, elapsedMs: number): boolean {
  if (error instanceof FetchTimeoutError) return error.isColdStartLikely;
  if (elapsedMs >= COLD_START_HINT_MS) return true;
  if (!error || typeof error !== "object") return false;
  const message = String((error as { message?: unknown }).message ?? "");
  return /failed to fetch|networkerror|load failed|timeout/i.test(message) && elapsedMs >= 5_000;
}

export function getFriendlyFetchErrorMessage(
  error: unknown,
  elapsedMs: number,
  fallback = "We couldn't reach Tuff right now. Please try again in a moment.",
): string {
  if (error instanceof FetchTimeoutError) {
    return error.message;
  }
  if (isColdStartLikely(error, elapsedMs)) {
    return "The backend appears to be waking from sleep (cold start). Please wait a few seconds and retry.";
  }
  if (isAbortOrTimeoutError(error)) {
    return "The request was cancelled or timed out. Please try again.";
  }
  return fallback;
}

/**
 * Execute `fetch` with a hard timeout via AbortController while still
 * honoring any caller-supplied `init.signal`.
 */
export async function fetchWithTimeout(
  input: RequestInfo | URL,
  init: RequestInit = {},
  timeoutMs: number = DEFAULT_FETCH_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  let timedOut = false;

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new FetchTimeoutError(timeoutMs));
  }, timeoutMs);

  const callerSignal = init.signal;
  const onCallerAbort = () => {
    controller.abort(callerSignal?.reason);
  };

  if (callerSignal) {
    if (callerSignal.aborted) {
      clearTimeout(timer);
      throw callerSignal.reason ?? new DOMException("The operation was aborted.", "AbortError");
    }
    callerSignal.addEventListener("abort", onCallerAbort, { once: true });
  }

  try {
    return await fetch(input, {
      ...init,
      signal: controller.signal,
    });
  } catch (error) {
    if (timedOut) {
      throw new FetchTimeoutError(timeoutMs);
    }
    throw error;
  } finally {
    clearTimeout(timer);
    if (callerSignal) {
      callerSignal.removeEventListener("abort", onCallerAbort);
    }
  }
}
