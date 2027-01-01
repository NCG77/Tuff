import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";

export type LoaderResult<T> =
  | { ok: true; data: T }
  | { ok: false; aborted: true }
  | { ok: false; aborted: false; error: string };

export interface BootstrapAlertsPayload {
  alerts?: {
    configs?: Record<string, unknown>[];
    triggered?: Record<string, unknown>[];
  };
  timing_ms?: number;
}

export interface BootstrapLogsPayload {
  logs?: Record<string, unknown>[];
  timing_ms?: number;
}

export async function fetchBootstrapAlerts(
  token: string,
  signal?: AbortSignal,
): Promise<LoaderResult<BootstrapAlertsPayload>> {
  try {
    const res = await fetch(`${api.endpoints.meBootstrap}?include=alerts`, {
      signal,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
    });
    if (signal?.aborted) return { ok: false, aborted: true };
    if (!res.ok) {
      const error = await extractErrorMessage(res, "Could not load your alerts.");
      if (signal?.aborted) return { ok: false, aborted: true };
      return { ok: false, aborted: false, error };
    }
    const data = (await res.json()) as BootstrapAlertsPayload;
    if (signal?.aborted) return { ok: false, aborted: true };
    return { ok: true, data };
  } catch (err) {
    if (signal?.aborted) return { ok: false, aborted: true };
    return {
      ok: false,
      aborted: false,
      error: err instanceof SyntaxError ? "Could not load your alerts." : networkErrorMessage(),
    };
  }
}

export async function fetchBootstrapLogs(
  token: string,
  signal?: AbortSignal,
): Promise<LoaderResult<BootstrapLogsPayload>> {
  try {
    const res = await fetch(`${api.endpoints.meBootstrap}?include=logs`, {
      signal,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
    });
    if (signal?.aborted) return { ok: false, aborted: true };
    if (!res.ok) {
      const error = await extractErrorMessage(res, "Could not load your action history.");
      if (signal?.aborted) return { ok: false, aborted: true };
      return { ok: false, aborted: false, error };
    }
    const data = (await res.json()) as BootstrapLogsPayload;
    if (signal?.aborted) return { ok: false, aborted: true };
    return { ok: true, data };
  } catch (err) {
    if (signal?.aborted) return { ok: false, aborted: true };
    return {
      ok: false,
      aborted: false,
      error:
        err instanceof SyntaxError ? "Could not load your action history." : networkErrorMessage(),
    };
  }
}
