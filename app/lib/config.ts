// Configuration utility for API endpoints
const rawApiUrl = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
const API_URL = rawApiUrl.endsWith('/') ? rawApiUrl.slice(0, -1) : rawApiUrl;

export const api = {
  baseURL: API_URL,
  endpoints: {
    userSync: `${API_URL}/api/user/sync`,
    meBootstrap: `${API_URL}/api/me/bootstrap`,
    healthTiming: `${API_URL}/api/health/timing`,
    analyze: `${API_URL}/api/analyze`,
    execute: `${API_URL}/api/execute`,
    alertsConfig: `${API_URL}/api/alerts/config`,
    alertsEvaluate: `${API_URL}/api/alerts/evaluate`,
    alertsTriggered: `${API_URL}/api/alerts/triggered`,
    actionLogs: `${API_URL}/api/action-logs`,
    executionLogs: `${API_URL}/api/logs/execution`,
    infrastructureLogs: `${API_URL}/api/logs/infrastructure`,
    generateIAMPolicy: `${API_URL}/api/generate-iam-policy`,
    humanize: `${API_URL}/api/humanize`,
    buyCredits: `${API_URL}/api/user/credits/buy`,
    verifyPayment: `${API_URL}/api/user/verify-payment`,
    awsOnboarding: `${API_URL}/api/aws/onboarding`,
    awsConnection: `${API_URL}/api/aws/connection`,
    awsConnectionDefault: (id: number) => `${API_URL}/api/aws/connection/${id}/default`,
    scansDrift: `${API_URL}/api/scans/drift`,
    dodoCheckout: `${API_URL}/api/payments/dodo/checkout`,
    iamLeastPrivilege: `${API_URL}/api/iam/least-privilege`,
    notifications: `${API_URL}/api/integrations/notifications`,
    notificationsDigest: `${API_URL}/api/integrations/notifications/digest`,
    githubPr: `${API_URL}/api/integrations/github/pr`,
    auditReport: `${API_URL}/api/reports/audit`,
  },
};

export const isDevelopment = process.env.NODE_ENV === 'development';

// Utility function to log only in development
export const devLog = (message: string, data?: unknown) => {
  if (isDevelopment) {
    console.log(message, data || '');
  }
};

export const devError = (message: string, error?: unknown) => {
  if (isDevelopment) {
    console.error(message, error || '');
  }
};

/**
 * Read the error message out of a failed response.
 *
 * Calling `response.json()` unconditionally throws when the body is not JSON,
 * which happens for gateway timeouts and proxy errors -- the parse error then
 * replaced the real failure with a confusing one.
 */
export async function extractErrorMessage(response: Response, fallback: string): Promise<string> {
  try {
    const text = await response.text();
    if (!text) return fallback;

    try {
      const data = JSON.parse(text);
      const detail = data?.detail ?? data?.message;

      if (typeof detail === 'string') return detail;
      // Structured API errors: { code, message }
      if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
        const message = (detail as { message?: unknown }).message;
        if (typeof message === 'string' && message.trim()) return message;
      }
      // FastAPI validation errors arrive as a list of field descriptors.
      if (Array.isArray(detail)) {
        const parts = detail
          .map((item) => {
            const field = Array.isArray(item?.loc) ? item.loc[item.loc.length - 1] : undefined;
            return field ? `${field}: ${item?.msg}` : item?.msg;
          })
          .filter(Boolean);
        if (parts.length) return parts.join('; ');
      }
      return fallback;
    } catch {
      return response.status >= 500 ? fallback : text.slice(0, 300);
    }
  } catch {
    return fallback;
  }
}

/**
 * True only when the user has exhausted *Tuff* credits — never when the
 * upstream AI provider (OpenRouter/Groq) is out of key credits.
 */
export function isTuffCreditsExhausted(status: number, detail: unknown): boolean {
  if (status !== 402) return false;

  if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
    const code = (detail as { code?: unknown }).code;
    if (code === 'TUFF_CREDITS_EXHAUSTED') return true;
    // Structured body but wrong/missing code → do not open Upgrade.
    if (typeof code === 'string' && code.length > 0) return false;
  }

  const text =
    typeof detail === 'string'
      ? detail
      : detail && typeof detail === 'object' && !Array.isArray(detail)
        ? String((detail as { message?: unknown }).message ?? '')
        : '';

  // Legacy string-only 402 from older backends.
  return /TUFF_CREDITS_EXHAUSTED|free AI credits|Upgrade to Pro to continue analysing/i.test(
    text,
  );
}

/**
 * True when the user reached their plan's saved AWS account quota.
 */
export function isTuffAccountLimitReached(status: number, detail: unknown): boolean {
  if (status !== 402) return false;

  if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
    const code = (detail as { code?: unknown }).code;
    if (code === 'TUFF_ACCOUNT_LIMIT_REACHED') return true;
  }

  const text =
    typeof detail === 'string'
      ? detail
      : detail && typeof detail === 'object' && !Array.isArray(detail)
        ? String((detail as { message?: unknown }).message ?? '')
        : '';

  return /TUFF_ACCOUNT_LIMIT_REACHED/i.test(text);
}

/** Parse FastAPI `detail` (string | object | list) from a raw response body. */
export function parseErrorDetail(bodyText: string): unknown {
  try {
    const parsed = JSON.parse(bodyText);
    return parsed?.detail ?? parsed?.message ?? bodyText;
  } catch {
    return bodyText;
  }
}

/** Friendly copy for transport-level failures, where there is no response. */
export function networkErrorMessage(): string {
  return 'Could not reach the Tuff API. Check your connection and that the backend is running.';
}
