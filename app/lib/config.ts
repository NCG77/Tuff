// Configuration utility for API endpoints
const rawApiUrl = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
const API_URL = rawApiUrl.endsWith('/') ? rawApiUrl.slice(0, -1) : rawApiUrl;

export const api = {
  baseURL: API_URL,
  endpoints: {
    userSync: `${API_URL}/api/user/sync`,
    meBootstrap: `${API_URL}/api/me/bootstrap`,
    healthTiming: `${API_URL}/api/health/timing`,
    healthLive: `${API_URL}/api/health/live`,
    analyze: `${API_URL}/api/analyze`,
    execute: `${API_URL}/api/execute`,
    executeConfirm: `${API_URL}/api/execute/confirm`,
    executeJob: (id: string) => `${API_URL}/api/execute/jobs/${encodeURIComponent(id)}`,
    alertsConfig: `${API_URL}/api/alerts/config`,
    alertsEvaluate: `${API_URL}/api/alerts/evaluate`,
    alertsTriggered: `${API_URL}/api/alerts/triggered`,
    actionLogs: `${API_URL}/api/action-logs`,
    executionLogs: `${API_URL}/api/logs/execution`,
    infrastructureLogs: `${API_URL}/api/logs/infrastructure`,
    generateIAMPolicy: `${API_URL}/api/generate-iam-policy`,
    humanize: `${API_URL}/api/humanize`,
    subscriptions: `${API_URL}/api/subscriptions`,
    subscriptionsUpgrade: `${API_URL}/api/subscriptions/upgrade`,
    subscriptionsScheduledChange: `${API_URL}/api/subscriptions/scheduled-change`,
    billingProfile: `${API_URL}/api/billing/profile`,
    billingInvoices: `${API_URL}/api/billing/invoices`,
    billingInvoicePdf: (id: string) =>
      `${API_URL}/api/billing/invoices/${encodeURIComponent(id)}/pdf`,
    billingPaymentMethod: `${API_URL}/api/billing/payment-method`,
    verifyPayment: `${API_URL}/api/user/verify-payment`,
    awsOnboarding: `${API_URL}/api/aws/onboarding`,
    awsConnection: `${API_URL}/api/aws/connection`,
    awsConnectionDefault: (id: number) => `${API_URL}/api/aws/connection/${id}/default`,
    awsWebhookToken: (id: number | string) =>
      `${API_URL}/api/aws/connection/${encodeURIComponent(String(id))}/webhook-token`,
    scansDrift: `${API_URL}/api/scans/drift`,
    schedules: `${API_URL}/api/schedules`,
    scheduleById: (id: number | string) => `${API_URL}/api/schedules/${encodeURIComponent(String(id))}`,
    portfolioSummary: `${API_URL}/api/portfolio/summary`,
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

const TECHNICAL_LEAK_PATTERN =
  /traceback|exception|sqlalchemy|psycopg|operationalerror|programmingerror|relation\s+"|column\s+"|syntax\s+error|<!doctype|<html\b|botocore|boto3|clienterror|nocredentialserror|partialcredentialserror|signaturedoesnotmatch|invalidclienttokenid|expiredtoken|unauthorizedoperation|endpointconnectionerror|connecttimeouterror|readtimeouterror|paramvalidationerror|assumerole|firebase_project_id|encryption_key|database_url|tuff_aws_account_id|tuff_cfn_template_url|razorpay_key_secret|razorpay_webhook_secret|next_public_razorpay|dodo_payments|openrouter_api_key|groq_api_key|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b|\bsk-[A-Za-z0-9_\-]{20,}\b|postgres(?:ql)?:\/\/|arn:aws[a-z-]*:iam::\d{12}:/i;

/**
 * Ensure an error string shown to non-technical users never exposes raw stack
 * traces, internal env var names, database details, HTML pages, or secrets.
 */
export function sanitizeErrorText(raw: string, fallback: string): string {
  const cleaned = (raw || '').trim();
  if (!cleaned) return fallback;

  // Map common technical AWS/auth failures to plain-English copy before dropping.
  if (/nocredentialserror|partialcredentialserror|unable to locate credentials/i.test(cleaned)) {
    return "Tuff's AWS connection service isn't finished being set up yet. Please try again later or contact support.";
  }
  if (/expiredtoken|invalidclienttokenid|signaturedoesnotmatch|invalidaccesskeyid|authfailure/i.test(cleaned)) {
    return 'Your AWS sign-in details appear invalid or expired. Please check your connection and try again.';
  }
  if (/accessdenied|unauthorizedoperation|not authorized to perform/i.test(cleaned)) {
    return "AWS didn't let Tuff perform this step. Double-check your AWS role permissions and External ID, then try again.";
  }
  if (/optinrequired|regiondisabledexception/i.test(cleaned)) {
    return "That AWS region isn't turned on for your account yet. Pick another region or enable it in AWS.";
  }
  if (/endpointconnectionerror|connecttimeouterror|readtimeouterror/i.test(cleaned)) {
    return "We couldn't reach AWS right now. Please check your connection and try again.";
  }
  if (/throttling|requestlimitexceeded|toomanyrequests/i.test(cleaned)) {
    return 'AWS is temporarily busy. Please wait a minute and try again.';
  }
  if (/firebase_project_id|encryption_key|database_url/i.test(cleaned)) {
    return 'This feature is temporarily unavailable while our service finishes setup. Please try again shortly.';
  }

  if (TECHNICAL_LEAK_PATTERN.test(cleaned)) {
    return fallback;
  }

  // Reject raw JSON objects/arrays and overly long noisy dumps.
  if ((cleaned.startsWith('{') && cleaned.endsWith('}')) || (cleaned.startsWith('[') && cleaned.endsWith(']'))) {
    return fallback;
  }

  return cleaned.length > 260 ? fallback : cleaned;
}

/**
 * Turn a failed HTTP response body (JSON or text) into safe, human-friendly copy.
 */
export function extractSafeErrorMessageFromBody(
  status: number,
  bodyText: string,
  fallback: string,
): string {
  if (status === 401) {
    return 'Your session has expired. Please sign in again.';
  }
  if (status === 429) {
    const retryText = bodyText && /retry in \d+s/i.test(bodyText)
      ? bodyText.match(/retry in \d+s/i)?.[0]
      : null;
    return retryText
      ? `You're making requests a bit too quickly. Please ${retryText}.`
      : 'Too many requests right now. Please wait a moment and try again.';
  }

  const trimmed = (bodyText || '').trim();
  if (!trimmed) return fallback;

  try {
    const data = JSON.parse(trimmed);
    const detail = data?.detail ?? data?.message;

    if (typeof detail === 'string') {
      return sanitizeErrorText(detail, fallback);
    }
    // Structured API errors: { code, message }
    if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
      const message = (detail as { message?: unknown }).message;
      if (typeof message === 'string' && message.trim()) {
        return sanitizeErrorText(message, fallback);
      }
    }
    // FastAPI validation errors arrive as a list of field descriptors.
    if (Array.isArray(detail)) {
      const parts = detail
        .map((item) => {
          const rawField = Array.isArray(item?.loc) ? String(item.loc[item.loc.length - 1] ?? '') : '';
          const label = rawField && !['body', 'query', 'path'].includes(rawField.toLowerCase())
            ? rawField.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
            : '';
          const msg = typeof item?.msg === 'string' ? item.msg.replace(/^Value error,\s*/i, '') : '';
          if (!msg) return '';
          return label ? `${label}: ${msg}` : msg;
        })
        .filter(Boolean);
      if (parts.length) {
        return sanitizeErrorText(parts.join('; '), fallback);
      }
    }
    return fallback;
  } catch {
    return status >= 500 ? fallback : sanitizeErrorText(trimmed, fallback);
  }
}

/**
 * Read a safe, human-friendly error message out of a failed response.
 *
 * Calling `response.json()` unconditionally throws when the body is not JSON,
 * which happens for gateway timeouts and proxy errors -- the parse error then
 * replaced the real failure with a confusing one.
 */
export async function extractErrorMessage(response: Response, fallback: string): Promise<string> {
  try {
    const text = await response.text();
    return extractSafeErrorMessageFromBody(response.status, text, fallback);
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

export interface FeatureUpgradeContext {
  feature?: string;
  featureLabel: string;
  requiredTier: 'indie' | 'startup' | 'agency';
  message: string;
}

const FEATURE_UPGRADE_METADATA: Record<
  string,
  { label: string; requiredTier: 'indie' | 'startup' | 'agency' }
> = {
  drift_history: { label: 'Scan-over-scan drift history', requiredTier: 'indie' },
  alerts: { label: 'Automated waste alerts', requiredTier: 'indie' },
  scheduled_scans: { label: 'Scheduled scans', requiredTier: 'indie' },
  notifications: { label: 'Slack, Discord & Email digests', requiredTier: 'indie' },
  destructive_remediation: { label: 'Confirmed destructive remediation', requiredTier: 'startup' },
  github_pr: { label: 'GitHub Fix-as-a-PR proposals', requiredTier: 'startup' },
  cloudtrail_iam: { label: 'CloudTrail least-privilege IAM', requiredTier: 'startup' },
  audit_reports: { label: 'Audit report exports', requiredTier: 'startup' },
  white_label_reports: { label: 'White-label branded reports', requiredTier: 'agency' },
  portfolio_rollup: { label: 'Cross-account portfolio rollup', requiredTier: 'agency' },
};

/**
 * True when a gated backend endpoint returns HTTP 402 with
 * `TUFF_FEATURE_REQUIRES_UPGRADE`.
 */
export function isTuffFeatureRequiresUpgrade(status: number, detail: unknown): boolean {
  if (status !== 402) return false;

  if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
    const code = (detail as { code?: unknown }).code;
    if (code === 'TUFF_FEATURE_REQUIRES_UPGRADE') return true;
    if (typeof code === 'string' && code.length > 0) return false;
  }

  const text =
    typeof detail === 'string'
      ? detail
      : detail && typeof detail === 'object' && !Array.isArray(detail)
        ? String((detail as { message?: unknown }).message ?? '')
        : '';

  return /TUFF_FEATURE_REQUIRES_UPGRADE/i.test(text);
}

/**
 * Extract structured upgrade modal context from a `TUFF_FEATURE_REQUIRES_UPGRADE`
 * HTTP 402 response payload.
 */
export function extractFeatureUpgradeContext(
  status: number,
  detail: unknown,
): FeatureUpgradeContext | null {
  if (!isTuffFeatureRequiresUpgrade(status, detail)) return null;

  const featureKey =
    detail && typeof detail === 'object' && !Array.isArray(detail)
      ? typeof (detail as { feature?: unknown }).feature === 'string'
        ? (detail as { feature: string }).feature.trim()
        : undefined
      : undefined;

  const meta = featureKey ? FEATURE_UPGRADE_METADATA[featureKey] : undefined;
  const featureLabel =
    meta?.label ??
    (featureKey
      ? featureKey.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
      : 'This feature');
  const requiredTier = meta?.requiredTier ?? 'indie';
  const tierName = requiredTier.charAt(0).toUpperCase() + requiredTier.slice(1);

  return {
    feature: featureKey,
    featureLabel,
    requiredTier,
    message: `${featureLabel} requires the ${tierName} plan or higher.`,
  };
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
  return "We couldn't reach Tuff right now. Please check your internet connection and try again in a moment.";
}
