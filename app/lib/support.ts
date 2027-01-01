const DEFAULT_SUPPORT_EMAIL = "support@tuffcloud.dev";
const DEFAULT_STATUS_URL = "https://status.tuffcloud.dev";

function safeHttpUrl(raw: string | undefined, fallback: string): string {
  const trimmed = (raw || "").trim();
  if (!trimmed) return fallback;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
  } catch {
    // Fall back to default if env var is malformed.
  }
  return fallback;
}

function safeSupportEmail(raw: string | undefined): string {
  const trimmed = (raw || "").trim();
  if (trimmed && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    return trimmed;
  }
  return DEFAULT_SUPPORT_EMAIL;
}

export interface SupportConfig {
  supportEmail: string;
  supportPortalUrl: string | null;
  statusUrl: string;
}

export function getSupportConfig(env: Record<string, string | undefined> = process.env): SupportConfig {
  const supportEmail = safeSupportEmail(env.NEXT_PUBLIC_SUPPORT_EMAIL);
  const rawPortal = (env.NEXT_PUBLIC_SUPPORT_URL || "").trim();
  const supportPortalUrl = rawPortal ? safeHttpUrl(rawPortal, "") || null : null;
  const statusUrl = safeHttpUrl(env.NEXT_PUBLIC_STATUS_URL, DEFAULT_STATUS_URL);

  return {
    supportEmail,
    supportPortalUrl,
    statusUrl,
  };
}

/**
 * Build a safe support link (configured portal URL or `mailto:`) that never
 * embeds credentials, ARNs, or raw stack traces—only an optional subject and
 * safe opaque reference digest.
 */
export function buildSupportHref(
  options: { subject?: string; reference?: string } = {},
  env: Record<string, string | undefined> = process.env,
): string {
  const { supportEmail, supportPortalUrl } = getSupportConfig(env);
  const safeRef = (options.reference || "").trim().replace(/[^A-Za-z0-9._:-]/g, "").slice(0, 80);

  if (supportPortalUrl) {
    if (!safeRef) return supportPortalUrl;
    try {
      const url = new URL(supportPortalUrl);
      url.searchParams.set("ref", safeRef);
      return url.toString();
    } catch {
      return supportPortalUrl;
    }
  }

  const params = new URLSearchParams();
  if (options.subject) {
    params.set("subject", options.subject.trim().slice(0, 120));
  }
  if (safeRef) {
    params.set(
      "body",
      `Hi Tuff Support,\n\nI ran into an issue in Tuff.\nError Reference: ${safeRef}\n\nSteps to reproduce:\n`,
    );
  }
  const query = params.toString();
  return query ? `mailto:${supportEmail}?${query}` : `mailto:${supportEmail}`;
}

/**
 * Create a short, non-sensitive client reference ID for billing or UI errors
 * when no server digest is available.
 */
export function createSupportReference(prefix = "TUFF"): string {
  const cleanPrefix = prefix.replace(/[^A-Z0-9]/gi, "").toUpperCase().slice(0, 8) || "TUFF";
  const stamp = Date.now().toString(36).toUpperCase().slice(-6);
  return `${cleanPrefix}-${stamp}`;
}

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]"],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g, "[REDACTED_TOKEN]"],
  [/\bsk-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED_KEY]"],
  [/postgres(?:ql)?:\/\/[^\s"'`]+/gi, "[REDACTED_DB_URL]"],
  [/arn:aws[a-z-]*:iam::\d{12}:[^\s"'`,)]+/gi, "[REDACTED_IAM_ARN]"],
  [/aws_secret_access_key\s*[:=]\s*[^\s,"'`}]+/gi, "aws_secret_access_key=[REDACTED]"],
  [/Bearer\s+[A-Za-z0-9._-]{16,}/gi, "Bearer [REDACTED]"],
];

/**
 * Sanitize scan and remediation log error text before rendering inline in
 * expandable rows so raw AWS credentials, tokens, ARNs, or Python tracebacks
 * are never exposed.
 */
export function sanitizeLogErrorText(raw: string): string {
  let cleaned = (raw || "").trim();
  if (!cleaned) return "";

  if (/traceback\s*\(most recent call last\)|^\s*File\s+"[^"]+",\s+line\s+\d+/im.test(cleaned)) {
    return "An internal error occurred while processing this operation. Check your AWS permissions or retry, and contact support if the issue persists.";
  }

  for (const [pattern, replacement] of SECRET_PATTERNS) {
    cleaned = cleaned.replace(pattern, replacement);
  }

  return cleaned.length > 600 ? `${cleaned.slice(0, 597)}...` : cleaned;
}
