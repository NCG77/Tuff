/**
 * Browser-side store for non-secret AWS connection metadata (`sts:AssumeRole`).
 *
 * Security model:
 * - Only non-secret connection metadata (`{ roleArn, region, accountAlias }`)
 *   is stored in `sessionStorage` (`tuff.aws.${userId}`) and the preferred
 *   region in `localStorage` (`tuff.region`).
 * - Long-lived IAM access keys are never persisted to browser storage; when
 *   used for local development testing, they live strictly in module memory for
 *   the current page session and are wiped on sign-out or disconnect.
 */

const STORAGE_PREFIX = "tuff.aws.";
const LEGACY_STORAGE_KEY = "aws_credentials";
const REGION_PREFERENCE_KEY = "tuff.region";

export interface AwsConnectionMeta {
  roleArn: string;
  region: string;
  accountAlias?: string;
  connectionId?: number;
}

export interface DevSessionKeys {
  accessKey: string;
  secretKey: string;
  region: string;
}

let devSessionKeysInMemory: DevSessionKeys | null = null;

function storageKey(userId: string): string {
  return `${STORAGE_PREFIX}${userId}`;
}

/** Save non-secret AWS role connection metadata for the current tab session. */
export function saveAwsConnection(
  userId: string,
  connection: AwsConnectionMeta,
): AwsConnectionMeta {
  const numericConnectionId =
    typeof connection.connectionId === "number" && Number.isFinite(connection.connectionId)
      ? connection.connectionId
      : undefined;
  const normalized: AwsConnectionMeta = {
    roleArn: connection.roleArn.trim(),
    region: connection.region || getPreferredRegion(),
    accountAlias: connection.accountAlias?.trim() || undefined,
    ...(numericConnectionId !== undefined ? { connectionId: numericConnectionId } : {}),
  };

  if (typeof window !== "undefined") {
    try {
      window.sessionStorage.setItem(storageKey(userId), JSON.stringify(normalized));
      window.localStorage.setItem(REGION_PREFERENCE_KEY, normalized.region);
    } catch {
      // Storage may be unavailable in private browsing or restricted contexts.
    }
  }
  return normalized;
}

/** Load non-secret AWS role connection metadata for the given user, if present. */
export function loadAwsConnection(userId: string): AwsConnectionMeta | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(storageKey(userId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<AwsConnectionMeta> | null;
    if (!parsed?.roleArn || typeof parsed.roleArn !== "string") return null;
    const numericConnectionId =
      typeof parsed.connectionId === "number" && Number.isFinite(parsed.connectionId)
        ? parsed.connectionId
        : undefined;
    return {
      roleArn: parsed.roleArn,
      region: parsed.region || getPreferredRegion(),
      accountAlias: parsed.accountAlias || undefined,
      ...(numericConnectionId !== undefined ? { connectionId: numericConnectionId } : {}),
    };
  } catch {
    return null;
  }
}

/**
 * Store temporary AWS keys strictly in process memory for local dev testing.
 * Never written to `sessionStorage` or `localStorage`.
 */
export function setDevSessionKeys(keys: DevSessionKeys | null): void {
  if (process.env.NODE_ENV !== "development" || !keys) {
    devSessionKeysInMemory = null;
    return;
  }
  devSessionKeysInMemory = {
    accessKey: keys.accessKey.trim(),
    secretKey: keys.secretKey.trim(),
    region: keys.region || getPreferredRegion(),
  };
}

/** Retrieve in-memory-only local dev AWS keys, if configured for this page load. */
export function getDevSessionKeys(): DevSessionKeys | null {
  return process.env.NODE_ENV === "development" ? devSessionKeysInMemory : null;
}

/** Remove every stored AWS connection and wipe in-memory dev keys. */
export function clearCredentials(): void {
  devSessionKeysInMemory = null;
  if (typeof window === "undefined") return;
  try {
    const keys: string[] = [];
    for (let i = 0; i < window.sessionStorage.length; i += 1) {
      const key = window.sessionStorage.key(i);
      if (key?.startsWith(STORAGE_PREFIX)) keys.push(key);
    }
    keys.forEach((key) => window.sessionStorage.removeItem(key));
    purgeLegacyCredentials();
  } catch {
    // Nothing actionable if storage is unavailable.
  }
}

/** Delete credentials written by earlier versions in `localStorage`. */
export function purgeLegacyCredentials(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(LEGACY_STORAGE_KEY);
  } catch {
    // Session storage may still be available.
  }
  try {
    const storage = window.sessionStorage;
    storage.removeItem(LEGACY_STORAGE_KEY);
    for (let index = storage.length - 1; index >= 0; index--) {
      const key = storage.key(index);
      if (!key?.startsWith(STORAGE_PREFIX)) continue;
      const meta = loadAwsConnection(key.slice(STORAGE_PREFIX.length));
      if (meta && !validateRoleArn(meta.roleArn)) {
        storage.setItem(key, JSON.stringify(meta));
      } else {
        storage.removeItem(key);
      }
    }
  } catch {
    // Ignore.
  }
}

export function getPreferredRegion(): string {
  if (typeof window === "undefined") return "us-east-1";
  try {
    return window.localStorage.getItem(REGION_PREFERENCE_KEY) || "us-east-1";
  } catch {
    return "us-east-1";
  }
}

export function setPreferredRegion(region: string): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(REGION_PREFERENCE_KEY, region);
  } catch {
    // Ignore.
  }
}

const ROLE_ARN_PATTERN = /^arn:aws(?:-[a-z]+)*:iam::\d{12}:role\/[\w+=,.@/-]+$/;
const ACCESS_KEY_PATTERN = /^[A-Z0-9]{16,128}$/;

/** Validate an AWS IAM Role ARN (`arn:aws:iam::123456789012:role/...`). */
export function validateRoleArn(roleArn: string): string | null {
  const trimmed = roleArn.trim();
  if (!trimmed) {
    return "IAM Role ARN is required.";
  }
  if (!ROLE_ARN_PATTERN.test(trimmed)) {
    return "Enter a valid IAM Role ARN, e.g. arn:aws:iam::123456789012:role/TuffAuditRole.";
  }
  return null;
}

/** Validate local dev temporary IAM key inputs before running a scan. */
export function validateDevKeysInput(accessKey: string, secretKey: string): string | null {
  const trimmedAccess = accessKey.trim();
  const trimmedSecret = secretKey.trim();

  if (!trimmedAccess || !trimmedSecret) {
    return "Both the Access Key ID and the Secret Access Key are required.";
  }
  if (!ACCESS_KEY_PATTERN.test(trimmedAccess)) {
    return "That doesn't look like an AWS Access Key ID. It should start with AKIA or ASIA.";
  }
  if (trimmedSecret.length < 20) {
    return "That doesn't look like an AWS Secret Access Key — they are at least 20 characters long.";
  }
  return null;
}
