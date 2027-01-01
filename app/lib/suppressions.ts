import type { Finding, SuppressionRecord } from "@/app/lib/types";

export type SnoozeDurationDays = 7 | 30 | 90;

/**
 * Collision-safe composite key matching a finding by both `resource_id` and
 * `resource_type`, because a single AWS resource can raise multiple distinct
 * findings (e.g. Idle EC2 + Rightsizing Candidate).
 */
export function suppressionKey(resourceId: string, resourceType: string): string {
  return `${resourceId}\0${resourceType}`;
}

export function isSuppressionActive(
  record: SuppressionRecord | null | undefined,
  nowMs: number = Date.now(),
): boolean {
  if (!record) return false;
  if (record.action === "Dismissed") return true;
  if (record.action === "Snoozed") {
    if (!record.expires_at) return false;
    const expiresMs = Date.parse(record.expires_at);
    return Number.isFinite(expiresMs) && expiresMs > nowMs;
  }
  return false;
}

export function buildSuppressionMap(
  records: SuppressionRecord[] | undefined | null,
  nowMs: number = Date.now(),
): Record<string, SuppressionRecord> {
  const map: Record<string, SuppressionRecord> = {};
  if (!Array.isArray(records)) return map;
  for (const record of records) {
    if (!record?.resource_id || !record?.resource_type) continue;
    if (!isSuppressionActive(record, nowMs)) continue;
    map[suppressionKey(record.resource_id, record.resource_type)] = record;
  }
  return map;
}

export function getFindingSuppression(
  suppressions: Record<string, SuppressionRecord> | undefined | null,
  finding: Pick<Finding, "id" | "type">,
  nowMs: number = Date.now(),
): SuppressionRecord | undefined {
  if (!suppressions) return undefined;
  const record = suppressions[suppressionKey(finding.id, finding.type)];
  return isSuppressionActive(record, nowMs) ? record : undefined;
}

export function computeSnoozeExpiryIso(
  days: SnoozeDurationDays,
  nowMs: number = Date.now(),
): string {
  return new Date(nowMs + days * 86_400_000).toISOString();
}
