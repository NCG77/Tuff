import type { ActionRecord, Finding } from "./types";

const TRIAGE_ACTIONS = new Set(["Approved", "Dismissed", "Snoozed"]);

/**
 * Build a stable triage matching key from resource_id and resource_type.
 * Finding `uid` values include a positional index that can shift between scans,
 * so persisted action logs must be matched by resource identity and type.
 */
export function triageKey(resourceId: string, resourceType: string): string {
  return `${resourceId.trim()}::${resourceType.trim().toLowerCase()}`;
}

/**
 * Return true when a Snoozed action log has a valid expiry timestamp in the future.
 */
export function isActiveSnooze(
  record: Pick<ActionRecord, "action" | "expires_at">,
  nowMs: number = Date.now(),
): boolean {
  if (record.action !== "Snoozed" || !record.expires_at) {
    return false;
  }
  const expiresMs = Date.parse(record.expires_at);
  return Number.isFinite(expiresMs) && expiresMs > nowMs;
}

/**
 * Resolve the most recent triage record per (resource_id, resource_type).
 * Preserves newest-first array order when timestamps are equal or unparseable.
 */
function latestTriageByKey(actionHistory: ActionRecord[]): Map<string, ActionRecord> {
  const latest = new Map<string, { record: ActionRecord; ts: number }>();

  for (const record of actionHistory) {
    if (!TRIAGE_ACTIONS.has(record.action)) continue;
    const key = triageKey(record.resourceId, record.type);
    const parsedTs = record.timestamp ? Date.parse(record.timestamp) : Number.NaN;
    const existing = latest.get(key);

    if (!existing) {
      latest.set(key, { record, ts: parsedTs });
      continue;
    }

    if (Number.isFinite(parsedTs) && Number.isFinite(existing.ts) && parsedTs > existing.ts) {
      latest.set(key, { record, ts: parsedTs });
    }
  }

  const result = new Map<string, ActionRecord>();
  latest.forEach((entry, key) => {
    result.set(key, entry.record);
  });
  return result;
}

/**
 * Compute the set of (resource_id, resource_type) triage keys that are currently
 * handled (Approved, Dismissed, or actively Snoozed).
 */
export function computeHandledTriageKeys(
  actionHistory: ActionRecord[],
  nowMs: number = Date.now(),
): Set<string> {
  const handled = new Set<string>();
  const latestByKey = latestTriageByKey(actionHistory);

  latestByKey.forEach((record, key) => {
    if (
      record.action === "Approved" ||
      record.action === "Dismissed" ||
      isActiveSnooze(record, nowMs)
    ) {
      handled.add(key);
    }
  });

  return handled;
}

export interface HydratedTriageState {
  dismissed: Set<string>;
  approved: Set<string>;
  handledDriftKeys: Set<string>;
}

/**
 * Hydrate finding `dismissed` and `approved` UID sets plus shared `handledDriftKeys`
 * by matching persisted action logs against normalized scan findings.
 * Expired snoozes are omitted so those findings return to the active queue.
 */
export function hydrateTriageState(
  findings: Finding[],
  actionHistory: ActionRecord[],
  nowMs: number = Date.now(),
): HydratedTriageState {
  const latestByKey = latestTriageByKey(actionHistory);
  const dismissed = new Set<string>();
  const approved = new Set<string>();
  const handledDriftKeys = new Set<string>();

  latestByKey.forEach((record, key) => {
    if (
      record.action === "Approved" ||
      record.action === "Dismissed" ||
      isActiveSnooze(record, nowMs)
    ) {
      handledDriftKeys.add(key);
    }
  });

  for (const finding of findings) {
    const key = triageKey(finding.id, finding.type);
    const latest = latestByKey.get(key);
    if (!latest) continue;

    if (latest.action === "Approved") {
      approved.add(finding.uid);
      dismissed.add(finding.uid);
    } else if (latest.action === "Dismissed" || isActiveSnooze(latest, nowMs)) {
      dismissed.add(finding.uid);
    }
  }

  return { dismissed, approved, handledDriftKeys };
}

/**
 * Find all finding UIDs in the active scan that match a given resource_id and resource_type.
 */
export function findMatchingFindingUids(
  findings: Finding[],
  resourceId: string,
  resourceType: string,
): string[] {
  const targetKey = triageKey(resourceId, resourceType);
  return findings
    .filter((finding) => triageKey(finding.id, finding.type) === targetKey)
    .map((finding) => finding.uid);
}
