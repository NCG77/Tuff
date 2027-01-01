import type { Finding, PartialScanWarning, ScanCompletionMeta } from "./types";

/**
 * Normalize raw `failed_regions`, `degraded_count`, and `deferred_count` fields
 * from an `/api/analyze` response into a persistent `PartialScanWarning`, or
 * return `null` when the scan completed cleanly with no warnings.
 */
export function extractPartialScanWarning(
  meta?: Pick<
    ScanCompletionMeta,
    "failedRegions" | "degradedCount" | "deferredCount" | "roleArn" | "useAi" | "services"
  > | null,
): PartialScanWarning | null {
  if (!meta) return null;

  const failedRegions = Array.isArray(meta.failedRegions)
    ? Array.from(
        new Set(
          meta.failedRegions
            .map((r) => (typeof r === "string" ? r.trim() : ""))
            .filter(Boolean),
        ),
      )
    : [];
  const degradedCount =
    typeof meta.degradedCount === "number" && Number.isFinite(meta.degradedCount) && meta.degradedCount > 0
      ? Math.floor(meta.degradedCount)
      : 0;
  const deferredCount =
    typeof meta.deferredCount === "number" && Number.isFinite(meta.deferredCount) && meta.deferredCount > 0
      ? Math.floor(meta.deferredCount)
      : 0;

  if (failedRegions.length === 0 && degradedCount === 0 && deferredCount === 0) {
    return null;
  }

  return {
    failedRegions,
    degradedCount,
    deferredCount,
    roleArn: meta.roleArn,
    useAi: meta.useAi,
    services: meta.services,
  };
}

/**
 * Extract partial-scan warning fields from a raw `/api/analyze` JSON body.
 */
export function parseAnalyzeWarningFields(payload: unknown): {
  failedRegions: string[];
  degradedCount: number;
  deferredCount: number;
} {
  if (!payload || typeof payload !== "object") {
    return { failedRegions: [], degradedCount: 0, deferredCount: 0 };
  }
  const data = payload as Record<string, unknown>;
  const rawFailed = Array.isArray(data.failed_regions) ? data.failed_regions : [];
  const failedRegions = Array.from(
    new Set(
      rawFailed
        .map((item) => (typeof item === "string" ? item.trim() : ""))
        .filter(Boolean),
    ),
  );
  const degradedCount =
    typeof data.degraded_count === "number" && Number.isFinite(data.degraded_count) && data.degraded_count > 0
      ? Math.floor(data.degraded_count)
      : 0;
  const deferredCount =
    typeof data.deferred_count === "number" && Number.isFinite(data.deferred_count) && data.deferred_count > 0
      ? Math.floor(data.deferred_count)
      : 0;

  return { failedRegions, degradedCount, deferredCount };
}

function findingDedupeKey(finding: Finding): string {
  const uid = (finding.uid || "").trim();
  const region = (finding.region || "").trim().toLowerCase();
  if (uid) {
    return `${uid}::${region}`;
  }
  return `${finding.id}::${finding.type}::${region}`;
}

/**
 * Merge findings returned by a Retry Failed Regions scan into the existing
 * dashboard findings list without duplicating findings from regions that
 * already succeeded.
 */
export function mergeRetriedFindings(
  existingFindings: readonly Finding[],
  incomingFindings: readonly Finding[],
  retriedRegions: readonly string[],
  stillFailedRegions: readonly string[] = [],
): Finding[] {
  const stillFailedSet = new Set(
    stillFailedRegions.map((r) => r.trim().toLowerCase()).filter(Boolean),
  );
  const succeededRetriedSet = new Set(
    retriedRegions
      .map((r) => r.trim().toLowerCase())
      .filter((r) => Boolean(r) && !stillFailedSet.has(r)),
  );

  // Preserve findings from regions that already succeeded (not in succeededRetriedSet).
  const merged: Finding[] = [];
  const seen = new Set<string>();

  for (const finding of existingFindings) {
    const region = (finding.region || "").trim().toLowerCase();
    if (succeededRetriedSet.has(region)) {
      continue;
    }
    const key = findingDedupeKey(finding);
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(finding);
    }
  }

  // Append newly retried findings, deduplicating against existing entries.
  for (const finding of incomingFindings) {
    const key = findingDedupeKey(finding);
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(finding);
    }
  }

  return merged;
}
