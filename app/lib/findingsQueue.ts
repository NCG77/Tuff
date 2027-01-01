import { parseMetric } from "@/app/lib/format";
import type { DataTableSortDirection, DataTableSortState } from "@/app/components/DataTable";
import type { Finding } from "@/app/lib/types";

export type FindingsCategoryFilter = "all" | "cost" | "security";
export type FindingSeverity = "critical" | "high" | "medium" | "low";
export type FindingsSeverityFilter = "all" | FindingSeverity;
export type FindingsSortColumn =
  | "resource-id"
  | "type"
  | "region"
  | "cost"
  | "savings"
  | "cpu";

export const VALID_SEVERITIES: readonly FindingSeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
] as const;

export const VALID_SORT_COLUMNS: readonly FindingsSortColumn[] = [
  "resource-id",
  "type",
  "region",
  "cost",
  "savings",
  "cpu",
] as const;

const NUMERIC_SORT_COLUMNS = new Set<FindingsSortColumn>(["cost", "savings", "cpu"]);

const COST_TYPE_MARKERS = [
  "ec2",
  "volume",
  "rds",
  "scaling",
  "vpc",
  "nat",
  "elastic ip",
  "elastic_ip",
  "snapshot",
  "load balancer",
  "load_balancer",
  "log",
  "log_group",
  "sagemaker",
  "bedrock",
  "ai endpoint",
  "ai_endpoint",
];

const SECURITY_TYPE_MARKERS = ["s3", "iam", "security group", "security_group"];

export function isCostFinding(finding: Finding): boolean {
  const lower = (finding.type || "").toLowerCase();
  return COST_TYPE_MARKERS.some((t) => lower.includes(t));
}

export function isSecurityFinding(finding: Finding): boolean {
  const lower = (finding.type || "").toLowerCase();
  return SECURITY_TYPE_MARKERS.some((t) => lower.includes(t));
}

/**
 * Derive a normalized AWS service label from a finding's `type` string.
 */
export function deriveFindingService(type: string): string {
  const lower = (type || "").toLowerCase();
  if (lower.includes("rds") || lower.includes("database")) return "RDS";
  if (lower.includes("ebs") || lower.includes("volume") || lower.includes("snapshot")) return "EBS";
  if (lower.includes("s3") || lower.includes("bucket")) return "S3";
  if (lower.includes("iam")) return "IAM";
  if (lower.includes("nat")) return "NAT";
  if (lower.includes("security group") || lower.includes("security_group")) {
    return "Security Group";
  }
  if (lower.includes("vpc")) return "VPC";
  if (lower.includes("elastic ip") || lower.includes("elastic_ip")) return "Elastic IP";
  if (lower.includes("load balancer") || lower.includes("load_balancer")) return "Load Balancer";
  if (lower.includes("log")) return "CloudWatch";
  if (
    lower.includes("sagemaker") ||
    lower.includes("bedrock") ||
    lower.includes("ai endpoint") ||
    lower.includes("ai_endpoint")
  ) {
    return "AI";
  }
  if (
    lower.includes("ec2") ||
    lower.includes("scaling") ||
    lower.includes("stopped") ||
    lower.includes("unmonitored") ||
    lower.includes("instance")
  ) {
    return "EC2";
  }
  return "Other";
}

/**
 * Normalize a finding's severity (falling back to priority, then "medium").
 */
export function normalizeSeverity(finding: Finding): FindingSeverity {
  const raw = (finding.severity || finding.priority || "medium").trim().toLowerCase();
  if (raw === "critical" || raw === "high" || raw === "medium" || raw === "low") {
    return raw;
  }
  return "medium";
}

export interface FindingsFilterCriteria {
  search: string;
  tab: FindingsCategoryFilter;
  region: string;
  severity: FindingsSeverityFilter;
  service: string;
}

/**
 * Filter findings across search text, category tab, region, severity, and derived service.
 */
export function filterFindings(
  findings: readonly Finding[],
  criteria: FindingsFilterCriteria,
): Finding[] {
  const query = criteria.search.trim().toLowerCase();

  return findings.filter((f) => {
    if (criteria.region !== "all" && f.region !== criteria.region && f.region !== "global") {
      return false;
    }
    if (criteria.tab === "cost" && !isCostFinding(f)) {
      return false;
    }
    if (criteria.tab === "security" && !isSecurityFinding(f)) {
      return false;
    }
    if (criteria.severity !== "all" && normalizeSeverity(f) !== criteria.severity) {
      return false;
    }
    if (criteria.service !== "all" && deriveFindingService(f.type) !== criteria.service) {
      return false;
    }
    if (query) {
      const haystack = [
        f.id,
        f.inst,
        f.type,
        f.region,
        f.severity ?? "",
        normalizeSeverity(f),
        f.explanation ?? "",
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }
    return true;
  });
}

/**
 * Cycle sort direction for a column:
 * - Numeric columns (cost, savings, cpu): desc -> asc -> null
 * - Text columns (resource-id, type, region): asc -> desc -> null
 */
export function cycleSortState(
  current: DataTableSortState | null,
  columnId: string,
): DataTableSortState | null {
  if (!VALID_SORT_COLUMNS.includes(columnId as FindingsSortColumn)) {
    return current;
  }
  const col = columnId as FindingsSortColumn;
  const isNumeric = NUMERIC_SORT_COLUMNS.has(col);
  const firstDir: DataTableSortDirection = isNumeric ? "desc" : "asc";
  const secondDir: DataTableSortDirection = isNumeric ? "asc" : "desc";

  if (!current || current.columnId !== col) {
    return { columnId: col, direction: firstDir };
  }
  if (current.direction === firstDir) {
    return { columnId: col, direction: secondDir };
  }
  return null;
}

/**
 * Sort findings by the requested column, parsing formatted currency/percentage strings numerically.
 */
export function sortFindings(
  findings: readonly Finding[],
  sort: DataTableSortState | null,
): Finding[] {
  if (!sort) return [...findings];
  const dir = sort.direction === "asc" ? 1 : -1;

  return [...findings].sort((a, b) => {
    let cmp = 0;
    switch (sort.columnId as FindingsSortColumn) {
      case "resource-id":
        cmp = (a.id || "").localeCompare(b.id || "", undefined, {
          sensitivity: "base",
          numeric: true,
        });
        break;
      case "type":
        cmp = (a.type || "").localeCompare(b.type || "", undefined, {
          sensitivity: "base",
          numeric: true,
        });
        break;
      case "region":
        cmp = (a.region || "").localeCompare(b.region || "", undefined, {
          sensitivity: "base",
          numeric: true,
        });
        break;
      case "cost":
        cmp = parseMetric(a.cur) - parseMetric(b.cur);
        break;
      case "savings":
        cmp = parseMetric(a.save) - parseMetric(b.save);
        break;
      case "cpu":
        cmp = parseMetric(a.cpu) - parseMetric(b.cpu);
        break;
      default:
        cmp = 0;
    }

    if (cmp !== 0) return cmp * dir;
    return (a.uid || "").localeCompare(b.uid || "");
  });
}

export interface FindingsQueryState {
  search: string;
  tab: FindingsCategoryFilter | null;
  region: string;
  severity: FindingsSeverityFilter;
  service: string;
  sort: DataTableSortState | null;
}

const MANAGED_PARAMS = ["q", "tab", "region", "severity", "service", "sort", "dir"] as const;

export function parseFindingsQueryParams(searchString: string): FindingsQueryState {
  const params = new URLSearchParams(searchString);
  const q = params.get("q") ?? "";
  const rawTab = (params.get("tab") ?? "").trim().toLowerCase();
  const tab: FindingsCategoryFilter | null =
    rawTab === "all" || rawTab === "cost" || rawTab === "security" ? rawTab : null;

  const region = (params.get("region") ?? "").trim() || "all";

  const rawSeverity = (params.get("severity") ?? "").trim().toLowerCase();
  const severity: FindingsSeverityFilter = VALID_SEVERITIES.includes(rawSeverity as FindingSeverity)
    ? (rawSeverity as FindingSeverity)
    : "all";

  const service = (params.get("service") ?? "").trim() || "all";

  const rawSort = (params.get("sort") ?? "").trim().toLowerCase();
  const rawDir = (params.get("dir") ?? "").trim().toLowerCase();
  let sort: DataTableSortState | null = null;
  if (VALID_SORT_COLUMNS.includes(rawSort as FindingsSortColumn)) {
    const defaultDir: DataTableSortDirection = NUMERIC_SORT_COLUMNS.has(
      rawSort as FindingsSortColumn,
    )
      ? "desc"
      : "asc";
    const direction: DataTableSortDirection =
      rawDir === "asc" || rawDir === "desc" ? rawDir : defaultDir;
    sort = { columnId: rawSort, direction };
  }

  return { search: q, tab, region, severity, service, sort };
}

export function buildFindingsQueryString(
  existingSearch: string,
  state: {
    search: string;
    tab: FindingsCategoryFilter;
    region: string;
    severity: FindingsSeverityFilter;
    service: string;
    sort: DataTableSortState | null;
  },
): string {
  const params = new URLSearchParams(existingSearch);
  for (const key of MANAGED_PARAMS) {
    params.delete(key);
  }

  const trimmedSearch = state.search.trim();
  if (trimmedSearch) params.set("q", trimmedSearch);
  if (state.tab !== "all") params.set("tab", state.tab);
  if (state.region !== "all") params.set("region", state.region);
  if (state.severity !== "all") params.set("severity", state.severity);
  if (state.service !== "all") params.set("service", state.service);
  if (state.sort) {
    params.set("sort", state.sort.columnId);
    params.set("dir", state.sort.direction);
  }

  const serialized = params.toString();
  return serialized ? `?${serialized}` : "";
}

export const FINDINGS_CSV_HEADERS = [
  "Resource ID",
  "Instance / Resource",
  "Type",
  "Service",
  "Region",
  "Severity",
  "Monthly Cost",
  "Monthly Savings",
  "CPU",
  "Explanation",
] as const;

export function findingsToCsvRows(findings: readonly Finding[]): unknown[][] {
  return findings.map((f) => [
    f.id,
    f.inst,
    f.type,
    deriveFindingService(f.type),
    f.region,
    normalizeSeverity(f),
    f.cur,
    f.save,
    f.cpu,
    f.explanation ?? "",
  ]);
}
