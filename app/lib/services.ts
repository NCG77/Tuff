import type { Finding } from "@/app/lib/types";

export interface ResourceServiceOption {
  id: string;
  title: string;
  desc: string;
}

/** Canonical scanner keys match `backend/aws_engine.py` `SCANNER_GROUPS`. */
export const RESOURCE_TYPES: readonly ResourceServiceOption[] = [
  { id: "ec2", title: "EC2 Instances", desc: "Find idle or underutilized instances" },
  { id: "ebs", title: "EBS Volumes", desc: "Detect unattached volumes & gp2→gp3 upgrades" },
  { id: "s3", title: "S3 Buckets", desc: "Identify public, unencrypted, or unversioned buckets" },
  { id: "vpc", title: "VPCs", desc: "Find unused VPCs and resources" },
  { id: "rds", title: "RDS Databases", desc: "Detect idle database instances" },
  { id: "nat", title: "NAT Gateways", desc: "Spot idle or zero-traffic NAT Gateways" },
  { id: "eip", title: "Elastic IPs", desc: "Release unattached Elastic IP addresses" },
  { id: "snapshots", title: "Aged Snapshots", desc: "Flag EBS snapshots older than 90 days" },
  { id: "elb", title: "Load Balancers", desc: "Detect idle ALB/NLB endpoints" },
  { id: "logs", title: "CloudWatch Logs", desc: "Find log groups with unbounded retention" },
  { id: "sg", title: "Security Groups", desc: "Detect public SSH/RDP/DB ingress rules" },
  { id: "ai", title: "AI Endpoints", desc: "Spot idle SageMaker & Bedrock endpoints" },
  { id: "all", title: "All Resources", desc: "Comprehensive infrastructure scan" },
] as const;

const CANONICAL_SERVICES = new Set(
  RESOURCE_TYPES.filter((r) => r.id !== "all").map((r) => r.id),
);

const SERVICE_ALIASES: Record<string, string> = {
  ec2: "ec2",
  ebs: "ebs",
  volume: "ebs",
  volumes: "ebs",
  ebs_volume: "ebs",
  gp2: "ebs",
  vpc: "vpc",
  rds: "rds",
  nat: "nat",
  nat_gateway: "nat",
  nat_gateways: "nat",
  eip: "eip",
  elastic_ip: "eip",
  elastic_ips: "eip",
  snapshots: "snapshots",
  snapshot: "snapshots",
  ebs_snapshot: "snapshots",
  ebs_snapshots: "snapshots",
  elb: "elb",
  elbv2: "elb",
  alb: "elb",
  nlb: "elb",
  load_balancer: "elb",
  load_balancers: "elb",
  logs: "logs",
  log_group: "logs",
  cloudwatch: "logs",
  cloudwatch_logs: "logs",
  cloudwatch_log_group: "logs",
  sg: "sg",
  security_group: "sg",
  security_groups: "sg",
  ai: "ai",
  ai_endpoint: "ai",
  sagemaker: "ai",
  bedrock: "ai",
  sagemaker_endpoint: "ai",
  bedrock_provisioned_model: "ai",
  s3: "s3",
  s3_bucket: "s3",
  s3_buckets: "s3",
};

const SERVICE_TITLES: Record<string, string> = Object.fromEntries(
  RESOURCE_TYPES.map((r) => [r.id, r.title]),
);

export function normalizeServiceKey(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const token = raw.trim().toLowerCase().replace(/[-\s]+/g, "_");
  if (!token) return null;
  const canonical = SERVICE_ALIASES[token] ?? token;
  return CANONICAL_SERVICES.has(canonical) ? canonical : null;
}

export function getServiceLabel(serviceId: string): string {
  const canonical = normalizeServiceKey(serviceId) ?? serviceId;
  return SERVICE_TITLES[canonical] ?? serviceId;
}

export function isGlobalService(serviceId: string | null | undefined): boolean {
  return normalizeServiceKey(serviceId) === "s3";
}

type FindingLike = Pick<Finding, "type"> & {
  service?: string;
  inst?: string;
  res_type?: string;
  resource_type?: string;
  issue?: string;
};

/**
 * Resolve a finding to its canonical `SCANNER_GROUPS` key.
 * Mirrors `backend/aws_engine.py:finding_service_category` so frontend and
 * backend always replace the exact same service slice.
 */
export function getFindingServiceCategory(finding: FindingLike): string | null {
  for (const candidate of [finding.service, finding.res_type, finding.resource_type]) {
    const canonical = normalizeServiceKey(candidate);
    if (canonical) return canonical;
  }

  const rawType = finding.type || "";
  if (rawType.includes("(") && rawType.includes(")")) {
    const lastOpen = rawType.lastIndexOf("(");
    const closeAfter = rawType.indexOf(")", lastOpen);
    if (closeAfter > lastOpen + 1) {
      const suffix = rawType.slice(lastOpen + 1, closeAfter);
      const canonical = normalizeServiceKey(suffix);
      if (canonical) return canonical;
    }
  }

  const combined = [
    finding.type,
    finding.res_type,
    finding.resource_type,
    finding.issue,
    finding.inst,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();

  if (!combined) return null;

  // Specific markers first so e.g. `ebs_snapshot` is never classified as `ebs`.
  if (combined.includes("snapshot")) return "snapshots";
  if (
    combined.includes("security_group") ||
    combined.includes("security group") ||
    combined.includes("sg ingress")
  ) {
    return "sg";
  }
  if (
    combined.includes("elastic_ip") ||
    combined.includes("elastic ip") ||
    combined.includes("eip")
  ) {
    return "eip";
  }
  if (
    combined.includes("nat_gateway") ||
    combined.includes("nat gateway") ||
    combined.includes("nat")
  ) {
    return "nat";
  }
  if (
    combined.includes("load_balancer") ||
    combined.includes("load balancer") ||
    combined.includes("elbv2") ||
    combined.includes("alb") ||
    combined.includes("nlb") ||
    combined.includes("elb")
  ) {
    return "elb";
  }
  if (
    combined.includes("log_group") ||
    combined.includes("log group") ||
    combined.includes("log retention") ||
    combined.includes("cloudwatch")
  ) {
    return "logs";
  }
  if (
    combined.includes("sagemaker") ||
    combined.includes("bedrock") ||
    combined.includes("ai_endpoint") ||
    combined.includes("ai endpoint")
  ) {
    return "ai";
  }
  if (combined.includes("s3")) return "s3";
  if (combined.includes("rds")) return "rds";
  if (combined.includes("vpc")) return "vpc";
  if (combined.includes("volume") || combined.includes("ebs") || combined.includes("gp2")) {
    return "ebs";
  }
  if (
    combined.includes("ec2") ||
    combined.includes("scaling candidate") ||
    combined.includes("idle instance") ||
    combined.includes("stopped instance")
  ) {
    return "ec2";
  }
  return null;
}

export function matchesServiceCategory(finding: FindingLike, serviceId: string): boolean {
  const target = normalizeServiceKey(serviceId);
  if (!target) {
    return (finding.type || "").toLowerCase().includes(serviceId.toLowerCase());
  }
  return getFindingServiceCategory(finding) === target;
}

export interface MergeSingleServiceParams {
  existingFindings: Finding[];
  incomingFindings: Finding[];
  scannedService: string;
  existingRegion: string | null;
  scanRegion: string;
  existingRoleArn: string | null;
  scanRoleArn: string | null;
  existingApproved: Set<string>;
  existingDismissed: Set<string>;
}

export interface MergeSingleServiceResult {
  findings: Finding[];
  serviceFindings: Finding[];
  approved: Set<string>;
  dismissed: Set<string>;
  merged: boolean;
  preservedCount: number;
  region: string;
  roleArn: string | null;
}

/**
 * Merge a single-service scan into the currently loaded account findings when
 * the AWS role and region scope are compatible. Preserves approval and dismissal
 * state for findings belonging to unscanned services.
 */
export function mergeSingleServiceFindings({
  existingFindings,
  incomingFindings,
  scannedService,
  existingRegion,
  scanRegion,
  existingRoleArn,
  scanRoleArn,
  existingApproved,
  existingDismissed,
}: MergeSingleServiceParams): MergeSingleServiceResult {
  const canonicalService = normalizeServiceKey(scannedService) ?? scannedService;
  const serviceFindings = incomingFindings.filter((f) =>
    matchesServiceCategory(f, canonicalService),
  );

  const rolesCompatible =
    !existingRoleArn || !scanRoleArn || existingRoleArn === scanRoleArn;
  const regionsCompatible =
    existingFindings.length === 0 ||
    !existingRegion ||
    existingRegion === scanRegion ||
    existingRegion === "all";

  if (!rolesCompatible || !regionsCompatible) {
    return {
      findings: serviceFindings,
      serviceFindings,
      approved: new Set<string>(),
      dismissed: new Set<string>(),
      merged: false,
      preservedCount: 0,
      region: scanRegion,
      roleArn: scanRoleArn,
    };
  }

  const narrowingFromAll = existingRegion === "all" && scanRegion !== "all";
  const globalService = isGlobalService(canonicalService);

  const preserved = existingFindings.filter((f) => {
    if (!matchesServiceCategory(f, canonicalService)) {
      return true;
    }
    if (narrowingFromAll && !globalService) {
      // Only replace the scanned region's findings for this regional service.
      return f.region !== scanRegion;
    }
    return false;
  });

  const preservedUids = new Set(preserved.map((f) => f.uid));
  const nextApproved = new Set<string>();
  existingApproved.forEach((uid) => {
    if (preservedUids.has(uid)) nextApproved.add(uid);
  });
  const nextDismissed = new Set<string>();
  existingDismissed.forEach((uid) => {
    if (preservedUids.has(uid)) nextDismissed.add(uid);
  });

  return {
    findings: [...preserved, ...serviceFindings],
    serviceFindings,
    approved: nextApproved,
    dismissed: nextDismissed,
    merged: preserved.length > 0,
    preservedCount: preserved.length,
    region: narrowingFromAll ? "all" : scanRegion,
    roleArn: scanRoleArn ?? existingRoleArn,
  };
}
