import { useState } from "react";
import styles from "@/app/src/main_page/page.module.css";
import { getPreferredRegion, setPreferredRegion } from "@/app/lib/credentials";

interface ResourceScannerProps {
  scanningResource: string | null;
  onScanResourceType: (resourceType: string, regionOverride?: string) => void;
}

const RESOURCE_TYPES = [
  { id: "ec2", title: "EC2 Instances", desc: "Find idle or underutilized instances" },
  { id: "volume", title: "EBS Volumes", desc: "Detect unattached or unused volumes" },
  { id: "s3", title: "S3 Buckets", desc: "Identify misconfigured or public buckets" },
  { id: "vpc", title: "VPCs", desc: "Find unused VPCs and resources" },
  { id: "rds", title: "RDS Databases", desc: "Detect idle database instances" },
  { id: "nat", title: "NAT Gateways", desc: "Spot idle or zero-traffic NAT Gateways" },
  { id: "eip", title: "Elastic IPs", desc: "Release unattached Elastic IP addresses" },
  { id: "snapshot", title: "Aged Snapshots", desc: "Flag EBS snapshots older than 90 days" },
  { id: "load_balancer", title: "Load Balancers", desc: "Detect idle ALB/NLB endpoints" },
  { id: "log_group", title: "CloudWatch Logs", desc: "Find log groups with unbounded retention" },
  { id: "security_group", title: "Security Groups", desc: "Detect public 0.0.0.0/0 ingress rules" },
  { id: "ai_endpoint", title: "AI Endpoints", desc: "Spot idle SageMaker & Bedrock endpoints" },
  { id: "all", title: "All Resources", desc: "Comprehensive infrastructure scan" },
];

export default function ResourceScanner({
  scanningResource,
  onScanResourceType,
}: ResourceScannerProps) {
  // Read once on mount via a lazy initialiser. This component only ever
  // renders after authentication resolves on the client, so reading browser
  // storage here cannot cause a hydration mismatch.
  const [selectedRegion, setSelectedRegion] = useState(getPreferredRegion);

  return (
    <div className={styles.resourceCardsPanel}>
      <div className={styles.scannerHeaderRow}>
        <h3 className={styles.scannerTitle}>
          Select Resource Type to Analyze
        </h3>
        <select
          aria-label="Region to scan"
          value={selectedRegion}
          onChange={(e) => {
            setSelectedRegion(e.target.value);
            setPreferredRegion(e.target.value);
          }}
          disabled={scanningResource !== null}
          className={styles.regionSelect}
        >
          <option value="all">All Regions</option>
          <option value="us-east-1">US East (N. Virginia)</option>
          <option value="us-east-2">US East (Ohio)</option>
          <option value="us-west-2">US West (Oregon)</option>
          <option value="eu-west-1">Europe (Ireland)</option>
          <option value="eu-central-1">Europe (Frankfurt)</option>
          <option value="ap-southeast-1">Asia Pacific (Singapore)</option>
          <option value="ap-south-1">Asia Pacific (Mumbai)</option>
        </select>
      </div>
      <div className={styles.resourceCardsGrid}>
        {RESOURCE_TYPES.map((resource) => (
          <button
            key={resource.id}
            type="button"
            className={`${styles.resourceCard} ${
              scanningResource === resource.id ? styles.scanning : ""
            }`}
            onClick={() => onScanResourceType(resource.id, selectedRegion)}
            disabled={scanningResource !== null}
          >
            <div className={styles.cardTitle}>{resource.title}</div>
            <div className={styles.cardDesc}>{resource.desc}</div>
            {scanningResource === resource.id && (
              <div className={styles.cardLoading}>⟳ Scanning...</div>
            )}
          </button>
        ))}
      </div>
    </div>
  );
}
