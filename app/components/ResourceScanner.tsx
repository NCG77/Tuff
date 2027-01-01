import { useEffect, useRef, useState } from "react";
import { useLiveAnnouncer } from "@/app/context/LiveAnnouncerContext";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import { getPreferredRegion, setPreferredRegion } from "@/app/lib/credentials";
import {
  ALL_REGIONS_OPTION,
  OPT_IN_COMMERCIAL_AWS_REGIONS,
  STANDARD_COMMERCIAL_AWS_REGIONS,
} from "@/app/lib/awsRegions";

interface ResourceScannerProps {
  scanningResource: string | null;
  useAi?: boolean;
  onToggleUseAi?: (nextUseAi: boolean) => void;
  onScanResourceType: (
    resourceType: string,
    regionOverride?: string,
    useAiOverride?: boolean,
  ) => void;
}

/** Canonical scanner keys match `backend/aws_engine.py` `SCANNER_GROUPS`. */
const RESOURCE_TYPES = [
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
];

export default function ResourceScanner({
  scanningResource,
  useAi = true,
  onToggleUseAi,
  onScanResourceType,
}: ResourceScannerProps) {
  const { announce } = useLiveAnnouncer();
  const [selectedRegion, setSelectedRegion] = useState(getPreferredRegion);
  const [localUseAi, setLocalUseAi] = useState(useAi);
  const prevScanningRef = useRef<string | null>(scanningResource);
  const effectiveUseAi = onToggleUseAi ? useAi : localUseAi;

  useEffect(() => {
    const prev = prevScanningRef.current;
    prevScanningRef.current = scanningResource;

    if (scanningResource && scanningResource !== prev) {
      const target = RESOURCE_TYPES.find((r) => r.id === scanningResource);
      const label = target ? target.title : scanningResource;
      announce(`Scanning ${label}.`);
    } else if (!scanningResource && prev) {
      const target = RESOURCE_TYPES.find((r) => r.id === prev);
      const label = target ? target.title : prev;
      announce(`Finished scanning ${label}.`);
    }
  }, [scanningResource, announce]);

  const handleToggleDeterministic = (deterministic: boolean) => {
    const nextUseAi = !deterministic;
    if (onToggleUseAi) {
      onToggleUseAi(nextUseAi);
    } else {
      setLocalUseAi(nextUseAi);
    }
  };

  return (
    <div className={styles.resourceCardsPanel}>
      <div className={styles.scannerHeaderRow}>
        <div>
          <h2 className={styles.scannerTitle}>Select Resource Type to Analyze</h2>
          <label className={styles.checkboxRow} style={{ marginTop: "0.35rem" }}>
            <input
              type="checkbox"
              checked={!effectiveUseAi}
              disabled={scanningResource !== null}
              onChange={(e) => handleToggleDeterministic(e.target.checked)}
              className={styles.checkboxInput}
            />
            <span>
              No-AI / Deterministic Mode (rule-based CLI &amp; Terraform output — uses 0 AI quota)
            </span>
          </label>
        </div>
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
          <option value={ALL_REGIONS_OPTION.value}>{ALL_REGIONS_OPTION.label}</option>
          <optgroup label="Standard Commercial Regions">
            {STANDARD_COMMERCIAL_AWS_REGIONS.map((r) => (
              <option key={r.value} value={r.value}>
                {r.label}
              </option>
            ))}
          </optgroup>
          <optgroup label="Opt-in Regions (enable in AWS Account Settings)">
            {OPT_IN_COMMERCIAL_AWS_REGIONS.map((r) => (
              <option key={r.value} value={r.value}>
                {r.label}
              </option>
            ))}
          </optgroup>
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
            onClick={() => onScanResourceType(resource.id, selectedRegion, effectiveUseAi)}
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
