"use client";

import type { Finding } from "@/app/lib/types";

interface CodeDrawerProps {
  selectedFinding: Finding | null;
  onClose: () => void;
}

export default function CodeDrawer({
  selectedFinding,
  onClose,
}: CodeDrawerProps) {
  if (!selectedFinding) return null;

  const generateBashCommand = (item: Finding) => {
    if (item.type.includes("Volume"))
      return `aws ec2 delete-volume \\\n  --volume-id ${item.id} \\\n  --region ${item.region}`;
    if (item.type.includes("RDS"))
      return `aws rds stop-db-instance \\\n  --db-instance-identifier ${item.id} \\\n  --region ${item.region}`;
    if (item.type.includes("VPC")) {
      if (item.actionable === false || item.metrics?.actionable === false) {
        return `# Informational / blocked — do not delete from Tuff\n# ${item.recommended_action || "Review dependencies in the AWS console."}`;
      }
      return (
        `# Ordered cleanup then delete (Tuff performs these steps)\n` +
        `aws ec2 describe-internet-gateways --filters Name=attachment.vpc-id,Values=${item.id} --region ${item.region}\n` +
        `aws ec2 delete-subnet --subnet-id <subnet-id> --region ${item.region}\n` +
        `aws ec2 delete-vpc --vpc-id ${item.id} --region ${item.region}`
      );
    }
    if (item.type.includes("Stopped"))
      return `aws ec2 terminate-instances \\\n  --instance-ids ${item.id} \\\n  --region ${item.region}`;
    // Checked after the more specific types, because "Scaling Candidate (EC2)"
    // also contains "EC2".
    if (item.type.includes("EC2"))
      return `aws ec2 stop-instances \\\n  --instance-ids ${item.id} \\\n  --region ${item.region}`;
    return `aws s3api put-public-access-block \\\n  --bucket ${item.id} \\\n  --public-access-block-configuration \\\n  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"`;
  };

  return (
    <div
      style={{
        background: "var(--bg-surface-elevated)",
        border: "1px solid var(--border-default)",
        borderRadius: "8px",
        padding: "20px",
        position: "sticky",
        top: "140px",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          marginBottom: "16px",
        }}
      >
        <span
          style={{
            fontSize: "10px",
            textTransform: "uppercase",
            letterSpacing: ".1em",
            color: "var(--text-primary)",
            fontWeight: "bold",
          }}
        >
          Agent Script Context
        </span>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close script context"
          style={{
            background: "transparent",
            border: "none",
            color: "var(--text-muted)",
            cursor: "pointer",
            fontSize: "14px",
          }}
        >
          ✕
        </button>
      </div>

      <div
        style={{
          fontSize: "12px",
          color: "var(--text-primary)",
          fontFamily: "monospace",
          marginBottom: "6px",
          wordBreak: "break-all",
        }}
      >
        {selectedFinding.id}
      </div>
      <p
        style={{
          fontSize: "12px",
          color: "var(--text-secondary)",
          lineHeight: "1.45",
          marginBottom: "16px",
        }}
      >
        {selectedFinding.explanation}
      </p>

      <div
        style={{
          fontSize: "10px",
          textTransform: "uppercase",
          color: "var(--text-muted)",
          marginBottom: "6px",
          fontFamily: "monospace",
        }}
      >
        Target Action Script CLI Payload
      </div>
      <pre
        style={{
          background: "var(--term-bg)",
          border: "1px solid var(--border-default)",
          padding: "12px",
          borderRadius: "6px",
          color: "var(--term-green)",
          fontSize: "11px",
          fontFamily: "monospace",
          overflowX: "auto",
          whiteSpace: "pre-wrap",
          lineHeight: "1.5",
        }}
      >
        {generateBashCommand(selectedFinding)}
      </pre>

      <div
        style={{
          marginTop: "20px",
          padding: "12px",
          background: "var(--bg-subtle)",
          borderRadius: "6px",
          borderLeft: "2px solid var(--accent)",
        }}
      >
        <div
          style={{
            fontSize: "10px",
            color: "var(--text-primary)",
            textTransform: "uppercase",
            fontWeight: 600,
            marginBottom: "4px",
          }}
        >
          Business System Impact Summary
        </div>
        <div
          style={{
            fontSize: "12px",
            color: "var(--text-secondary)",
            lineHeight: "1.45",
          }}
        >
          {selectedFinding.business_impact}
        </div>
      </div>
    </div>
  );
}
