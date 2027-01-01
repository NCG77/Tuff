"use client";

import { useState } from "react";
import AccessibleTabs, { type AccessibleTabItem } from "@/app/components/AccessibleTabs";
import { useLiveAnnouncer } from "@/app/context/LiveAnnouncerContext";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import type { Finding } from "@/app/lib/types";

interface CodeDrawerProps {
  selectedFinding: Finding | null;
  onClose?: () => void;
  embedded?: boolean;
}

type CodeTab = "cli" | "terraform";

function sanitizeTfName(resourceId: string): string {
  return resourceId.replace(/[^a-zA-Z0-9_]/g, "_").replace(/^_+|_+$/g, "") || "target";
}

/**
 * Strictly POSIX single-quote a string so shell metacharacters cannot execute
 * when users copy and paste generated AWS CLI commands.
 */
export function shellQuote(val: string): string {
  return `'${String(val).replace(/'/g, "'\\''")}'`;
}

function generateCliFallback(item: Finding): string {
  const lower = item.type.toLowerCase();
  const id = shellQuote(item.id);
  const region = shellQuote(item.region || "us-east-1");

  if (lower.includes("nat")) {
    return `aws ec2 delete-nat-gateway \\\n  --nat-gateway-id ${id} \\\n  --region ${region}`;
  }
  if (lower.includes("elastic ip") || lower.includes("elastic_ip")) {
    return `aws ec2 release-address \\\n  --allocation-id ${id} \\\n  --region ${region}`;
  }
  if (lower.includes("snapshot")) {
    return `aws ec2 delete-snapshot \\\n  --snapshot-id ${id} \\\n  --region ${region}`;
  }
  if (lower.includes("load balancer") || lower.includes("load_balancer")) {
    return `aws elbv2 delete-load-balancer \\\n  --load-balancer-arn ${id} \\\n  --region ${region}`;
  }
  if (lower.includes("log")) {
    return `aws logs put-retention-policy \\\n  --log-group-name ${id} \\\n  --retention-in-days 30 \\\n  --region ${region}`;
  }
  if (lower.includes("volume")) {
    const snapDescription = shellQuote(`tuff-pre-delete-${item.id}`);
    return (
      `aws ec2 create-snapshot --volume-id ${id} --description ${snapDescription} --region ${region} && \\\n` +
      `aws ec2 delete-volume --volume-id ${id} --region ${region}`
    );
  }
  if (lower.includes("rds")) {
    return `aws rds stop-db-instance \\\n  --db-instance-identifier ${id} \\\n  --region ${region}`;
  }
  if (lower.includes("vpc")) {
    if (item.actionable === false || item.metrics?.actionable === false) {
      const safeNote = String(
        item.recommended_action || "Review dependencies in the AWS console.",
      ).replace(/[\r\n]+/g, " ");
      return `# Informational / blocked — do not delete from Tuff\n# ${safeNote}`;
    }
    const vpcFilter = shellQuote(`Name=attachment.vpc-id,Values=${item.id}`);
    return (
      `# Ordered cleanup then delete (Tuff performs these steps)\n` +
      `aws ec2 describe-internet-gateways --filters ${vpcFilter} --region ${region}\n` +
      `aws ec2 delete-vpc --vpc-id ${id} --region ${region}`
    );
  }
  if (lower.includes("scaling")) {
    const suggested = String(item.metrics?.suggested_type || "t3.micro");
    const instanceTypePayload = shellQuote(JSON.stringify({ Value: suggested }));
    return (
      `aws ec2 stop-instances --instance-ids ${id} --region ${region} && \\\n` +
      `aws ec2 modify-instance-attribute --instance-id ${id} --instance-type ${instanceTypePayload} --region ${region} && \\\n` +
      `aws ec2 start-instances --instance-ids ${id} --region ${region}`
    );
  }
  if (lower.includes("stopped")) {
    return `aws ec2 terminate-instances \\\n  --instance-ids ${id} \\\n  --region ${region}`;
  }
  if (lower.includes("security group") || lower.includes("security_group")) {
    const proto = shellQuote(String(item.metrics?.protocol ?? "tcp"));
    const port = shellQuote(String(item.metrics?.from_port ?? item.metrics?.port ?? 22));
    const cidr = shellQuote(String(item.metrics?.cidr ?? "0.0.0.0/0"));
    return (
      `aws ec2 revoke-security-group-ingress \\\n` +
      `  --group-id ${id} \\\n` +
      `  --protocol ${proto} \\\n` +
      `  --port ${port} \\\n` +
      `  --cidr ${cidr} \\\n` +
      `  --region ${region}`
    );
  }
  if (lower.includes("bedrock")) {
    return (
      `aws bedrock delete-provisioned-model-throughput \\\n` +
      `  --provisioned-model-id ${id} \\\n` +
      `  --region ${region}`
    );
  }
  if (
    lower.includes("sagemaker") ||
    lower.includes("ai endpoint") ||
    lower.includes("ai_endpoint")
  ) {
    return (
      `aws sagemaker delete-endpoint \\\n` +
      `  --endpoint-name ${id} \\\n` +
      `  --region ${region}`
    );
  }
  if (lower.includes("ec2")) {
    return `aws ec2 stop-instances \\\n  --instance-ids ${id} \\\n  --region ${region}`;
  }
  return `aws s3api put-public-access-block \\\n  --bucket ${id} \\\n  --public-access-block-configuration \\\n  'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'`;
}

/** Generate a deterministic Terraform HCL diff fallback when the backend omits `terraform_diff`. */
export function generateTerraformFallback(item: Finding): string {
  const lower = item.type.toLowerCase();
  const tfName = sanitizeTfName(item.id);

  if (lower.includes("security group") || lower.includes("security_group")) {
    const proto = String(item.metrics?.protocol ?? "tcp");
    const fromPort = item.metrics?.from_port ?? item.metrics?.port ?? 22;
    const toPort = item.metrics?.to_port ?? fromPort;
    const cidr = String(item.metrics?.cidr ?? "0.0.0.0/0");
    return (
      `resource "aws_security_group" "${tfName}" {\n` +
      `  # Revoke public ${cidr} ingress on ${item.id}\n` +
      `- ingress {\n` +
      `-   from_port   = ${fromPort}\n` +
      `-   to_port     = ${toPort}\n` +
      `-   protocol    = "${proto}"\n` +
      `-   cidr_blocks = ["${cidr}"]\n` +
      `- }\n` +
      `}`
    );
  }
  if (lower.includes("bedrock")) {
    return `- resource "aws_bedrock_provisioned_model_throughput" "${tfName}" {\n-   provisioned_model_name = "${item.id}"\n- }`;
  }
  if (
    lower.includes("sagemaker") ||
    lower.includes("ai endpoint") ||
    lower.includes("ai_endpoint")
  ) {
    return `- resource "aws_sagemaker_endpoint" "${tfName}" {\n-   name = "${item.id}"\n- }`;
  }

  if (lower.includes("nat")) {
    return `- resource "aws_nat_gateway" "${tfName}" {\n-   id = "${item.id}"\n- }`;
  }
  if (lower.includes("elastic ip") || lower.includes("elastic_ip")) {
    return `- resource "aws_eip" "${tfName}" {\n-   allocation_id = "${item.id}"\n- }`;
  }
  if (lower.includes("snapshot")) {
    return `- resource "aws_ebs_snapshot" "${tfName}" {\n-   id = "${item.id}"\n- }`;
  }
  if (lower.includes("load balancer") || lower.includes("load_balancer")) {
    return `- resource "aws_lb" "${tfName}" {\n-   arn = "${item.id}"\n- }`;
  }
  if (lower.includes("log")) {
    return (
      `resource "aws_cloudwatch_log_group" "${tfName}" {\n` +
      `  name              = "${item.id}"\n` +
      `+ retention_in_days = 30\n` +
      `}`
    );
  }
  if (lower.includes("volume")) {
    return `- resource "aws_ebs_volume" "${tfName}" {\n-   id = "${item.id}"\n- }`;
  }
  if (lower.includes("s3")) {
    return (
      `resource "aws_s3_bucket_public_access_block" "${tfName}" {\n` +
      `  bucket                  = "${item.id}"\n` +
      `+ block_public_acls       = true\n` +
      `+ ignore_public_acls      = true\n` +
      `+ block_public_policy     = true\n` +
      `+ restrict_public_buckets = true\n` +
      `}`
    );
  }
  if (lower.includes("scaling")) {
    const curType = item.metrics?.instance_type || item.inst || "<current_type>";
    const suggested = item.metrics?.suggested_type || "t3.micro";
    return (
      `resource "aws_instance" "${tfName}" {\n` +
      `- instance_type = "${curType}"\n` +
      `+ instance_type = "${suggested}"\n` +
      `}`
    );
  }
  if (lower.includes("rds")) {
    return (
      `# Stop idle RDS instance or remove unused database\n` +
      `resource "aws_db_instance" "${tfName}" {\n` +
      `  identifier = "${item.id}"\n` +
      `}`
    );
  }
  if (lower.includes("vpc")) {
    return `- resource "aws_vpc" "${tfName}" {\n-   id = "${item.id}"\n- }`;
  }
  return `- resource "aws_instance" "${tfName}" {\n-   id = "${item.id}"\n- }`;
}

/**
 * Displays deterministic AWS CLI commands and Terraform HCL diffs for a finding,
 * preferring server-provided `cli_command` / `terraform_diff` with local fallback.
 */
export default function CodeDrawer({
  selectedFinding,
  onClose,
  embedded = false,
}: CodeDrawerProps) {
  const { announce } = useLiveAnnouncer();
  const [activeTab, setActiveTab] = useState<CodeTab>("cli");
  const [copiedTab, setCopiedTab] = useState<CodeTab | null>(null);

  if (!selectedFinding) return null;

  const cliPayload = selectedFinding.cli_command?.trim() || generateCliFallback(selectedFinding);
  const terraformPayload =
    selectedFinding.terraform_diff?.trim() || generateTerraformFallback(selectedFinding);
  const activePayload = activeTab === "cli" ? cliPayload : terraformPayload;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activePayload);
      setCopiedTab(activeTab);
      announce(
        activeTab === "cli"
          ? "AWS CLI copied to clipboard"
          : "Terraform HCL copied to clipboard",
      );
      setTimeout(() => {
        setCopiedTab((curr) => (curr === activeTab ? null : curr));
      }, 2000);
    } catch {
      // Clipboard API may be blocked in insecure contexts.
    }
  };

  const tabs: AccessibleTabItem<CodeTab>[] = [
    {
      id: "cli",
      label: "AWS CLI",
      panel: <pre className={styles.codePre}>{cliPayload}</pre>,
    },
    {
      id: "terraform",
      label: "Terraform HCL",
      panel: <pre className={styles.codePre}>{terraformPayload}</pre>,
    },
  ];

  return (
    <div
      className={
        embedded
          ? `${styles.codeDrawerCard} ${styles.codeDrawerEmbedded}`
          : styles.codeDrawerCard
      }
    >
      <div className={styles.codeDrawerHeader}>
        <span className={styles.codeDrawerTitle}>
          Deterministic Remediation Code
        </span>
        {!embedded && onClose && (
          <button
            type="button"
            onClick={onClose}
            aria-label="Close script context"
            className={styles.codeDrawerCloseBtn}
          >
            ✕
          </button>
        )}
      </div>

      <AccessibleTabs
        tabs={tabs}
        activeTab={activeTab}
        onChange={setActiveTab}
        ariaLabel="Remediation format"
        tabListClassName={styles.codeTabsRow}
        tabClassName={styles.codeTabBtn}
        activeTabClassName={styles.codeTabBtnActive}
        trailingAction={
          <button
            type="button"
            onClick={handleCopy}
            className={styles.codeCopyBtn}
          >
            {copiedTab === activeTab ? "Copied ✓" : "Copy"}
          </button>
        }
      />
    </div>
  );
}
