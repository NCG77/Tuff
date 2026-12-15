import React from 'react';
import Link from 'next/link';
import {
  ArrowRight,
  BookOpen,
  Info,
  Key,
  Shield,
  Terminal,
  Zap,
} from 'lucide-react';
import styles from '@/app/src/main_page/page.module.css';

export default function HelpPanel({ onUpgradeClick }: { onUpgradeClick: () => void }) {
  return (
    <div className={styles.helpContainer}>
      <div className={styles.helpInner}>
        <div className={styles.helpHero}>
          <h2 className={styles.helpHeroTitle}>TUFF Support &amp; Documentation</h2>
          <p className={styles.helpHeroSubtitle}>
            Zero-custody AWS FinOps setup, local MCP usage, CloudTrail least-privilege IAM, and
            plans.
          </p>
        </div>

        <section className={styles.helpSection}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <Key size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>
              Connecting AWS via Cross-Account IAM Role (sts:AssumeRole)
            </h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Tuff never asks for static IAM access keys. Instead, you connect an AWS account by
              granting a dedicated Cross-Account IAM Role assumed via short-lived{' '}
              <code>sts:AssumeRole</code> tokens and protected by a server-generated{' '}
              <code>ExternalId</code>.
            </p>
            <ol>
              <li>
                <strong>Open Connect AWS Account:</strong> Copy your tenant-specific{' '}
                <code>ExternalId</code> and launch the <strong>1-Click CloudFormation Quick-Create</strong>{' '}
                link directly in the AWS Console (or apply the generated Terraform role module).
              </li>
              <li>
                <strong>Review Read-Only Default Permissions:</strong> The default stack attaches
                read-only permissions across 10 AWS services &amp; resources (EC2, EBS, S3, VPC,
                RDS, NAT Gateways, Elastic IPs, Snapshots, ELB, and CloudWatch Logs).
              </li>
              <li>
                <strong>Paste the Role ARN:</strong> Once the CloudFormation stack finishes, copy
                the output <code>RoleArn</code> into Tuff, pick your regions, and run your first
                audit.
              </li>
              <li>
                <strong>Harden with CloudTrail Least-Privilege IAM:</strong> After scanning, Tuff can
                analyze CloudTrail activity and IAM Access Analyzer findings to generate a scoped
                least-privilege IAM policy tailored to what your workloads actually use.
              </li>
            </ol>
            <div className={styles.helpNote}>
              <Info size={20} style={{ flexShrink: 0, marginTop: '2px' }} />
              <p style={{ margin: 0, fontSize: '14px' }}>
                <strong>Zero Credential Custody:</strong> Tuff stores only your Role ARN and
                server-generated <code>ExternalId</code> (preventing Confused Deputy attacks).
                Temporary STS tokens live strictly in request memory during a scan. Read the full{' '}
                <Link
                  href="/security"
                  style={{ color: 'var(--accent-strong)', fontWeight: 600 }}
                >
                  Security &amp; Trust Pack
                </Link>
                .
              </p>
            </div>
          </div>
        </section>

        <section className={styles.helpSection}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <Terminal size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>Local IDE &amp; Agent MCP (uvx tuff-mcp)</h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Run Tuff directly from Cursor, Claude Desktop, Windsurf, or any MCP-compatible client
              using our lean 7-tool local server—free and unlimited on every plan:
            </p>
            <ol>
              <li>
                <strong>Launch locally:</strong> Configure your MCP client with{' '}
                <code>uvx tuff-mcp</code>. It uses your local AWS SSO/profile credentials without
                sending keys to any external server.
              </li>
              <li>
                <strong>Read-Only by Default:</strong> By default, <code>uvx tuff-mcp</code> exposes
                read-only inspection and Fix-as-a-PR Terraform HCL / AWS CLI diff generation.
              </li>
              <li>
                <strong>Opt-in Mutations:</strong> Direct execution tools remain locked unless you
                explicitly start the server with <code>uvx tuff-mcp --allow-write</code> and confirm
                each action.
              </li>
            </ol>
          </div>
        </section>

        <section className={styles.helpSection}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <Zap size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>Real-Time EventBridge Sync</h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Tuff can prune findings automatically when you clean up resources directly in AWS:
            </p>
            <ol>
              <li>
                <strong>Create an EventBridge rule:</strong> Match{' '}
                <em>AWS API Call via CloudTrail</em> for lifecycle events such as{' '}
                <code>TerminateInstances</code>, <code>DeleteVolume</code>,{' '}
                <code>DeleteDBInstance</code>, <code>DeleteBucket</code>,{' '}
                <code>DeleteNatGateway</code>, and <code>ReleaseAddress</code>.
              </li>
              <li>
                <strong>Point it at Tuff:</strong> Target{' '}
                <code>/api/webhooks/aws?user_id=&lt;your Tuff user id&gt;</code> via an API
                Destination or SNS HTTPS subscription.
              </li>
              <li>
                <strong>Include the shared secret header:</strong> Attach{' '}
                <code>X-Tuff-Webhook-Secret</code> matching your deployment&apos;s{' '}
                <code>AWS_WEBHOOK_SECRET</code> so unauthorized requests are rejected.
              </li>
            </ol>
          </div>
        </section>

        <section className={styles.helpSection}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <BookOpen size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>Application Manual</h3>
          </div>

          <div className={styles.helpManualGrid}>
            <div className={styles.helpCard}>
              <h4 className={styles.helpCardTitle}>Cloud Overview &amp; ZDR AI</h4>
              <p className={styles.helpCardText}>
                Review findings across 10 AWS services &amp; resources. AI explanations use
                Zero Data Retention (ZDR) routing with pseudonymized IDs—or toggle No-AI mode for
                purely deterministic output.
              </p>
            </div>

            <div className={styles.helpCard}>
              <h4 className={styles.helpCardTitle}>Fix-as-a-PR &amp; Cost Explorer</h4>
              <p className={styles.helpCardText}>
                Inspect monthly savings estimates alongside copy-ready Terraform HCL diffs, AWS CLI
                commands, or automated GitHub PRs—nothing changes until you approve it.
              </p>
            </div>

            <div className={styles.helpCard}>
              <h4 className={styles.helpCardTitle}>Alerts, IAM &amp; Audit Logs</h4>
              <p className={styles.helpCardText}>
                Route waste alerts to Slack/Discord, generate CloudTrail least-privilege IAM
                policies, and review every approval in the per-tenant RLS-isolated audit trail.
              </p>
            </div>
          </div>
        </section>

        <section className={`${styles.helpSection} ${styles.helpProSection}`}>
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <Shield size={22} />
            </div>
            <h3 className={styles.helpSectionTitle}>Plans &amp; Pricing</h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Choose monthly or yearly billing (save ~17% yearly) in USD via Dodo Payments (Global
              Merchant of Record) or INR via Razorpay (UPI &amp; cards):
            </p>
            <ul>
              <li>
                <strong>Free / Local MCP ($0 / ₹0):</strong> 1 AWS account, manual scans, 15 AI
                explanations/mo, CLI &amp; Terraform diffs, and unlimited local{' '}
                <code>uvx tuff-mcp</code>.
              </li>
              <li>
                <strong>Indie / Builder ($19/mo · $190/yr | ₹999/mo · ₹9,999/yr):</strong> Up to 3
                AWS accounts, daily automated scans, Slack/Discord alerts, unlimited ZDR AI
                analysis, and 90-day history.
              </li>
              <li>
                <strong>Startup / Team ($49/mo · $490/yr | ₹2,999/mo · ₹29,999/yr):</strong> Up to
                10 AWS accounts, 5 team seats, GitHub Fix-as-a-PR, CloudTrail least-privilege IAM +
                Access Analyzer, and 1-year audit trail.
              </li>
              <li>
                <strong>Agency / Consultant ($129/mo · $1,290/yr | ₹7,999/mo · ₹79,999/yr):</strong>{' '}
                Up to 25 client AWS accounts, client-isolated workspaces, and white-label Agency PDF
                audit reports.
              </li>
            </ul>
          </div>

          <button
            type="button"
            onClick={onUpgradeClick}
            className={styles.helpProBtn}
          >
            Compare Plans &amp; Upgrade <ArrowRight size={18} />
          </button>
        </section>
      </div>
    </div>
  );
}
