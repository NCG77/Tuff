import React from 'react';
import Link from 'next/link';
import {
  Activity,
  ArrowRight,
  BookOpen,
  ExternalLink,
  Info,
  Key,
  LifeBuoy,
  Shield,
  Terminal,
  Zap,
} from 'lucide-react';
import { buildSupportHref, getSupportConfig } from '@/app/lib/support';
import styles from '@/app/src/(auth)/main_page/page.module.css';

export default function HelpPanel({ onUpgradeClick }: { onUpgradeClick: () => void }) {
  const supportConfig = getSupportConfig();
  const supportHref = buildSupportHref({ subject: 'Tuff Support Request' });
  const isExternalSupport = Boolean(supportConfig.supportPortalUrl);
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
                <strong>Open Connect AWS Account:</strong> Copy your unique{' '}
                <code>ExternalId</code> (a secret tag that prevents another customer from tricking
                Tuff into reading your account) and launch the{' '}
                <strong>1-Click CloudFormation Quick-Create</strong> link in the AWS Console—or
                switch to the <strong>Terraform HCL Module</strong> tab to apply the copy-ready
                setup for <code>TuffReadOnlyAuditRole</code>.{' '}
                <em>(If cross-account onboarding is not yet enabled on a self-hosted server, you can
                still test locally using the Local Dev Fallback.)</em>
              </li>
              <li>
                <strong>Review Read-Only Default Permissions:</strong> The default stack and
                Terraform module attach read-only permissions for 13+ checks across 12+ AWS services
                (EC2, EBS incl. gp2→gp3, S3 hardening, VPC, RDS, NAT Gateways, Elastic IPs,
                Snapshots, ELB, CloudWatch Logs, Security Groups incl. DB/cache ports, and
                SageMaker/Bedrock AI endpoints).
              </li>
              <li>
                <strong>Paste into &ldquo;2. IAM Role ARN&rdquo;:</strong> Once your stack finishes,
                open <strong>AWS CloudFormation → Outputs</strong> (or your Terraform output), copy
                the <code>RoleArn</code> value into the <strong>2. IAM Role ARN</strong> field in
                Tuff, pick your regions, and run your first audit.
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
            <h3 className={styles.helpSectionTitle}>Local IDE &amp; Agent MCP (tuff-mcp)</h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Run Tuff directly from Cursor, Claude Desktop, Windsurf, or any MCP-compatible client
              using our lean 7-tool local server—free and unlimited on every plan:
            </p>
            <ol>
              <li>
                <strong>Launch locally:</strong> Install <code>uv</code> (Python package runner) and
                configure your MCP client with <code>uvx --from ./backend tuff-mcp</code> (PyPI coming soon). It uses your local AWS
                SSO/profile credentials without sending keys to any external server.
              </li>
              <li>
                <strong>Read-Only by Default:</strong> By default, <code>tuff-mcp</code> exposes
                read-only inspection and Fix-as-a-PR Terraform HCL / AWS CLI diff generation.
              </li>
              <li>
                <strong>Opt-in Mutations:</strong> Direct execution tools remain locked unless you
                explicitly start the server with <code>uvx --from ./backend tuff-mcp --allow-write</code> and confirm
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
                <strong>Generate a per-connection webhook token:</strong> After saving your first AWS
                role in <strong>Connect AWS Account</strong>, click{' '}
                <strong>Generate / Rotate Webhook Token</strong> next to that saved connection
                (the button appears once a connection exists). Copy the token immediately—it is
                shown only once.
              </li>
              <li>
                <strong>Create an EventBridge rule:</strong> Match{' '}
                <em>AWS API Call via CloudTrail</em> for lifecycle events such as{' '}
                <code>TerminateInstances</code>, <code>DeleteVolume</code>,{' '}
                <code>DeleteDBInstance</code>, <code>DeleteBucket</code>,{' '}
                <code>DeleteNatGateway</code>, and <code>ReleaseAddress</code>.
              </li>
              <li>
                <strong>Point it at Tuff:</strong> Target <code>/api/webhooks/aws</code> via an API
                Destination or SNS HTTPS subscription and send your token in the{' '}
                <code>X-Tuff-Webhook-Token</code> header. No query-string user IDs or shared global
                secrets are used.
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
                Review findings for 13+ checks across 12+ AWS services. AI explanations use
                Zero Data Retention (ZDR) routing with pseudonymized IDs—or toggle{' '}
                <strong>No-AI / Deterministic Mode</strong> for purely rule-based output.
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
              Choose monthly or yearly billing in USD via PayPal or INR via Razorpay.
            </p>
            <ul>
              <li>
                <strong>Free / Local MCP ($0 / ₹0):</strong> 1 AWS account, manual scans, 15 AI
                explanations/mo, <strong>No-AI / Deterministic Mode</strong>, CLI &amp; Terraform
                diffs, and unlimited local <code>uvx --from ./backend tuff-mcp</code> (PyPI coming soon).
              </li>
              <li>
                <strong>Indie / Builder ($19/mo · $190/yr | ₹999/mo · ₹9,999/yr):</strong> Up to 3
                AWS accounts, self-serve daily/weekly scheduled scans, drift history, Slack/Discord/Email
                alerts, and 10,000 AI explanations/mo.
              </li>
              <li>
                <strong>Startup / Team ($49/mo · $490/yr | ₹2,999/mo · ₹29,999/yr):</strong> Up to
                10 AWS accounts, 50,000 AI explanations/mo, confirmed destructive remediations,
                GitHub Fix-as-a-PR (safe <code>.tuff/remediations/*.md</code> proposals), CloudTrail
                least-privilege IAM + Access Analyzer, and audit report exports.
              </li>
              <li>
                <strong>Agency / Consultant ($129/mo · $1,290/yr | ₹7,999/mo · ₹79,999/yr):</strong>{' '}
                Up to 25 client AWS accounts, 200,000 AI explanations/mo, cross-account portfolio
                rollup, and white-label HTML, Markdown, JSON &amp; printable PDF reports.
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

        <section className={styles.helpSection} aria-labelledby="help-support-heading">
          <div className={styles.helpSectionHeader}>
            <div className={styles.helpIconBox}>
              <LifeBuoy size={22} />
            </div>
            <h3 id="help-support-heading" className={styles.helpSectionTitle}>
              Support &amp; Troubleshooting
            </h3>
          </div>

          <div className={styles.helpBody}>
            <p>
              Need help with an audit error, IAM role setup, or billing question? Reach our support
              team directly or check live service health before retrying.
            </p>

            <div className={styles.helpSupportLinks}>
              <a
                href={supportHref}
                target={isExternalSupport ? '_blank' : undefined}
                rel={isExternalSupport ? 'noopener noreferrer' : undefined}
                className={styles.helpSupportLinkPrimary}
              >
                <LifeBuoy size={16} aria-hidden="true" />
                <span>
                  {isExternalSupport
                    ? 'Open Support Portal'
                    : `Contact Support (${supportConfig.supportEmail})`}
                </span>
                {isExternalSupport && <ExternalLink size={14} aria-hidden="true" />}
              </a>

              <a
                href={supportConfig.statusUrl}
                target="_blank"
                rel="noopener noreferrer"
                className={styles.helpSupportLinkSecondary}
              >
                <Activity size={16} aria-hidden="true" />
                <span>Service Status</span>
                <ExternalLink size={14} aria-hidden="true" />
              </a>
            </div>

            <div className={styles.helpManualGrid} style={{ marginTop: '1rem' }}>
              <div className={styles.helpCard}>
                <h4 className={styles.helpCardTitle}>IAM Permission Errors</h4>
                <p className={styles.helpCardText}>
                  Verify your cross-account role trust policy includes Tuff&apos;s AWS account ID
                  and exact <code>ExternalId</code>, then confirm read-only audit permissions are
                  attached. Re-apply the CloudFormation or Terraform stack from{' '}
                  <strong>Connect AWS Account</strong> if policies drifted.
                </p>
              </div>

              <div className={styles.helpCard}>
                <h4 className={styles.helpCardTitle}>Region Scan Errors</h4>
                <p className={styles.helpCardText}>
                  Partial scans usually occur when an AWS region is opted-out, throttled, or
                  temporarily unreachable. Use <strong>Retry Failed Regions</strong> in the warning
                  banner to rescan only the missed regions, and expand failed rows in{' '}
                  <strong>Logs → Scan History</strong> for full details.
                </p>
              </div>

              <div className={styles.helpCard}>
                <h4 className={styles.helpCardTitle}>Billing &amp; Payment Errors</h4>
                <p className={styles.helpCardText}>
                  If checkout confirmation is delayed, do not submit a second payment—wait 1–2
                  minutes and refresh billing status. If you were charged without plan activation,
                  contact support with your account email and the billing error reference ID.
                </p>
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
