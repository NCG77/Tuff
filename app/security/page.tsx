import type { Metadata } from 'next';
import Link from 'next/link';
import {
  ArrowLeft,
  Cpu,
  Database,
  FileCode2,
  KeyRound,
  Lock,
  Scale,
  Server,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import ThemeToggle from '@/app/components/ThemeToggle';
import DataTable, { type DataTableColumn } from '@/app/components/DataTable';

export const metadata: Metadata = {
  title: 'Security & Trust Pack',
  description:
    'Zero credential custody (sts:AssumeRole + ExternalId), read-only defaults, Zero Data Retention (ZDR) LLM routing, sub-processor isolation, and liability terms.',
};

interface TrustCard {
  id: string;
  eyebrow: string;
  title: string;
  icon: 'key' | 'terminal' | 'cpu' | 'database';
  points: { label: string; detail: string }[];
}

const TRUST_PILLARS: TrustCard[] = [
  {
    id: 'zero-custody',
    eyebrow: '01 · Identity & Access',
    title: 'Zero Credential Custody',
    icon: 'key',
    points: [
      {
        label: 'Cross-Account IAM Role (sts:AssumeRole)',
        detail:
          'Both the cloud API and multi-tenant HTTP MCP server connect to AWS exclusively through short-lived STS session tokens assumed via a dedicated cross-account IAM role. Dev-only plaintext fallbacks are strictly disabled outside ENVIRONMENT=development.',
      },
      {
        label: 'Mandatory Per-Tenant ExternalId',
        detail:
          'Every tenant workspace receives a cryptographically random, server-generated ExternalId embedded into the IAM trust policy and enforced on every sts:AssumeRole call across API and multi-tenant HTTP MCP workflows to prevent confused-deputy access.',
      },
      {
        label: 'Zero Static Keys in Browser Bundles & AEAD Storage',
        detail:
          'Legacy client-side key encryption (NEXT_PUBLIC_ENCRYPTION_KEY) has been completely eliminated. Server-side integration secrets (such as webhook URLs) are encrypted at rest using HKDF-SHA256 key derivation and AES-256-GCM (v3.) envelope format.',
      },
    ],
  },
  {
    id: 'read-only',
    eyebrow: '02 · Blast-Radius Control',
    title: 'Read-Only by Default & Safe Remediation',
    icon: 'terminal',
    points: [
      {
        label: '13+ Read-Only Cloud Checks (12+ Services)',
        detail:
          'Audits cover EC2, EBS (including gp2→gp3), S3, VPC, RDS, NAT Gateways, Elastic IPs, Snapshots, ELB, CloudWatch Logs, Security Groups (including DB/cache ports), SageMaker, and Bedrock using strictly read-only Describe, List, GetMetricData, and GetMetricStatistics calls.',
      },
      {
        label: 'Single-Use Confirmation Tokens (5-min TTL)',
        detail:
          'State-changing and destructive actions require an explicit single-use confirmation token (CSPRNG, SHA-256 hashed, 5-minute TTL) bound to the user, connection, resource, region, and action type. Local tuff-mcp (uvx --from ./backend tuff-mcp; PyPI coming soon) stays read-only unless --allow-write is passed.',
      },
      {
        label: 'Destructive Safeguards & Rollback Warnings (Startup+)',
        detail:
          'Destructive actions (Startup+ tiers) require typing the exact resource ID and display rollback/snapshot availability warnings—explicitly noting resources without snapshot rollback (such as VPC, NAT Gateway, and Elastic IP).',
      },
    ],
  },
  {
    id: 'zdr-privacy',
    eyebrow: '03 · AI & Prompt Privacy',
    title: 'Fail-Closed Zero Data Retention (ZDR) AI',
    icon: 'cpu',
    points: [
      {
        label: 'Fail-Closed ZDR Model Routing',
        detail:
          'AI explanations route strictly to OpenRouter ZDR (zdr: true, data_collection: "deny") or explicitly verified Groq ZDR (TUFF_GROQ_ZDR_VERIFIED=true). If neither ZDR provider is enabled, Tuff fails closed to deterministic No-AI mode.',
      },
      {
        label: 'Pre-Inference Redaction & Pseudonymization',
        detail:
          'Before telemetry leaves our boundary, deterministic redaction masks AWS account IDs, ARNs, IPv4 & IPv6 addresses, resource IDs, DNS/SG/log group/endpoint names, and inline secret values (AWS keys, API/payment tokens, webhook URLs, DB URIs, auth headers).',
      },
      {
        label: 'Prompt Isolation & Deterministic No-AI Mode',
        detail:
          'Cloud telemetry is delimiter-isolated as untrusted data before inference. Need zero external LLM calls? Deterministic No-AI mode delivers full waste pricing, Terraform HCL diffs, and POSIX-escaped AWS CLI commands.',
      },
    ],
  },
];

interface SubProcessor {
  name: string;
  role: string;
  isolation: string;
}

const SUB_PROCESSORS: SubProcessor[] = [
  {
    name: 'Neon Serverless PostgreSQL',
    role: 'Primary application & audit-trail storage',
    isolation:
      'PostgreSQL RLS enforced per transaction via non-owner tuff_app role (NOBYPASSRLS, SET LOCAL app.current_user_id)',
  },
  {
    name: 'Vercel',
    role: 'Next.js frontend edge delivery',
    isolation: 'Stateless edge rendering; no AWS credentials or telemetry payloads cached',
  },
  {
    name: 'Render',
    role: 'FastAPI scanning & orchestration backend',
    isolation: 'Ephemeral STS credentials held strictly in request memory for scan duration',
  },
  {
    name: 'Cloudflare (DNS / WAF / Turnstile)',
    role: 'DNS, web application firewall & bot protection',
    isolation: 'Edge TLS termination and abuse filtering without storing AWS telemetry payloads',
  },
  {
    name: 'Firebase Authentication',
    role: 'User identity & JWT session issuance',
    isolation: 'Verified server-side per request with revocation checks; maps UID to tenant RLS context',
  },
  {
    name: 'OpenRouter / Groq (ZDR)',
    role: 'Zero Data Retention LLM inference',
    isolation:
      'Fail-closed routing (zdr: true, data_collection: "deny" or TUFF_GROQ_ZDR_VERIFIED=true) with pseudonymized payloads',
  },
  {
    name: 'Razorpay (INR)',
    role: 'Indian (INR) subscription billing',
    isolation: 'PCI-DSS compliant hosted checkout; Tuff never handles card or UPI credentials',
  },
  {
    name: 'PayPal (USD)',
    role: 'International (USD) subscription billing',
    isolation: 'PayPal hosts checkout and handles payment credentials; strict approval-URL allowlisting',
  },
  {
    name: 'GitHub (api.github.com)',
    role: 'Fix-as-a-PR proposal automation (Startup+)',
    isolation: 'Scoped repository API calls initiated explicitly by authenticated tenant actions',
  },
  {
    name: 'Slack / Discord (webhooks)',
    role: 'Waste alerts & scheduled scan digests',
    isolation: 'SSRF-safe pinned-IP HTTPS egress to strict webhook allowlists; URLs encrypted at rest (AES-GCM)',
  },
  {
    name: 'Resend',
    role: 'Email digests & operational notifications',
    isolation: 'Outbound digest delivery via HTTPS API with redirects disabled and masked logs',
  },
  {
    name: 'Upstash',
    role: 'Distributed rate limiting',
    isolation: 'Stores ephemeral hashed rate-limit counters only; no AWS telemetry or secrets',
  },
  {
    name: 'Sentry',
    role: 'Error monitoring & diagnostics',
    isolation: 'Scrubbed runtime error telemetry with secrets, tokens, and credentials redacted',
  },
  {
    name: 'AWS (STS control plane)',
    role: 'Short-lived cross-account session issuance',
    isolation: 'sts:AssumeRole with mandatory per-tenant ExternalId and customer-managed IAM trust policy',
  },
];

const SUB_PROCESSOR_COLUMNS: DataTableColumn<(typeof SUB_PROCESSORS)[number]>[] = [
  {
    id: 'sub-processor',
    header: 'Sub-Processor',
    isRowHeader: true,
    className: 'p-4 sm:px-6 text-left text-sm font-semibold align-top text-[color:var(--text-primary)]',
    renderCell: (sp) => sp.name,
  },
  {
    id: 'role',
    header: 'Role',
    className: 'p-4 sm:px-6 text-left text-xs sm:text-sm align-top text-[color:var(--text-secondary)]',
    renderCell: (sp) => sp.role,
  },
  {
    id: 'isolation',
    header: 'Data Isolation',
    className: 'p-4 sm:px-6 text-left text-xs sm:text-[13px] align-top text-[color:var(--text-muted)]',
    renderCell: (sp) => sp.isolation,
  },
];

function PillarIcon({ icon }: { icon: TrustCard['icon'] }) {
  switch (icon) {
    case 'key':
      return <KeyRound size={20} aria-hidden="true" />;
    case 'terminal':
      return <Terminal size={20} aria-hidden="true" />;
    case 'cpu':
      return <Cpu size={20} aria-hidden="true" />;
    case 'database':
      return <Database size={20} aria-hidden="true" />;
  }
}

/**
 * Public Security & Trust Pack page rendered at `/security`.
 *
 * Documents Tuff's zero-custody AWS onboarding (`sts:AssumeRole` + `ExternalId`),
 * read-only default scanners and `tuff-mcp` gate, Zero Data Retention (ZDR)
 * LLM routing with pre-inference pseudonymization, infrastructure sub-processors,
 * and service limitation-of-liability terms.
 */
export default function SecurityPage() {
  return (
    <div
      className="min-h-screen flex flex-col"
      style={{
        background: 'var(--bg-page-gradient)',
        color: 'var(--text-primary)',
        fontFamily: '"Jost", sans-serif',
      }}
    >
      {/* Top Bar */}
      <header
        className="sticky top-0 z-30 border-b backdrop-blur-md"
        style={{
          background: 'var(--bg-nav-scrolled)',
          borderColor: 'var(--border-subtle)',
        }}
      >
        <div className="max-w-5xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 sm:gap-5 min-w-0">
            <Link
              href="/"
              className="text-2xl italic tracking-wide shrink-0 no-underline"
              style={{
                fontFamily: '"Cormorant Garamond", serif',
                color: 'var(--accent-strong)',
              }}
            >
              Tuff
            </Link>
            <span
              className="hidden sm:inline-block h-4 w-px"
              style={{ background: 'var(--border-default)' }}
              aria-hidden="true"
            />
            <span
              className="hidden sm:inline text-xs uppercase tracking-[0.16em] font-medium truncate"
              style={{ color: 'var(--text-muted)' }}
            >
              Security &amp; Trust Pack
            </span>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 shrink-0">
            <nav aria-label="Security page navigation" className="flex items-center gap-2 sm:gap-3">
              <Link
                href="/"
                className="inline-flex items-center gap-1.5 text-xs uppercase tracking-[0.12em] font-medium px-3 py-2 rounded-full border transition-colors no-underline"
                style={{
                  borderColor: 'var(--border-default)',
                  color: 'var(--text-secondary)',
                  background: 'var(--bg-surface)',
                }}
              >
                <ArrowLeft size={14} aria-hidden="true" />
                <span className="sr-only sm:not-sr-only">Home</span>
              </Link>
              <Link
                href="/src/main_page"
                prefetch={false}
                className="inline-flex items-center gap-1.5 text-xs uppercase tracking-[0.12em] font-semibold px-3.5 py-2 rounded-full no-underline"
                style={{
                  background: 'var(--accent-gradient)',
                  color: 'var(--accent-contrast)',
                }}
              >
                Dashboard
              </Link>
            </nav>
            <ThemeToggle />
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main id="main-content" tabIndex={-1} className="flex-1 max-w-5xl w-full mx-auto px-4 sm:px-6 py-10 sm:py-16 space-y-12">
        {/* Hero */}
        <section
          className="rounded-2xl border p-6 sm:p-10 shadow-sm"
          style={{
            background: 'var(--bg-surface-elevated)',
            borderColor: 'var(--border-default)',
            boxShadow: 'var(--shadow-md)',
          }}
        >
          <div className="flex flex-wrap items-center gap-2 mb-4">
            <span
              className="inline-flex items-center gap-1.5 text-[11px] uppercase tracking-[0.16em] font-semibold px-3 py-1 rounded-full border"
              style={{
                background: 'var(--success-bg)',
                borderColor: 'var(--success-border)',
                color: 'var(--success)',
              }}
            >
              <ShieldCheck size={14} aria-hidden="true" />
              Trust Pack · 2026 Architecture
            </span>
            <span
              className="inline-flex items-center gap-1.5 text-[11px] uppercase tracking-[0.16em] font-medium px-3 py-1 rounded-full border"
              style={{
                background: 'var(--bg-subtle)',
                borderColor: 'var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              <Lock size={13} aria-hidden="true" />
              Zero Static Keys · ZDR AI
            </span>
          </div>

          <h1
            className="text-3xl sm:text-5xl font-normal tracking-tight leading-[1.08] mb-4"
            style={{
              fontFamily: '"Cormorant Garamond", serif',
              color: 'var(--text-primary)',
            }}
          >
            Built so you never hand over static AWS keys or sensitive telemetry.
          </h1>
          <p
            className="text-sm sm:text-base leading-relaxed max-w-3xl mb-6"
            style={{ color: 'var(--text-secondary)' }}
          >
            Tuff audits your AWS infrastructure using ephemeral STS credentials, server-generated
            ExternalId protection, read-only defaults, and Zero Data Retention (ZDR) LLM routing
            with deterministic pre-inference redaction.
          </p>

          <div className="flex flex-wrap gap-3">
            <Link
              href="/src/main_page"
              prefetch={false}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-xs uppercase tracking-[0.13em] font-semibold no-underline"
              style={{
                background: 'var(--accent-gradient)',
                color: 'var(--accent-contrast)',
              }}
            >
              Open Console
            </Link>
            <Link
              href="/"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-xs uppercase tracking-[0.13em] font-semibold border no-underline"
              style={{
                borderColor: 'var(--border-default)',
                background: 'var(--bg-surface)',
                color: 'var(--text-primary)',
              }}
            >
              <ArrowLeft size={14} aria-hidden="true" />
              Back to Overview
            </Link>
          </div>
        </section>

        {/* Core Security Pillars */}
        <section aria-labelledby="security-pillars-heading" className="space-y-6">
          <div className="flex items-center gap-4">
            <h2
              id="security-pillars-heading"
              className="text-xs uppercase tracking-[0.2em] font-semibold whitespace-nowrap"
              style={{ color: 'var(--text-muted)' }}
            >
              Core Security Architecture
            </h2>
            <div className="h-px flex-1" style={{ background: 'var(--border-default)' }} />
          </div>

          <div className="grid grid-cols-1 gap-6">
            {TRUST_PILLARS.map((pillar) => (
              <article
                key={pillar.id}
                className="rounded-2xl border p-6 sm:p-8"
                style={{
                  background: 'var(--bg-surface)',
                  borderColor: 'var(--border-subtle)',
                  boxShadow: 'var(--shadow-sm)',
                }}
              >
                <div className="flex flex-wrap items-center gap-3 mb-4">
                  <div
                    className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                    style={{
                      background: 'var(--bg-subtle)',
                      color: 'var(--accent-strong)',
                    }}
                  >
                    <PillarIcon icon={pillar.icon} />
                  </div>
                  <div>
                    <div
                      className="text-[11px] uppercase tracking-[0.18em] font-semibold"
                      style={{ color: 'var(--text-muted)' }}
                    >
                      {pillar.eyebrow}
                    </div>
                    <h3
                      className="text-2xl font-normal"
                      style={{
                        fontFamily: '"Cormorant Garamond", serif',
                        color: 'var(--text-primary)',
                      }}
                    >
                      {pillar.title}
                    </h3>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mt-4">
                  {pillar.points.map((point) => (
                    <div
                      key={point.label}
                      className="rounded-xl border p-4"
                      style={{
                        background: 'var(--bg-surface-elevated)',
                        borderColor: 'var(--border-subtle)',
                      }}
                    >
                      <h4
                        className="text-sm font-semibold mb-1.5"
                        style={{ color: 'var(--accent-strong)' }}
                      >
                        {point.label}
                      </h4>
                      <p
                        className="text-xs sm:text-[13.5px] leading-relaxed"
                        style={{ color: 'var(--text-secondary)' }}
                      >
                        {point.detail}
                      </p>
                    </div>
                  ))}
                </div>
              </article>
            ))}
          </div>
        </section>

        {/* Sub-Processors & Data Isolation */}
        <section aria-labelledby="subprocessors-heading" className="space-y-5">
          <div className="flex items-center gap-4">
            <h2
              id="subprocessors-heading"
              className="text-xs uppercase tracking-[0.2em] font-semibold whitespace-nowrap"
              style={{ color: 'var(--text-muted)' }}
            >
              04 · Sub-Processors &amp; Data Isolation
            </h2>
            <div className="h-px flex-1" style={{ background: 'var(--border-default)' }} />
          </div>

          <div
            className="rounded-2xl border overflow-hidden"
            style={{
              background: 'var(--bg-surface-elevated)',
              borderColor: 'var(--border-default)',
              boxShadow: 'var(--shadow-sm)',
            }}
          >
            <div
              className="px-5 py-4 border-b flex items-center gap-2.5"
              style={{
                background: 'var(--bg-subtle)',
                borderColor: 'var(--border-subtle)',
              }}
            >
              <Server size={17} style={{ color: 'var(--accent-strong)' }} aria-hidden="true" />
            <span className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
              Verified Infrastructure, Messaging &amp; Billing Sub-Processors (RLS enforced via{' '}
              <code
                className="px-1.5 py-0.5 rounded text-xs"
                style={{ background: 'var(--bg-surface)', color: 'var(--accent-strong)' }}
              >
                tuff_app
              </code>
              )
            </span>
            </div>

            <DataTable
              caption="Verified infrastructure, messaging, and billing sub-processors"
              rows={SUB_PROCESSORS}
              getRowKey={(sp) => sp.name}
              columns={SUB_PROCESSOR_COLUMNS}
              classNames={{
                region: 'focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)]',
                table: 'w-full min-w-[600px] border-collapse',
                thead: 'border-b border-[color:var(--border-default)] bg-[color:var(--bg-subtle)]',
                th: 'px-4 sm:px-6 py-3 text-left text-[10px] font-bold uppercase tracking-[0.14em] text-[color:var(--text-secondary)]',
                tbody: 'divide-y divide-[color:var(--border-subtle)]',
                row: 'transition-colors hover:bg-[color:var(--bg-surface-hover)]',
              }}
            />
          </div>
        </section>

        {/* Terms & Limitation of Liability */}
        <section aria-labelledby="terms-heading" className="space-y-5">
          <div className="flex items-center gap-4">
            <h2
              id="terms-heading"
              className="text-xs uppercase tracking-[0.2em] font-semibold whitespace-nowrap"
              style={{ color: 'var(--text-muted)' }}
            >
              05 · Terms &amp; Limitation of Liability
            </h2>
            <div className="h-px flex-1" style={{ background: 'var(--border-default)' }} />
          </div>

          <div
            className="rounded-2xl border p-6 sm:p-8 space-y-4"
            style={{
              background: 'var(--bg-surface)',
              borderColor: 'var(--border-default)',
            }}
          >
            <div className="flex items-center gap-2.5">
              <Scale size={19} style={{ color: 'var(--accent-strong)' }} aria-hidden="true" />
              <h3
                className="text-xl font-normal"
                style={{
                  fontFamily: '"Cormorant Garamond", serif',
                  color: 'var(--text-primary)',
                }}
              >
                Summary of Service Terms &amp; Customer Responsibility
              </h3>
            </div>

            <ul
              className="space-y-3 text-xs sm:text-sm leading-relaxed list-disc pl-5"
              style={{ color: 'var(--text-secondary)' }}
            >
              <li>
                <strong>Advisory &amp; Human-in-the-Loop Execution:</strong> Tuff generates cost
                findings, Terraform HCL diffs, and AWS CLI remediation commands for review. You
                retain full responsibility for reviewing and approving any infrastructure change
                before execution, whether in the web console, CI/CD PR, or via{' '}
                <code
                  className="px-1.5 py-0.5 rounded text-xs"
                  style={{ background: 'var(--bg-subtle)', color: 'var(--accent-strong)' }}
                >
                  uvx --from ./backend tuff-mcp --allow-write
                </code>
                .
              </li>
              <li>
                <strong>AWS Billing &amp; Third-Party Estimates:</strong> Monthly waste and savings
                figures are best-effort estimates derived from AWS on-demand pricing and CloudWatch
                telemetry; actual invoices depend on your AWS Enterprise Discounts, Savings Plans,
                and Reserved Instances.
              </li>
              <li>
                <strong>Limitation of Liability:</strong> To the maximum extent permitted by law,
                Tuff is provided &ldquo;as is&rdquo; without warranties of uninterrupted uptime or
                guaranteed savings, and aggregate liability is capped at the subscription fees paid
                by the customer during the 12 months preceding the claim.
              </li>
            </ul>

            <div
              className="pt-4 border-t flex flex-wrap items-center justify-between gap-3"
              style={{ borderColor: 'var(--border-subtle)' }}
            >
              <span className="inline-flex items-center gap-1.5 text-xs" style={{ color: 'var(--text-muted)' }}>
                <FileCode2 size={14} aria-hidden="true" />
                Revocable at any time by deleting the CloudFormation stack or IAM role in AWS.
              </span>
              <div className="flex flex-wrap gap-3">
                <Link
                  href="/"
                  className="text-xs font-semibold uppercase tracking-[0.12em] no-underline"
                  style={{ color: 'var(--accent-strong)' }}
                >
                  ← Landing Page
                </Link>
                <Link
                  href="/src/main_page"
                  prefetch={false}
                  className="text-xs font-semibold uppercase tracking-[0.12em] no-underline"
                  style={{ color: 'var(--accent-strong)' }}
                >
                  Go to Dashboard →
                </Link>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer
        className="border-t py-6 px-4 sm:px-6"
        style={{
          background: 'var(--bg-surface)',
          borderColor: 'var(--border-subtle)',
        }}
      >
        <div className="max-w-5xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-3 text-xs">
          <span
            className="italic text-lg"
            style={{
              fontFamily: '"Cormorant Garamond", serif',
              color: 'var(--text-secondary)',
            }}
          >
            tuff
          </span>
          <div className="flex items-center gap-5" style={{ color: 'var(--text-muted)' }}>
            <Link href="/" className="hover:underline no-underline" style={{ color: 'inherit' }}>
              Overview
            </Link>
            <Link
              href="/src/main_page"
              prefetch={false}
              className="hover:underline no-underline"
              style={{ color: 'inherit' }}
            >
              Console
            </Link>
            <span>© 2026 Tuff FinOps</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
