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

export const metadata: Metadata = {
  title: 'Security & Trust Pack — Tuff FinOps',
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
          'Tuff connects to your AWS environment exclusively through short-lived STS session tokens assumed via a dedicated cross-account IAM role—never long-lived IAM user access keys.',
      },
      {
        label: 'Per-Tenant ExternalId (Confused Deputy Protection)',
        detail:
          'Every tenant workspace receives a cryptographically random, server-generated ExternalId embedded into the IAM trust policy and enforced on every sts:AssumeRole call.',
      },
      {
        label: 'Zero Static Keys in Servers or Browser Bundles',
        detail:
          'No AWS access keys or secret keys are stored in our database, environment logs, or browser storage. Legacy client-side key encryption (NEXT_PUBLIC_ENCRYPTION_KEY) has been completely eliminated.',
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
        label: 'Read-Only Cloud Scanners',
        detail:
          'Audits across EC2, EBS, S3, VPC, RDS, NAT Gateways, Elastic IPs, Snapshots, ELB, and CloudWatch Logs execute strictly read-only Describe, List, and GetMetricStatistics calls.',
      },
      {
        label: 'Lean 7-Tool Local MCP (uvx tuff-mcp)',
        detail:
          'The local MCP server runs in read-only mode by default. Mutating actions are disabled unless you explicitly pass the --allow-write opt-in flag.',
      },
      {
        label: 'Human Confirmation & Fix-as-a-PR Diffs',
        detail:
          'Destructive or state-changing actions always require explicit human confirmation and default to generating reviewable Terraform HCL and AWS CLI Fix-as-a-PR diffs.',
      },
    ],
  },
  {
    id: 'zdr-privacy',
    eyebrow: '03 · AI & Prompt Privacy',
    title: 'Zero Data Retention (ZDR) LLM Privacy',
    icon: 'cpu',
    points: [
      {
        label: 'Enforced ZDR Model Routing',
        detail:
          'AI explanations route exclusively to Zero Data Retention endpoints via OpenRouter (zdr: true, data_collection: "deny") and Groq Console ZDR—prompts and outputs are never logged or used for model training.',
      },
      {
        label: 'Pre-Inference Regex Pseudonymization',
        detail:
          'Before any telemetry leaves our boundary for inference, deterministic regex redaction masks AWS account IDs, ARNs, IPv4/IPv6 addresses, and resource identifiers.',
      },
      {
        label: 'Deterministic "No-AI" Mode',
        detail:
          'Need strict air-gapped compliance? Disable LLM explanations entirely and run Tuff in deterministic rule-only mode with full pricing calculations and Terraform/CLI output.',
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
    isolation: 'Per-tenant Row-Level Security (RLS) enforced at the database session layer',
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
    name: 'Firebase Authentication',
    role: 'User identity & JWT session issuance',
    isolation: 'Verified server-side per request; maps authenticated UID to tenant RLS context',
  },
  {
    name: 'OpenRouter / Groq (ZDR)',
    role: 'Zero Data Retention LLM inference',
    isolation: 'zdr: true, data_collection: "deny", plus pre-inference regex pseudonymization',
  },
  {
    name: 'Razorpay',
    role: 'Indian (INR) subscriptions',
    isolation: 'PCI-DSS compliant hosted checkouts; Tuff never touches card or UPI credentials',
  },
  {
    name: 'PayPal',
    role: 'International (USD) subscriptions',
    isolation: 'PayPal hosts checkout and handles payment credentials',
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
 * read-only default scanners and `uvx tuff-mcp` gate, Zero Data Retention (ZDR)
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
              className="text-xs uppercase tracking-[0.16em] font-medium truncate"
              style={{ color: 'var(--text-muted)' }}
            >
              Security &amp; Trust Pack
            </span>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 shrink-0">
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
              <span className="hidden xs:inline">Home</span>
            </Link>
            <Link
              href="/src/main_page"
              className="inline-flex items-center gap-1.5 text-xs uppercase tracking-[0.12em] font-semibold px-3.5 py-2 rounded-full no-underline"
              style={{
                background: 'var(--accent-gradient)',
                color: 'var(--accent-contrast)',
              }}
            >
              Dashboard
            </Link>
            <ThemeToggle />
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-5xl w-full mx-auto px-4 sm:px-6 py-10 sm:py-16 space-y-12">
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
                Verified Infrastructure &amp; Billing Sub-Processors
              </span>
            </div>

            <div className="divide-y" style={{ borderColor: 'var(--border-subtle)' }}>
              {SUB_PROCESSORS.map((sp) => (
                <div
                  key={sp.name}
                  className="p-4 sm:px-6 grid grid-cols-1 md:grid-cols-3 gap-2 md:gap-4 items-start"
                  style={{ borderColor: 'var(--border-subtle)' }}
                >
                  <div className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
                    {sp.name}
                  </div>
                  <div className="text-xs sm:text-sm" style={{ color: 'var(--text-secondary)' }}>
                    {sp.role}
                  </div>
                  <div className="text-xs sm:text-[13px]" style={{ color: 'var(--text-muted)' }}>
                    {sp.isolation}
                  </div>
                </div>
              ))}
            </div>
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
                  uvx tuff-mcp --allow-write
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
