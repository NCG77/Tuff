'use client';

import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import Link from 'next/link';
import { Check, Globe, IndianRupee, Pause, Play, RotateCcw, ShieldCheck, Sparkles } from 'lucide-react';
import ThemeToggle from '@/app/components/ThemeToggle';
import {
  SAVINGS_COUNTER_FINAL_TEXT,
  TERMINAL_COLOR_MAP,
  TERMINAL_INITIAL_DELAY_MS,
  TERMINAL_LINES,
  createCompletedTerminalProgress,
  createMountedTerminalProgress,
  getReducedMotionMatches,
  isTerminalComplete,
  shouldAnimateSavingsCounter,
  stepTerminalProgress,
  subscribeReducedMotion,
  type TerminalLine,
  type TerminalPartialLine,
  type TerminalProgress,
} from './motion';
import AccessibleDialog from '@/app/components/AccessibleDialog';
import { useLiveAnnouncer } from '@/app/context/LiveAnnouncerContext';
import DataTable, { type DataTableColumn } from '@/app/components/DataTable';
import './index.css';

type Currency = 'USD' | 'INR';
type BillingCycle = 'monthly' | 'yearly';

interface LandingTier {
  id: 'free' | 'indie' | 'startup' | 'agency';
  name: string;
  tagline: string;
  recommended?: boolean;
  prices: {
    USD: Record<BillingCycle, string>;
    INR: Record<BillingCycle, string>;
  };
  features: string[];
  ctaLabel: string;
  href: string;
}

const LANDING_TIERS: LandingTier[] = [
  {
    id: 'free',
    name: 'Free / Local MCP',
    tagline: 'Solo builders & local IDE audits',
    prices: {
      USD: { monthly: '$0', yearly: '$0' },
      INR: { monthly: '₹0', yearly: '₹0' },
    },
    features: [
      '1 AWS account',
      '15 AI explanations / mo',
      'No-AI scans & dry-run diffs',
      '13+ checks across 12+ AWS services',
      'Local tuff-mcp (from repo; PyPI soon)',
    ],
    ctaLabel: 'Start Free',
    href: '/src/signup_page',
  },
  {
    id: 'indie',
    name: 'Indie / Builder',
    tagline: 'Automated savings for solo founders',
    recommended: true,
    prices: {
      USD: { monthly: '$19', yearly: '$190' },
      INR: { monthly: '₹999', yearly: '₹9,999' },
    },
    features: [
      '3 AWS accounts',
      '10,000 AI explanations / mo',
      'Drift history & waste alerts',
      'Scheduled scans',
      'Slack, Discord & Email digests',
      'Non-destructive live remediation',
    ],
    ctaLabel: 'Choose Indie',
    href: '/src/signup_page',
  },
  {
    id: 'startup',
    name: 'Startup / Team',
    tagline: 'Collaboration, PRs & IAM hardening',
    prices: {
      USD: { monthly: '$49', yearly: '$490' },
      INR: { monthly: '₹2,999', yearly: '₹29,999' },
    },
    features: [
      '10 AWS accounts',
      '50,000 AI explanations / mo',
      'Confirmed destructive remediation',
      'GitHub PR proposals',
      'CloudTrail least-privilege IAM',
      'Standard audit reports',
    ],
    ctaLabel: 'Choose Startup',
    href: '/src/signup_page',
  },
  {
    id: 'agency',
    name: 'Agency / Consultant',
    tagline: 'Multi-client FinOps & white-label audits',
    prices: {
      USD: { monthly: '$129', yearly: '$1,290' },
      INR: { monthly: '₹7,999', yearly: '₹79,999' },
    },
    features: [
      '25 AWS accounts',
      '200,000 AI explanations / mo',
      'White-label branding & logo reports',
      'All-accounts portfolio rollup',
      'Everything in Startup / Team',
    ],
    ctaLabel: 'Choose Agency',
    href: '/src/signup_page',
  },
];

const MCP_VS_CLOUD = [
  {
    capability: 'AWS credential custody',
    local: 'Uses your local AWS profile / STS session',
    cloud: 'Cross-account sts:AssumeRole + per-tenant ExternalId',
  },
  {
    capability: 'Waste checks (13+ across 12+ services)',
    local: 'Included (read-only default; --allow-write opt-in)',
    cloud: 'Included + scheduled cron scans & drift history',
  },
  {
    capability: 'Remediation safety',
    local: 'Terraform HCL & CLI diffs in your IDE',
    cloud: 'Single-use confirmation tokens & GitHub PR proposals',
  },
  {
    capability: 'Alerts, digests & reporting',
    local: 'Manual runs inside your editor',
    cloud: 'Slack, Discord, Email digests & white-label reports',
  },
];

const NOOP_SUBSCRIBE = () => () => {};

function detectDefaultCurrency(): Currency {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz === 'Asia/Kolkata' || tz === 'Asia/Calcutta') return 'INR';
    if (typeof navigator !== 'undefined' && /^en-IN\b|\bIN\b/i.test(navigator.language)) {
      return 'INR';
    }
  } catch {
    // Fall back to USD if Intl APIs are unavailable.
  }
  return 'USD';
}

const MCP_VS_CLOUD_COLUMNS: DataTableColumn<(typeof MCP_VS_CLOUD)[number]>[] = [
  {
    id: 'capability',
    header: 'Capability',
    dataLabel: 'Capability',
    isRowHeader: true,
    className: 'px-5 py-3.5 text-left font-semibold align-top text-[color:var(--text-primary)]',
    renderCell: (row) => row.capability,
  },
  {
    id: 'local',
    header: 'Local MCP',
    dataLabel: 'Local MCP',
    className: 'px-5 py-3.5 text-left align-top text-[color:var(--text-secondary)]',
    renderCell: (row) => row.local,
  },
  {
    id: 'cloud',
    header: 'Paid Cloud',
    dataLabel: 'Paid Cloud',
    className: 'px-5 py-3.5 text-left align-top text-[color:var(--accent-strong)]',
    renderCell: (row) => row.cloud,
  },
];

interface DemoFinding {
  id: string;
  type: string;
  inst: string;
  cpu: string;
  cur: string;
  save: string;
  region: string;
  cpuWarn: boolean;
}

/**
 * Illustrative rows for the marketing page.
 *
 * Held as a module constant rather than pushed into state from an effect,
 * which caused an extra render pass on every visit for data that never changes.
 */
const DEMO_FINDINGS: DemoFinding[] = [
  {
    id: 'i-0a1b2c3d4e',
    type: 'Over-provisioned EC2',
    inst: 'c5.2xlarge',
    cpu: '3.2%',
    cur: '$248/mo',
    save: '$174/mo',
    region: 'us-east-1',
    cpuWarn: false,
  },
  {
    id: 'i-5f6a7b8c9d',
    type: 'Zombie EBS Volume',
    inst: 'gp3 500GB',
    cpu: '0%',
    cur: '$40/mo',
    save: '$40/mo',
    region: 'eu-west-1',
    cpuWarn: true,
  },
  {
    id: 'i-eab12cd34e',
    type: 'Idle RDS Instance',
    inst: 'db.r5.xlarge',
    cpu: '1.1%',
    cur: '$380/mo',
    save: '$285/mo',
    region: 'us-west-2',
    cpuWarn: false,
  },
  {
    id: 'i-f0g1h2i3j4',
    type: 'Over-provisioned EC2',
    inst: 'm5.4xlarge',
    cpu: '6.8%',
    cur: '$560/mo',
    save: '$420/mo',
    region: 'ap-se-1',
    cpuWarn: false,
  },
];

const GRAIN_TILE_SIZE = 128;

const SUBSCRIBE_REDUCED_MOTION = (onStoreChange: () => void) =>
  subscribeReducedMotion(() => onStoreChange());
const GET_REDUCED_MOTION_SNAPSHOT = () => getReducedMotionMatches();
const GET_REDUCED_MOTION_SERVER_SNAPSHOT = () => false;

function renderTerminalLines(
  term: HTMLElement,
  done: readonly TerminalLine[],
  partial: TerminalPartialLine | null = null,
) {
  const frag = document.createDocumentFragment();
  const appendRow = (rowCls: string, text: string) => {
    if (rowCls) {
      const span = document.createElement('span');
      span.className = rowCls;
      span.textContent = text;
      frag.appendChild(span);
    } else {
      frag.appendChild(document.createTextNode(text));
    }
  };

  done.forEach((row, idx) => {
    if (idx > 0) frag.appendChild(document.createTextNode('\n'));
    appendRow(TERMINAL_COLOR_MAP[row.t] || '', row.s);
  });

  if (partial !== null) {
    if (done.length > 0) frag.appendChild(document.createTextNode('\n'));
    appendRow(TERMINAL_COLOR_MAP[partial.t] || '', partial.s);
    if (partial.showCursor) {
      const cursor = document.createElement('span');
      cursor.className = 't-cursor';
      frag.appendChild(cursor);
    }
  }

  term.replaceChildren(frag);
  term.scrollTop = term.scrollHeight;
}

export default function LandingPage() {
  const { announce } = useLiveAnnouncer();
  const grainCanvasRef = useRef<HTMLCanvasElement>(null);
  const savingsCountRef = useRef<HTMLDivElement>(null);
  const terminalRef = useRef<HTMLDivElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const [approved, setApproved] = useState(new Set<string>());
  const [dismissed, setDismissed] = useState(new Set<string>());
  const [isScrolled, setIsScrolled] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const defaultCurrency = useSyncExternalStore(
    NOOP_SUBSCRIBE,
    detectDefaultCurrency,
    (): Currency => 'USD',
  );
  const [currencyOverride, setCurrencyOverride] = useState<Currency | null>(null);
  const currency = currencyOverride ?? defaultCurrency;
  const [billingCycle, setBillingCycle] = useState<BillingCycle>('monthly');
  const prefersReducedMotion = useSyncExternalStore(
    SUBSCRIBE_REDUCED_MOTION,
    GET_REDUCED_MOTION_SNAPSHOT,
    GET_REDUCED_MOTION_SERVER_SNAPSHOT,
  );
  const [isTerminalPaused, setIsTerminalPaused] = useState(false);
  const [terminalCompleted, setTerminalCompleted] = useState(false);
  const [terminalRunId, setTerminalRunId] = useState(0);
  const terminalProgressRef = useRef<TerminalProgress>(
    createMountedTerminalProgress(TERMINAL_LINES),
  );

  useEffect(() => {
    const canvas = grainCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    // The noise is generated into a small offscreen tile and tiled across the
    // viewport. The previous version allocated a full-viewport ImageData and
    // filled ~8 million bytes by hand on every animation frame.
    const tile = document.createElement('canvas');
    tile.width = GRAIN_TILE_SIZE;
    tile.height = GRAIN_TILE_SIZE;
    const tileCtx = tile.getContext('2d');
    if (!tileCtx) return;

    let cancelled = false;
    let rafId = 0;
    let timeoutId: ReturnType<typeof setTimeout> | undefined;

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    };
    resize();
    window.addEventListener('resize', resize);

    const renderTile = () => {
      const imageData = tileCtx.createImageData(GRAIN_TILE_SIZE, GRAIN_TILE_SIZE);
      const data = imageData.data;
      for (let i = 0; i < data.length; i += 4) {
        const v = (Math.random() * 255) | 0;
        data[i] = data[i + 1] = data[i + 2] = v;
        data[i + 3] = 18 + Math.random() * 18;
      }
      tileCtx.putImageData(imageData, 0, 0);
    };

    const paint = () => {
      const pattern = ctx.createPattern(tile, 'repeat');
      if (!pattern) return;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = pattern;
      ctx.fillRect(0, 0, canvas.width, canvas.height);
    };

    renderTile();
    paint();

    if (!prefersReducedMotion) {
      const step = () => {
        if (cancelled) return;
        renderTile();
        paint();
        // ~12fps is plenty for film grain and leaves the CPU alone.
        timeoutId = setTimeout(() => {
          if (cancelled) return;
          rafId = requestAnimationFrame(step);
        }, 80);
      };
      rafId = requestAnimationFrame(step);
    }

    return () => {
      // Previously only the resize listener was removed, so the animation loop
      // kept running (and kept allocating) after navigating away.
      cancelled = true;
      cancelAnimationFrame(rafId);
      if (timeoutId) clearTimeout(timeoutId);
      window.removeEventListener('resize', resize);
    };
  }, [prefersReducedMotion]);

  useEffect(() => {
    if (!savingsCountRef.current) return;
    const el = savingsCountRef.current;

    if (!shouldAnimateSavingsCounter(prefersReducedMotion)) {
      el.textContent = SAVINGS_COUNTER_FINAL_TEXT;
      return;
    }

    // 13+ checks across 12+ AWS services: EC2, EBS (gp2→gp3), S3, VPC, RDS, NAT,
    // EIP, Snapshots, ELB, CloudWatch Logs, Security Groups (DB/cache ports), SageMaker, Bedrock.
    const target = 13;
    let rafId = 0;
    const obs = new IntersectionObserver(
      ([e]) => {
        if (!e.isIntersecting) return;
        obs.disconnect();
        const start = performance.now();
        const tick = (now: number) => {
          const p = Math.min((now - start) / 1200, 1);
          const ease = 1 - Math.pow(1 - p, 4);
          el.textContent =
            p < 1 ? String(Math.max(1, Math.round(ease * target))) : SAVINGS_COUNTER_FINAL_TEXT;
          if (p < 1) rafId = requestAnimationFrame(tick);
        };
        tick(start);
      },
      { threshold: 0.4 }
    );
    obs.observe(el);
    return () => {
      cancelAnimationFrame(rafId);
      obs.disconnect();
    };
  }, [prefersReducedMotion]);

  useEffect(() => {
    const term = terminalRef.current;
    if (!term) return;

    if (prefersReducedMotion) {
      const completed = createCompletedTerminalProgress(TERMINAL_LINES);
      terminalProgressRef.current = completed;
      renderTerminalLines(term, completed.done, null);
      return;
    }

    if (isTerminalPaused) {
      return;
    }

    if (isTerminalComplete(terminalProgressRef.current, TERMINAL_LINES.length)) {
      renderTerminalLines(term, terminalProgressRef.current.done, null);
      const doneTimer = setTimeout(() => {
        setTerminalCompleted(true);
      }, 0);
      return () => clearTimeout(doneTimer);
    }

    let cancelled = false;
    let timeoutId: ReturnType<typeof setTimeout>;

    const tick = () => {
      if (cancelled) return;
      const step = stepTerminalProgress(terminalProgressRef.current, TERMINAL_LINES);
      terminalProgressRef.current = step.next;

      if (step.partialLine) {
        renderTerminalLines(term, step.next.done, step.partialLine);
      } else if (step.completed) {
        renderTerminalLines(term, step.next.done, null);
        setTerminalCompleted(true);
        return;
      }

      timeoutId = setTimeout(tick, step.delayMs);
    };

    const isFreshInitialRun =
      terminalRunId === 0 &&
      terminalProgressRef.current.li === 1 &&
      terminalProgressRef.current.ci === 0 &&
      terminalProgressRef.current.done.length === 1;
    if (isFreshInitialRun) {
      renderTerminalLines(term, terminalProgressRef.current.done, null);
    }
    timeoutId = setTimeout(tick, isFreshInitialRun ? TERMINAL_INITIAL_DELAY_MS : 13);

    // The timer chain used to keep firing after unmount, writing into a
    // detached node.
    return () => {
      cancelled = true;
      clearTimeout(timeoutId);
    };
  }, [prefersReducedMotion, isTerminalPaused, terminalRunId]);

  useEffect(() => {
    const handleScroll = () => {
      setIsScrolled(window.scrollY > 10);
    };
    handleScroll();
    window.addEventListener('scroll', handleScroll);
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  useEffect(() => {
    if (!mobileMenuOpen || typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(max-width: 768px)');
    const handleChange = (e: MediaQueryListEvent) => {
      if (!e.matches) setMobileMenuOpen(false);
    };
    mq.addEventListener('change', handleChange);
    return () => mq.removeEventListener('change', handleChange);
  }, [mobileMenuOpen]);

  const handleApprove = (id: string) => {
    setApproved((prev) => new Set(prev).add(id));
    announce(`Approved ${id}. Queued for remediation.`);
  };

  const handleDismiss = (id: string) => {
    const remaining = DEMO_FINDINGS.filter((f) => f.id !== id && !dismissed.has(f.id)).length;
    setDismissed((prev) => new Set(prev).add(id));
    announce(
      remaining === 0
        ? `Dismissed ${id}. All findings processed.`
        : `Dismissed ${id}. ${remaining} pending finding${remaining === 1 ? '' : 's'} remaining.`,
    );
  };

  const handleBillingCycleChange = (nextCycle: BillingCycle) => {
    if (nextCycle === billingCycle) return;
    setBillingCycle(nextCycle);
    announce(
      nextCycle === 'yearly'
        ? 'Pricing updated to yearly billing. Save approximately 17 percent.'
        : 'Pricing updated to monthly billing.',
    );
  };

  const handleCurrencyChange = (nextCurrency: Currency) => {
    if (nextCurrency === currency) return;
    setCurrencyOverride(nextCurrency);
    announce(
      nextCurrency === 'USD'
        ? 'Pricing currency updated to USD (PayPal).'
        : 'Pricing currency updated to INR (Razorpay).',
    );
  };

  const handleToggleTerminalPause = () => {
    setIsTerminalPaused((prev) => !prev);
  };

  const handleReplayTerminal = () => {
    terminalProgressRef.current = createMountedTerminalProgress(TERMINAL_LINES);
    if (terminalRef.current) {
      renderTerminalLines(terminalRef.current, terminalProgressRef.current.done, null);
    }
    setIsTerminalPaused(false);
    setTerminalCompleted(false);
    setTerminalRunId((prev) => prev + 1);
  };

  const findings = DEMO_FINDINGS;
  const visibleFindings = findings.filter((f) => !dismissed.has(f.id));

  return (
    <div className="landing-shell">
      <canvas ref={grainCanvasRef} id="grain-canvas"></canvas>

      <div className="outer-bg"></div>

      <div className="frame">
        <header>
          <nav ref={navRef} className={`nav-bar ${isScrolled ? 'nav-scrolled' : ''}`} aria-label="Primary">
            <Link href="/src/landing_page" className="logo">Tuff</Link>
            <div className="nav-center">
              <a href="#architecture">Architecture</a>
              <a href="#demo">Demo</a>
              <a href="#queue">Queue</a>
              <a href="#pricing">Pricing</a>
              <Link href="/security">Security</Link>
            </div>
            <div className="nav-right">
              <ThemeToggle variant={isScrolled ? 'default' : 'overlay'} />
              <Link href="/src/login_page" prefetch={false} className="pill">Request Access</Link>
              <button
                type="button"
                className={`hamburger ${mobileMenuOpen ? 'is-open' : ''}`}
                onClick={() => setMobileMenuOpen((prev) => !prev)}
                aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
                aria-expanded={mobileMenuOpen}
                aria-controls="landing-mobile-nav-drawer"
              >
                <span></span>
                <span></span>
              </button>
            </div>
          </nav>

          <AccessibleDialog
            isOpen={mobileMenuOpen}
            onClose={() => setMobileMenuOpen(false)}
            dialogId="landing-mobile-nav-drawer"
            dialogClassName="mobile-nav-drawer"
            ariaLabel="Mobile navigation"
            backdropStyle={{ position: 'fixed', inset: 0, zIndex: 101, background: 'transparent' }}
          >
            <a href="#architecture" onClick={() => setMobileMenuOpen(false)}>Architecture</a>
            <a href="#demo" onClick={() => setMobileMenuOpen(false)}>Demo</a>
            <a href="#queue" onClick={() => setMobileMenuOpen(false)}>Queue</a>
            <a href="#pricing" onClick={() => setMobileMenuOpen(false)}>Pricing</a>
            <Link href="/security" onClick={() => setMobileMenuOpen(false)}>Security</Link>
            <Link href="/src/login_page" prefetch={false} className="mobile-nav-cta" onClick={() => setMobileMenuOpen(false)}>
              Request Access →
            </Link>
          </AccessibleDialog>
        </header>

        <main id="main-content" tabIndex={-1}>
        <section className="hero">
          <div className="hero-headline">
            <div className="eyebrow fade-up d2">
              FinOps Intelligence &nbsp;·&nbsp; AWS Cost Optimization
            </div>
            <h1 className="fade-up d3">
              Stop<br />
              paying for<br />
              <em>idle</em> cloud.
            </h1>
            <p className="subtitle fade-up d4">
              Zero-custody FinOps via sts:AssumeRole + ExternalId, a lean 7-tool local MCP
              (tuff-mcp, run from repo · PyPI coming soon), and Fix-as-a-PR Terraform &amp; CLI diffs.
            </p>
            <div className="hero-actions fade-up d4">
              <Link href="/src/signup_page" prefetch={false} className="hero-cta-primary">
                Start Free →
              </Link>
              <a href="#demo" className="hero-cta-secondary">
                View Live Demo
              </a>
            </div>
          </div>

          <div className="hero-bottom fade-up d5">
            <div className="hero-footnote">
              sts:AssumeRole · ExternalId<br />
              local tuff-mcp · Fix-as-a-PR
            </div>
            <div className="hero-corner">
              Read-only by default<br />
              Human approval on every mutation
            </div>
          </div>
        </section>

        <div className="divider"></div>

        {/* Describes what Tuff checks rather than inventing usage statistics. */}
        <div className="metrics">
          <div className="metric">
            <div className="metric-num" ref={savingsCountRef}>
              13+
            </div>
            <div className="metric-label">Checks across 12+ AWS services</div>
            <div className="metric-sub">
              EC2 · EBS + gp2→gp3 · S3 · VPC · RDS · NAT · EIP · Snapshots · ELB · CloudWatch Logs · Security Groups (incl. DB/cache ports) · SageMaker · Bedrock
            </div>
          </div>
          <div className="metric">
            <div className="metric-num">14d</div>
            <div className="metric-label">CloudWatch window</div>
            <div className="metric-sub">Zero static IAM keys · sts:AssumeRole + ExternalId</div>
          </div>
          <div className="metric">
            <div className="metric-num">100%</div>
            <div className="metric-label">Actions need your approval</div>
            <div className="metric-sub">Read-only tuff-mcp default · Terraform/CLI PR diffs</div>
          </div>
        </div>

        <section className="phases-section" id="architecture">
          <div className="section-header">
            <h2 className="section-label">System Architecture</h2>
            <div className="section-rule"></div>
          </div>
          <div className="phases-grid">
            <div className="phase">
              <div className="phase-accent"></div>
              <div className="phase-n">01</div>
              <div className="phase-title">Ingestion</div>
              <div className="phase-desc">
                Zero-custody sts:AssumeRole with per-tenant ExternalId runs read-only boto3 calls
                running 13+ checks across 12+ AWS services (EC2, EBS + gp2→gp3, S3, VPC, RDS, NAT,
                EIP, Snapshots, ELB, CloudWatch Logs, Security Groups incl. DB/cache ports,
                SageMaker, and Bedrock).
              </div>
            </div>
            <div className="phase">
              <div className="phase-accent"></div>
              <div className="phase-n">02</div>
              <div className="phase-title">Analysis</div>
              <div className="phase-desc">
                Deterministic waste rules price idle capacity while Zero Data Retention (ZDR) LLM
                routing pseudonymizes IDs, ARNs, and IPs—or runs in deterministic No-AI mode.
              </div>
            </div>
            <div className="phase">
              <div className="phase-accent"></div>
              <div className="phase-n">03</div>
              <div className="phase-title">Action</div>
              <div className="phase-desc">
                Generates Fix-as-a-PR Terraform HCL diffs and AWS CLI commands. Destructive fixes
                are queued and never executed without explicit approval.
              </div>
            </div>
            <div className="phase">
              <div className="phase-accent"></div>
              <div className="phase-n">04</div>
              <div className="phase-title">Interface</div>
              <div className="phase-desc">
                Explore findings in the Next.js console or locally via the lean 7-tool{' '}
                <code>uvx --from ./backend tuff-mcp</code> server (PyPI coming soon; read-only by default; <code>--allow-write</code>{' '}
                opt-in).
              </div>
            </div>
          </div>
        </section>

        <section className="terminal-section" id="demo">
          <div className="section-header terminal-section-header">
            <span className="section-label">Live Agent Output</span>
            <div className="section-rule"></div>
          </div>
          <div className="terminal-layout">
            <div className="terminal-copy">
              <h2>
                Watch Tuff<br />
                <em>reason</em> in real-time.
              </h2>
              <p>
                Tuff queries CloudWatch, prices the resource against on-demand rates, and prepares
                the exact change needed to fix it — held for your approval.
              </p>
            </div>
            <div className={`terminal-wrap ${isTerminalPaused ? 'term-paused' : ''}`}>
              <div className="term-bar">
                <div className="dot"></div>
                <div className="dot"></div>
                <div className="dot"></div>
                <span className="term-title">tuff-agent · main</span>
                {!prefersReducedMotion &&
                  (terminalCompleted ? (
                    <button
                      type="button"
                      className="term-toggle-btn"
                      onClick={handleReplayTerminal}
                      aria-label="Replay terminal animation"
                    >
                      <RotateCcw size={12} aria-hidden="true" />
                      <span>Replay</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="term-toggle-btn"
                      onClick={handleToggleTerminalPause}
                      aria-pressed={isTerminalPaused}
                      aria-label="Pause terminal animation"
                    >
                      {isTerminalPaused ? (
                        <Play size={12} aria-hidden="true" />
                      ) : (
                        <Pause size={12} aria-hidden="true" />
                      )}
                      <span>Pause</span>
                    </button>
                  ))}
              </div>
              <div className="term-body" ref={terminalRef} id="terminal"></div>
            </div>
          </div>
        </section>

        <section className="queue-section" id="queue">
          <div className="queue-header">
            <h2>
              Agent findings awaiting<br />
              your <em>approval.</em>
            </h2>
            <span className="queue-count">
              Example data · {visibleFindings.length} pending / {findings.length} total
            </span>
          </div>

          <DataTable
            id="findings"
            caption="Example agent findings awaiting approval"
            responsiveMode="stacked"
            rows={visibleFindings}
            getRowKey={(f) => f.id}
            getRowId={(f) => `row-${f.id}`}
            emptyState={<div className="queue-empty">All findings processed</div>}
            classNames={{
              region: 'queue-table-region',
              table: 'queue-table',
              thead: 'queue-thead',
              th: 'col-label',
              row: 'finding',
              cell: 'finding-cell',
              rowHeader: 'finding-primary',
            }}
            columns={[
              {
                id: 'resource',
                header: 'Resource',
                dataLabel: 'Resource',
                isRowHeader: true,
                renderCell: (f) => (
                  <>
                    <div className="finding-id">{f.id}</div>
                    <div className="finding-inst">{f.inst}</div>
                  </>
                ),
              },
              {
                id: 'type',
                header: 'Type',
                dataLabel: 'Type',
                className: 'finding-type',
                renderCell: (f) => <span className="badge">{f.type}</span>,
              },
              {
                id: 'region',
                header: 'Region',
                dataLabel: 'Region',
                className: 'finding-region',
                renderCell: (f) => f.region,
              },
              {
                id: 'current',
                header: 'Current',
                dataLabel: 'Current',
                className: 'finding-cost',
                renderCell: (f) => f.cur,
              },
              {
                id: 'savings',
                header: 'Savings',
                dataLabel: 'Savings',
                className: 'finding-save',
                renderCell: (f) => `↓ ${f.save}`,
              },
              {
                id: 'cpu',
                header: 'CPU avg',
                dataLabel: 'CPU avg',
                cellClassName: (f) => `finding-cpu ${f.cpuWarn ? 'finding-cpu--warn' : ''}`,
                renderCell: (f) => f.cpu,
              },
              {
                id: 'action',
                header: 'Action',
                dataLabel: 'Action',
                className: 'finding-action-cell',
                headerClassName: 'col-label--action',
                renderCell: (f) => (
                  <div className="finding-actions">
                    {approved.has(f.id) ? (
                      <span className="queued-badge">✓ Queued</span>
                    ) : (
                      <>
                        <button type="button" className="approve-btn" onClick={() => handleApprove(f.id)}>
                          Approve
                        </button>
                        <button
                          type="button"
                          className="dismiss-btn"
                          onClick={() => handleDismiss(f.id)}
                          aria-label={`Dismiss ${f.id}`}
                        >
                          ✕
                        </button>
                      </>
                    )}
                  </div>
                ),
              },
            ]}
          />
        </section>

        <section
          id="pricing"
          className="px-5 md:px-[52px] py-16 md:py-24 border-t"
          style={{
            borderColor: 'var(--border-subtle)',
            background: 'var(--bg-surface-translucent)',
          }}
        >
          <div className="flex items-center gap-4 mb-10">
            <span className="section-label">Pricing</span>
            <div className="section-rule"></div>
          </div>

          <div className="max-w-3xl mb-8">
            <h2
              className="text-3xl sm:text-5xl font-normal leading-[1.1] mb-3"
              style={{
                fontFamily: '"Cormorant Garamond", serif',
                color: 'var(--text-primary)',
              }}
            >
              Start free locally. Scale across <em style={{ color: 'var(--accent-strong)' }}>every account.</em>
            </h2>
            <p className="text-sm leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
              Transparent USD (PayPal) and INR (Razorpay) plans with single-quota AI explanations,
              auto-renewing until cancelled, and deterministic No-AI mode on every tier.
            </p>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 mb-8">
            <div className="flex flex-wrap items-center gap-3">
              <div
                className="inline-flex items-center gap-1 p-1 rounded-full border"
                role="group"
                aria-label="Billing cycle"
                style={{
                  background: 'var(--bg-subtle)',
                  borderColor: 'var(--border-subtle)',
                }}
              >
                {(['monthly', 'yearly'] as const).map((cycle) => {
                  const active = billingCycle === cycle;
                  return (
                    <button
                      key={cycle}
                      type="button"
                      onClick={() => handleBillingCycleChange(cycle)}
                      aria-pressed={active}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold transition-all cursor-pointer"
                      style={{
                        background: active ? 'var(--bg-surface-elevated)' : 'transparent',
                        color: active ? 'var(--text-primary)' : 'var(--text-muted)',
                        boxShadow: active ? 'var(--shadow-sm)' : 'none',
                      }}
                    >
                      <span>{cycle === 'monthly' ? 'Monthly' : 'Yearly'}</span>
                      {cycle === 'yearly' && (
                        <span
                          className="text-[10px] uppercase font-bold px-1.5 py-0.5 rounded-full"
                          style={{
                            color: 'var(--success)',
                            background: 'var(--success-bg)',
                          }}
                        >
                          Save ~17%
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>

              <div
                className="inline-flex items-center gap-1 p-1 rounded-full border"
                role="group"
                aria-label="Currency"
                style={{
                  background: 'var(--bg-subtle)',
                  borderColor: 'var(--border-subtle)',
                }}
              >
                <button
                  type="button"
                  onClick={() => handleCurrencyChange('USD')}
                  aria-pressed={currency === 'USD'}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold transition-all cursor-pointer"
                  style={{
                    background: currency === 'USD' ? 'var(--bg-surface-elevated)' : 'transparent',
                    color: currency === 'USD' ? 'var(--text-primary)' : 'var(--text-muted)',
                    boxShadow: currency === 'USD' ? 'var(--shadow-sm)' : 'none',
                  }}
                >
                  <Globe size={13} aria-hidden="true" />
                  <span>USD (PayPal)</span>
                </button>
                <button
                  type="button"
                  onClick={() => handleCurrencyChange('INR')}
                  aria-pressed={currency === 'INR'}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-xs font-semibold transition-all cursor-pointer"
                  style={{
                    background: currency === 'INR' ? 'var(--bg-surface-elevated)' : 'transparent',
                    color: currency === 'INR' ? 'var(--text-primary)' : 'var(--text-muted)',
                    boxShadow: currency === 'INR' ? 'var(--shadow-sm)' : 'none',
                  }}
                >
                  <IndianRupee size={13} aria-hidden="true" />
                  <span>INR (Razorpay)</span>
                </button>
              </div>
            </div>

            <Link
              href="/security"
              className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-[0.12em] no-underline"
              style={{ color: 'var(--accent-strong)' }}
            >
              <ShieldCheck size={14} aria-hidden="true" />
              <span>Security &amp; Trust Pack →</span>
            </Link>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 items-stretch mb-12">
            {LANDING_TIERS.map((tier) => {
              const price = tier.prices[currency][billingCycle];
              const period = tier.id === 'free' ? '/forever' : billingCycle === 'monthly' ? '/mo' : '/yr';
              return (
                <article
                  key={tier.id}
                  className="relative flex flex-col justify-between rounded-2xl border p-6 transition-shadow"
                  style={{
                    background: tier.recommended ? 'var(--bg-surface-elevated)' : 'var(--bg-surface)',
                    borderColor: tier.recommended ? 'var(--accent)' : 'var(--border-subtle)',
                    boxShadow: tier.recommended ? 'var(--shadow-md)' : 'var(--shadow-sm)',
                  }}
                >
                  {tier.recommended && (
                    <span
                      className="inline-flex items-center gap-1 absolute -top-3 left-5 px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-[0.08em]"
                      style={{
                        background: 'var(--accent-gradient)',
                        color: 'var(--accent-contrast)',
                        boxShadow: 'var(--shadow-sm)',
                      }}
                    >
                      <Sparkles size={11} aria-hidden="true" />
                      Recommended
                    </span>
                  )}

                  <div>
                    <h3
                      className="text-2xl font-normal mb-1"
                      style={{
                        fontFamily: '"Cormorant Garamond", serif',
                        color: 'var(--text-primary)',
                      }}
                    >
                      {tier.name}
                    </h3>
                    <p className="text-xs mb-5 min-h-[32px]" style={{ color: 'var(--text-muted)' }}>
                      {tier.tagline}
                    </p>
                    <div className="flex items-baseline gap-1 mb-6">
                      <span
                        className="text-4xl font-semibold tracking-tight leading-none"
                        style={{ color: 'var(--text-primary)' }}
                      >
                        {price}
                      </span>
                      <span className="text-xs" style={{ color: 'var(--text-muted)' }}>
                        {period}
                      </span>
                    </div>

                    <ul className="space-y-2.5 mb-7 list-none p-0 m-0">
                      {tier.features.map((feat) => (
                        <li
                          key={feat}
                          className="flex items-start gap-2 text-xs leading-relaxed"
                          style={{ color: 'var(--text-secondary)' }}
                        >
                          <Check
                            size={14}
                            strokeWidth={2.5}
                            className="shrink-0 mt-0.5"
                            style={{ color: 'var(--accent-strong)' }}
                            aria-hidden="true"
                          />
                          <span>{feat}</span>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <Link
                    href={tier.href}
                    prefetch={false}
                    className="w-full inline-flex items-center justify-center min-h-[42px] px-4 py-2.5 rounded-lg text-xs font-semibold uppercase tracking-[0.08em] no-underline transition-opacity hover:opacity-90"
                    style={
                      tier.recommended
                        ? {
                            background: 'var(--accent-gradient)',
                            color: 'var(--accent-contrast)',
                          }
                        : tier.id === 'free'
                          ? {
                              background: 'transparent',
                              color: 'var(--text-secondary)',
                              border: '1px solid var(--border-control)',
                            }
                          : {
                              background: 'var(--bg-subtle-strong)',
                              color: 'var(--text-primary)',
                              border: '1px solid var(--border-control)',
                            }
                    }
                  >
                    {tier.ctaLabel}
                  </Link>
                </article>
              );
            })}
          </div>

          <div
            className="rounded-2xl border overflow-hidden"
            style={{
              background: 'var(--bg-surface)',
              borderColor: 'var(--border-default)',
            }}
          >
            <div
              className="px-5 py-3.5 border-b flex flex-wrap items-center justify-between gap-2"
              style={{
                background: 'var(--bg-subtle)',
                borderColor: 'var(--border-subtle)',
              }}
            >
              <span
                className="text-xs font-semibold uppercase tracking-[0.14em]"
                style={{ color: 'var(--text-primary)' }}
              >
                Free Local MCP vs Paid Cloud
              </span>
              <Link
                href="/security"
                className="text-xs font-medium no-underline hover:underline"
                style={{ color: 'var(--accent-strong)' }}
              >
                Review IAM, RLS &amp; ZDR guarantees →
              </Link>
            </div>
            <DataTable
              caption="Free Local MCP vs Paid Cloud comparison"
              responsiveMode="stacked"
              rows={MCP_VS_CLOUD}
              getRowKey={(row) => row.capability}
              columns={MCP_VS_CLOUD_COLUMNS}
              classNames={{
                region: 'comparison-table-region focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)]',
                table: 'comparison-table w-full md:min-w-[580px] border-collapse text-xs leading-relaxed',
                thead: 'comparison-thead border-b border-[color:var(--border-default)] bg-[color:var(--bg-subtle)]',
                th: 'px-5 py-3 text-left text-[10px] font-bold uppercase tracking-[0.14em] text-[color:var(--text-secondary)]',
                tbody: 'comparison-tbody divide-y divide-[color:var(--border-subtle)]',
                row: 'comparison-row transition-colors hover:bg-[color:var(--bg-surface-hover)]',
                cell: 'comparison-cell',
                rowHeader: 'comparison-primary',
              }}
            />
          </div>
        </section>

        <section className="cta" id="cta">
          <h2>
            Your Cloud bill is<br />
            <em>bleeding money.</em>
          </h2>
          <p>
            Connect your account in minutes. Tuff audits everything, surfaces the waste, hands you
            the commands. You click approve.
          </p>
          <div className="cta-btns">
            <Link href="/src/signup_page" prefetch={false} className="btn-filled">Deploy Tuff →</Link>
          </div>
        </section>
        </main>

        <footer>
          <span className="f-logo">tuff</span>
          <div className="f-links">
            <Link href="/security" className="f-link">Security</Link>
            <span className="f-stack">Made with ❤️ in India</span>
          </div>
          <span className="f-copy">© 2026 Tuff FinOps</span>
        </footer>
      </div>
    </div>
  );
}
