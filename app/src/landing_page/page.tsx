'use client';

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import ThemeToggle from '@/app/components/ThemeToggle';
import './index.css';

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

export default function LandingPage() {
  const grainCanvasRef = useRef<HTMLCanvasElement>(null);
  const savingsCountRef = useRef<HTMLDivElement>(null);
  const terminalRef = useRef<HTMLDivElement>(null);
  const navRef = useRef<HTMLElement>(null);
  const [approved, setApproved] = useState(new Set<string>());
  const [dismissed, setDismissed] = useState(new Set<string>());
  const [isScrolled, setIsScrolled] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    const canvas = grainCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    // Honour the OS "reduce motion" setting: a permanently animating grain
    // overlay is exactly the kind of effect that setting exists to stop.
    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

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
  }, []);

  useEffect(() => {
    if (!savingsCountRef.current) return;
    const el = savingsCountRef.current;
    // EC2, EBS, S3, VPC, RDS, NAT Gateways, Elastic IPs, Snapshots, ELB, CloudWatch Logs.
    const target = 10;
    let rafId = 0;
    const obs = new IntersectionObserver(
      ([e]) => {
        if (!e.isIntersecting) return;
        obs.disconnect();
        const start = performance.now();
        const tick = (now: number) => {
          const p = Math.min((now - start) / 1200, 1);
          const ease = 1 - Math.pow(1 - p, 4);
          el.textContent = String(Math.max(1, Math.round(ease * target)));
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
  }, []);

  useEffect(() => {
    if (!terminalRef.current) return;
    const lines = [
      { t: 'dim', s: '# Tuff · Zero-Custody FinOps Engine (uvx tuff-mcp · 7 tools)' },
      { t: '', s: '' },
      { t: 'dim', s: '> sts:AssumeRole + ExternalId → ephemeral read-only session' },
      { t: 'dim', s: '> Auditing EC2, EBS, S3, VPC, RDS, NAT GW, EIP, Snapshots, ELB & Logs...' },
      { t: '', s: '' },
      { t: 'green', s: '[SCAN]  CloudWatch — 14d CPU + NetworkIn window' },
      { t: 'green', s: '[COST]  c5.2xlarge  →  $0.340 / hr' },
      { t: 'green', s: '[COST]  t3.large    →  $0.083 / hr' },
      { t: '', s: '' },
      { t: 'sand', s: '[FINDING] i-0a1b2c3d4e' },
      { t: 'muted', s: '  Instance : c5.2xlarge  ·  us-east-1' },
      { t: 'muted', s: '  Avg CPU  : 3.2%  over 14 days' },
      { t: 'sand', s: '  Status   : OVER-PROVISIONED  ⚠' },
      { t: '', s: '' },
      { t: 'green', s: '[FIX-AS-A-PR · TERRAFORM & CLI DIFF]' },
      { t: 'muted', s: '  - instance_type = "c5.2xlarge"' },
      { t: 'green', s: '  + instance_type = "t3.large"   # saves $174.24/mo' },
      { t: 'muted', s: '  aws ec2 modify-instance-attribute --instance-id i-0a1b2c3d4e' },
      { t: '', s: '' },
      { t: 'sand', s: '[STATUS] Read-only default · Awaiting your approval →' },
    ];

    const colorMap: { [key: string]: string } = {
      dim: 't-dim',
      sand: 't-sand',
      green: 't-green',
      muted: 't-muted',
      '': '',
    };
    const term = terminalRef.current;
    let li = 0;
    let ci = 0;
    let cancelled = false;
    let timeoutId: ReturnType<typeof setTimeout>;
    const done: Array<{ t: string; s: string }> = [];

    const type = () => {
      if (cancelled || li >= lines.length) return;
      const { t, s } = lines[li];
      const cls = colorMap[t] || '';
      if (ci <= s.length) {
        const partial = s.slice(0, ci);
        const rows = done
          .map((row) => {
            const c = colorMap[row.t] || '';
            return c ? `<span class="${c}">${row.s}</span>` : row.s;
          })
          .join('\n');
        const cur = cls ? `<span class="${cls}">${partial}</span>` : partial;
        term.innerHTML =
          rows + (rows && '\n') + cur + (ci === s.length ? '' : '<span class="t-cursor"></span>');
        ci++;
        term.scrollTop = term.scrollHeight;
        timeoutId = setTimeout(type, ci === 1 ? 55 : 13);
      } else {
        done.push({ t, s });
        li++;
        ci = 0;
        timeoutId = setTimeout(type, li < lines.length ? 70 : 0);
      }
    };
    timeoutId = setTimeout(type, 1000);

    // The timer chain used to keep firing after unmount, writing into a
    // detached node.
    return () => {
      cancelled = true;
      clearTimeout(timeoutId);
    };
  }, []);

  useEffect(() => {
    const handleScroll = () => {
      setIsScrolled(window.scrollY > 10);
    };
    handleScroll();
    window.addEventListener('scroll', handleScroll);
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const handleApprove = (id: string) => {
    setApproved((prev) => new Set(prev).add(id));
  };

  const handleDismiss = (id: string) => {
    setDismissed((prev) => new Set(prev).add(id));
  };

  const findings = DEMO_FINDINGS;
  const visibleFindings = findings.filter((f) => !dismissed.has(f.id));

  return (
    <div className="landing-shell">
      <canvas ref={grainCanvasRef} id="grain-canvas"></canvas>

      <div className="outer-bg"></div>

      <div className="frame">
        <nav ref={navRef} className={`nav-bar ${isScrolled ? 'nav-scrolled' : ''}`}>
          <Link href="/src/landing_page" className="logo">Tuff</Link>
          <div className="nav-center">
            <a href="#architecture">Architecture</a>
            <a href="#demo">Demo</a>
            <a href="#queue">Queue</a>
            <a href="#cta">Access</a>
            <Link href="/security">Security</Link>
          </div>
          <div className="nav-right">
            <ThemeToggle variant={isScrolled ? 'default' : 'overlay'} />
            <Link href="/src/login_page" className="pill">Request Access</Link>
            <button
              type="button"
              className={`hamburger ${mobileMenuOpen ? 'is-open' : ''}`}
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
              aria-expanded={mobileMenuOpen}
            >
              <span></span>
              <span></span>
            </button>
          </div>
        </nav>

        {mobileMenuOpen && (
          <div className="mobile-nav-drawer" role="dialog" aria-label="Mobile navigation">
            <a href="#architecture" onClick={() => setMobileMenuOpen(false)}>Architecture</a>
            <a href="#demo" onClick={() => setMobileMenuOpen(false)}>Demo</a>
            <a href="#queue" onClick={() => setMobileMenuOpen(false)}>Queue</a>
            <a href="#cta" onClick={() => setMobileMenuOpen(false)}>Access</a>
            <Link href="/security" onClick={() => setMobileMenuOpen(false)}>Security</Link>
            <Link href="/src/login_page" className="mobile-nav-cta" onClick={() => setMobileMenuOpen(false)}>
              Request Access →
            </Link>
          </div>
        )}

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
              (uvx tuff-mcp), and Fix-as-a-PR Terraform &amp; CLI diffs.
            </p>
          </div>

          <div className="hero-bottom fade-up d5">
            <div className="hero-footnote">
              sts:AssumeRole · ExternalId<br />
              uvx tuff-mcp · Fix-as-a-PR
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
              10
            </div>
            <div className="metric-label">Services &amp; resources audited</div>
            <div className="metric-sub">
              EC2 · EBS · S3 · VPC · RDS · NAT Gateways · Elastic IPs · Snapshots · ELB · CloudWatch Logs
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
            <div className="metric-sub">Read-only uvx tuff-mcp default · Terraform/CLI PR diffs</div>
          </div>
        </div>

        <section className="phases-section" id="architecture">
          <div className="section-header">
            <span className="section-label">System Architecture</span>
            <div className="section-rule"></div>
          </div>
          <div className="phases-grid">
            <div className="phase">
              <div className="phase-accent"></div>
              <div className="phase-n">01</div>
              <div className="phase-title">Ingestion</div>
              <div className="phase-desc">
                Zero-custody sts:AssumeRole with per-tenant ExternalId runs read-only boto3 calls
                across 12 AWS services &amp; resources (EC2, EBS, S3, VPC, RDS, NAT Gateways,
                Elastic IPs, Snapshots, ELB, CloudWatch Logs, security groups, and AI endpoints).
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
                <code>uvx tuff-mcp</code> server (read-only by default; <code>--allow-write</code>{' '}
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
            <div className="terminal-wrap">
              <div className="term-bar">
                <div className="dot"></div>
                <div className="dot"></div>
                <div className="dot"></div>
                <span className="term-title">tuff-agent · main</span>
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

          <div className="queue-cols">
            <span className="col-label">Resource</span>
            <span className="col-label">Type</span>
            <span className="col-label">Region</span>
            <span className="col-label">Current</span>
            <span className="col-label">Savings</span>
            <span className="col-label">CPU avg</span>
            <span className="col-label">Action</span>
          </div>

          <div id="findings">
            {visibleFindings.length === 0 ? (
              <div className="queue-empty">
                All findings processed
              </div>
            ) : (
              visibleFindings.map((f) => (
                <div key={f.id} className="finding" id={`row-${f.id}`}>
                  <div className="finding-primary">
                    <div className="finding-id">{f.id}</div>
                    <div className="finding-inst">{f.inst}</div>
                  </div>
                  <div className="finding-cell">
                    <span className="badge">{f.type}</span>
                  </div>
                  <div className="finding-cell finding-region" data-label="Region">{f.region}</div>
                  <div className="finding-cell finding-cost" data-label="Current">{f.cur}</div>
                  <div className="finding-cell finding-save" data-label="Savings">↓ {f.save}</div>
                  <div
                    className={`finding-cell finding-cpu ${f.cpuWarn ? 'finding-cpu--warn' : ''}`}
                    data-label="CPU avg"
                  >
                    {f.cpu}
                  </div>
                  <div className="finding-actions">
                    {approved.has(f.id) ? (
                      <span className="queued-badge">
                        ✓ Queued
                      </span>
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
                </div>
              ))
            )}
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
            <Link href="/src/signup_page" className="btn-filled">Deploy Tuff →</Link>
          </div>
        </section>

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
