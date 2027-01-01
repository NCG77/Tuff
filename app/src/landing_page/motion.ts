export type TerminalLineTone = '' | 'dim' | 'sand' | 'green' | 'muted';

export interface TerminalLine {
  t: TerminalLineTone;
  s: string;
}

export interface TerminalProgress {
  li: number;
  ci: number;
  done: TerminalLine[];
}

export interface TerminalPartialLine {
  t: TerminalLineTone;
  s: string;
  showCursor: boolean;
}

export interface TerminalStepResult {
  next: TerminalProgress;
  delayMs: number;
  completed: boolean;
  partialLine: TerminalPartialLine | null;
}

export const REDUCED_MOTION_QUERY = '(prefers-reduced-motion: reduce)';
export const SAVINGS_COUNTER_FINAL_TEXT = '13+';
export const TERMINAL_INITIAL_DELAY_MS = 1000;

export const TERMINAL_COLOR_MAP: Record<TerminalLineTone, string> = {
  dim: 't-dim',
  sand: 't-sand',
  green: 't-green',
  muted: 't-muted',
  '': '',
};

export const TERMINAL_LINES: readonly TerminalLine[] = [
  { t: 'dim', s: '# Tuff · Zero-Custody FinOps Engine (local tuff-mcp · 7 tools)' },
  { t: '', s: '' },
  { t: 'dim', s: '> sts:AssumeRole + ExternalId → ephemeral read-only session' },
  { t: 'dim', s: '> Auditing 13+ checks across 12+ AWS services (incl. SageMaker & Bedrock)...' },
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

export function createInitialTerminalProgress(): TerminalProgress {
  return { li: 0, ci: 0, done: [] };
}

export function createMountedTerminalProgress(
  lines: readonly TerminalLine[] = TERMINAL_LINES,
): TerminalProgress {
  if (lines.length === 0) {
    return createInitialTerminalProgress();
  }
  return {
    li: 1,
    ci: 0,
    done: [lines[0]],
  };
}

export function createCompletedTerminalProgress(
  lines: readonly TerminalLine[] = TERMINAL_LINES,
): TerminalProgress {
  return {
    li: lines.length,
    ci: 0,
    done: [...lines],
  };
}

export function isTerminalComplete(
  progress: TerminalProgress,
  totalLines: number = TERMINAL_LINES.length,
): boolean {
  return progress.li >= totalLines;
}

export function stepTerminalProgress(
  progress: TerminalProgress,
  lines: readonly TerminalLine[] = TERMINAL_LINES,
): TerminalStepResult {
  if (progress.li >= lines.length) {
    return {
      next: progress,
      delayMs: 0,
      completed: true,
      partialLine: null,
    };
  }

  const line = lines[progress.li];
  if (progress.ci <= line.s.length) {
    const partial = line.s.slice(0, progress.ci);
    const nextCi = progress.ci + 1;
    return {
      next: {
        li: progress.li,
        ci: nextCi,
        done: progress.done,
      },
      delayMs: nextCi === 1 ? 55 : 13,
      completed: false,
      partialLine: {
        t: line.t,
        s: partial,
        showCursor: progress.ci !== line.s.length,
      },
    };
  }

  const nextDone = [...progress.done, line];
  const nextLi = progress.li + 1;
  const completed = nextLi >= lines.length;
  return {
    next: {
      li: nextLi,
      ci: 0,
      done: nextDone,
    },
    delayMs: completed ? 0 : 70,
    completed,
    partialLine: null,
  };
}

export function shouldAnimateSavingsCounter(prefersReducedMotion: boolean): boolean {
  return !prefersReducedMotion;
}

export interface MediaQueryListLike {
  matches: boolean;
  addEventListener?: (type: 'change', listener: (event: MediaQueryListEvent) => void) => void;
  removeEventListener?: (type: 'change', listener: (event: MediaQueryListEvent) => void) => void;
  addListener?: (listener: (event: MediaQueryListEvent) => void) => void;
  removeListener?: (listener: (event: MediaQueryListEvent) => void) => void;
}

export interface MatchMediaHost {
  matchMedia?: (query: string) => MediaQueryListLike;
}

function getDefaultHost(): MatchMediaHost | null {
  return typeof window !== 'undefined' ? window : null;
}

export function getReducedMotionMatches(host: MatchMediaHost | null = getDefaultHost()): boolean {
  if (!host || typeof host.matchMedia !== 'function') {
    return false;
  }
  return host.matchMedia(REDUCED_MOTION_QUERY).matches;
}

export function subscribeReducedMotion(
  onChange: (matches: boolean) => void,
  host: MatchMediaHost | null = getDefaultHost(),
): () => void {
  if (!host || typeof host.matchMedia !== 'function') {
    return () => {};
  }

  const mql = host.matchMedia(REDUCED_MOTION_QUERY);
  const handleChange = (event: MediaQueryListEvent) => {
    onChange(event.matches);
  };

  if (typeof mql.addEventListener === 'function') {
    mql.addEventListener('change', handleChange);
    return () => {
      mql.removeEventListener?.('change', handleChange);
    };
  }

  if (typeof mql.addListener === 'function') {
    mql.addListener(handleChange);
    return () => {
      mql.removeListener?.(handleChange);
    };
  }

  return () => {};
}
