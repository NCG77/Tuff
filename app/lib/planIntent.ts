export type PaidTierId = 'indie' | 'startup' | 'agency';
export type PlanTierId = 'free' | PaidTierId;
export type BillingCycle = 'monthly' | 'yearly';
export type BillingCurrency = 'USD' | 'INR';

export interface PlanIntent {
  tier: PaidTierId;
  cycle: BillingCycle;
  currency: BillingCurrency;
}

const ALLOWED_PAID_TIERS: ReadonlySet<string> = new Set<PaidTierId>([
  'indie',
  'startup',
  'agency',
]);
const ALLOWED_CYCLES: ReadonlySet<string> = new Set<BillingCycle>(['monthly', 'yearly']);
const ALLOWED_CURRENCIES: ReadonlySet<string> = new Set<BillingCurrency>(['USD', 'INR']);

const PLAN_INTENT_STORAGE_KEY = 'tuff_pending_plan_intent_v1';

export function normalizePaidTier(raw: string | null | undefined): PaidTierId | null {
  const cleaned = (raw ?? '').trim().toLowerCase();
  return ALLOWED_PAID_TIERS.has(cleaned) ? (cleaned as PaidTierId) : null;
}

export function normalizeBillingCycle(
  raw: string | null | undefined,
  fallback: BillingCycle = 'monthly',
): BillingCycle {
  const cleaned = (raw ?? '').trim().toLowerCase();
  return ALLOWED_CYCLES.has(cleaned) ? (cleaned as BillingCycle) : fallback;
}

export function normalizeBillingCurrency(
  raw: string | null | undefined,
  fallback: BillingCurrency = 'USD',
): BillingCurrency {
  const cleaned = (raw ?? '').trim().toUpperCase();
  return ALLOWED_CURRENCIES.has(cleaned) ? (cleaned as BillingCurrency) : fallback;
}

/**
 * Parse and allowlist `tier`, `cycle`, and `currency` from URL query parameters.
 * Returns null if `tier` is absent or not in the paid-tier allowlist; falls back
 * to safe defaults (`monthly`, `USD`) when `cycle` or `currency` are unknown.
 */
export function parsePlanIntent(input: URLSearchParams | string | null | undefined): PlanIntent | null {
  if (!input) return null;
  const params = typeof input === 'string' ? new URLSearchParams(input) : input;
  const tier = normalizePaidTier(params.get('tier'));
  if (!tier) return null;

  const cycle = normalizeBillingCycle(params.get('cycle'), 'monthly');
  const currency = normalizeBillingCurrency(params.get('currency'), 'USD');
  return { tier, cycle, currency };
}

export function buildSignupUrlWithPlanIntent(options: {
  tier: PlanTierId;
  cycle: BillingCycle;
  currency: BillingCurrency;
}): string {
  const paidTier = normalizePaidTier(options.tier);
  if (!paidTier) {
    return '/src/signup_page';
  }
  const params = new URLSearchParams({
    tier: paidTier,
    cycle: normalizeBillingCycle(options.cycle, 'monthly'),
    currency: normalizeBillingCurrency(options.currency, 'USD'),
  });
  return `/src/signup_page?${params.toString()}`;
}

export function buildDashboardUrlWithPlanIntent(intent: PlanIntent | null): string {
  if (!intent) {
    return '/src/main_page';
  }
  const paidTier = normalizePaidTier(intent.tier);
  if (!paidTier) {
    return '/src/main_page';
  }
  const params = new URLSearchParams({
    tier: paidTier,
    cycle: normalizeBillingCycle(intent.cycle, 'monthly'),
    currency: normalizeBillingCurrency(intent.currency, 'USD'),
  });
  return `/src/main_page?${params.toString()}`;
}

export function savePlanIntentToSession(intent: PlanIntent | null): void {
  if (typeof window === 'undefined') return;
  try {
    if (!intent) {
      window.sessionStorage.removeItem(PLAN_INTENT_STORAGE_KEY);
      return;
    }
    window.sessionStorage.setItem(PLAN_INTENT_STORAGE_KEY, JSON.stringify(intent));
  } catch {
    // Ignore storage quota or private-mode errors.
  }
}

export function consumePlanIntentFromSession(): PlanIntent | null {
  if (typeof window === 'undefined') return null;
  try {
    const raw = window.sessionStorage.getItem(PLAN_INTENT_STORAGE_KEY);
    if (!raw) return null;
    window.sessionStorage.removeItem(PLAN_INTENT_STORAGE_KEY);
    const parsed = JSON.parse(raw) as Partial<PlanIntent>;
    const tier = normalizePaidTier(parsed?.tier);
    if (!tier) return null;
    return {
      tier,
      cycle: normalizeBillingCycle(parsed?.cycle, 'monthly'),
      currency: normalizeBillingCurrency(parsed?.currency, 'USD'),
    };
  } catch {
    return null;
  }
}

export function formatPlanIntentSummary(intent: PlanIntent): string {
  const tierLabel = intent.tier.charAt(0).toUpperCase() + intent.tier.slice(1);
  const cycleLabel = intent.cycle === 'yearly' ? 'Yearly' : 'Monthly';
  return `${tierLabel} · ${cycleLabel} · ${intent.currency}`;
}
