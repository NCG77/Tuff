import { useSyncExternalStore } from 'react';

export type BillingCycle = 'monthly' | 'yearly';
export type Currency = 'USD' | 'INR';
export type TierId = 'free' | 'indie' | 'startup' | 'agency';
export type PaidTierId = Exclude<TierId, 'free'>;

export interface PricingTier {
  id: TierId;
  name: string;
  tagline: string;
  recommended?: boolean;
  prices: {
    USD: Record<BillingCycle, string>;
    INR: Record<BillingCycle, string>;
  };
  features: string[];
  ctaLabel: string;
}

export const PRICING_TIERS: readonly PricingTier[] = [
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
    ctaLabel: 'Continue on Free',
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
  },
];

const NOOP_SUBSCRIBE = () => () => {};
const GET_SERVER_CURRENCY_SNAPSHOT = (): Currency => 'USD';

export function detectDefaultCurrency(): Currency {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz === 'Asia/Kolkata' || tz === 'Asia/Calcutta') return 'INR';
    if (typeof navigator !== 'undefined' && /^en-IN\b|\bIN\b/i.test(navigator.language)) {
      return 'INR';
    }
  } catch {
    // Fall back to USD when Intl APIs are unavailable.
  }
  return 'USD';
}

export function useDefaultCurrency(): Currency {
  return useSyncExternalStore(
    NOOP_SUBSCRIBE,
    detectDefaultCurrency,
    GET_SERVER_CURRENCY_SNAPSHOT,
  );
}
