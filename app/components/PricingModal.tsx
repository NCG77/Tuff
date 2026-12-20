'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Check, Globe, IndianRupee, ShieldCheck, Sparkles, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  api,
  devError,
  extractErrorMessage,
  networkErrorMessage,
  sanitizeErrorText,
} from '../lib/config';

interface PricingModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (credits: number, tier: string) => void;
}

type BillingCycle = 'monthly' | 'yearly';
type Currency = 'USD' | 'INR';
type TierId = 'free' | 'indie' | 'startup' | 'agency';
type PaidTierId = Exclude<TierId, 'free'>;

interface RazorpayPaymentResponse {
  razorpay_subscription_id: string;
  razorpay_payment_id: string;
  razorpay_signature: string;
}

interface RazorpayPaymentFailedResponse {
  error?: {
    code?: string;
    description?: string;
    source?: string;
    step?: string;
    reason?: string;
  };
}

interface RazorpayInstance {
  open: () => void;
  on: (
    event: 'payment.failed',
    handler: (response: RazorpayPaymentFailedResponse) => void,
  ) => void;
}

interface RazorpayCheckoutOptions {
  key: string;
  name: string;
  description: string;
  subscription_id: string;
  prefill?: { email?: string };
  theme?: { color?: string };
  modal?: { ondismiss?: () => void };
  handler: (response: RazorpayPaymentResponse) => Promise<void> | void;
}

interface SubscriptionResponse {
  key: string;
  subscription_id: string;
}

interface RazorpayVerifyResponse {
  credits?: number;
  tier?: string;
}

interface BillingInfo {
  status: string | null;
  cancel_requested: boolean;
  paid_until?: string;
  has_access: boolean;
  tier: PaidTierId;
  plan: BillingCycle;
  currency: Currency;
}

interface TierConfig {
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

declare global {
  interface Window {
    Razorpay: new (options: RazorpayCheckoutOptions) => RazorpayInstance;
  }
}

const PAYMENT_FAILED_FALLBACK =
  'Payment could not be completed. Please try another payment method or retry checkout.';

function formatPaymentFailureMessage(response?: RazorpayPaymentFailedResponse): string {
  const rawDescription =
    typeof response?.error?.description === 'string' ? response.error.description.trim() : '';
  if (!rawDescription) return PAYMENT_FAILED_FALLBACK;

  // Reject raw error codes, snake_case tokens, provider IDs, or URLs.
  if (
    /^[A-Z0-9_]+$/.test(rawDescription) ||
    /\b(?:BAD_REQUEST_ERROR|GATEWAY_ERROR|SERVER_ERROR|INTERNAL_SERVER_ERROR)\b/i.test(rawDescription) ||
    /\b(?:pay|sub|order|plan|cust|rzp)_[A-Za-z0-9]+\b/.test(rawDescription) ||
    /https?:\/\//i.test(rawDescription) ||
    /\b[a-z]+_[a-z_]+\b/.test(rawDescription)
  ) {
    return PAYMENT_FAILED_FALLBACK;
  }

  const sanitized = sanitizeErrorText(rawDescription, PAYMENT_FAILED_FALLBACK);
  if (sanitized === PAYMENT_FAILED_FALLBACK) return PAYMENT_FAILED_FALLBACK;

  return /^payment failed\b/i.test(sanitized) ? sanitized : `Payment failed: ${sanitized}`;
}

const RAZORPAY_SDK = 'https://checkout.razorpay.com/v1/checkout.js';

const TIERS: TierConfig[] = [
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
      'Manual scans across 12 AWS services',
      '15 AI explanations / mo',
      'CLI & Terraform Fix-as-a-PR diffs',
      'Unlimited local uvx tuff-mcp',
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
      'Up to 3 AWS accounts',
      'Scheduled scans via cron',
      'Slack & Discord waste alerts',
      '10,000 AI explanations per month',
      'Scan history and cost drift',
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
      'Up to 10 AWS accounts',
      '50,000 AI explanations per month',
      'GitHub Fix-as-a-PR automation',
      'CloudTrail least-privilege IAM + Access Analyzer',
      'Branded audit exports',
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
      'Up to 25 client AWS accounts',
      '200,000 AI explanations per month',
      'Branded HTML, Markdown and JSON reports',
      'Everything in Startup / Team',
    ],
    ctaLabel: 'Choose Agency',
  },
];

function loadScript(src: string): Promise<boolean> {
  return new Promise((resolve) => {
    const existing = document.querySelector<HTMLScriptElement>(`script[src="${src}"]`);
    if (existing) {
      if (typeof window.Razorpay === 'function') {
        resolve(true);
        return;
      }
      existing.remove();
    }
    const script = document.createElement('script');
    script.src = src;
    script.onload = () => resolve(true);
    script.onerror = () => {
      script.remove();
      resolve(false);
    };
    document.body.appendChild(script);
  });
}

export default function PricingModal({ isOpen, onClose, onSuccess }: PricingModalProps) {
  const { user } = useAuth();
  const [loadingTier, setLoadingTier] = useState<PaidTierId | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [billingCycle, setBillingCycle] = useState<BillingCycle>('monthly');
  const [currency, setCurrency] = useState<Currency>('INR');
  const [selectedTier, setSelectedTier] = useState<PaidTierId>('indie');

  const [billing, setBilling] = useState<BillingInfo | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const actionInFlightRef = useRef(false);
  const isLoading = loadingTier !== null || cancelling;
  const ended = !billing?.status || ['completed', 'cancelled', 'expired'].includes(billing.status);
  const paidThrough = billing?.paid_until ? new Date(billing.paid_until) : null;
  const hasUnfinishedCheckout = billing?.status === 'created';
  const subscribed = (!ended && !hasUnfinishedCheckout) || billing?.has_access;
  const unfinishedTierName = hasUnfinishedCheckout
    ? TIERS.find((t) => t.id === billing.tier)?.name ?? billing.tier
    : null;

  const resetCheckoutState = () => {
    actionInFlightRef.current = false;
    setLoadingTier(null);
  };

  const matchesUnfinishedCheckout = (tierId: TierId) =>
    hasUnfinishedCheckout &&
    billing?.tier === tierId &&
    billing?.plan === billingCycle &&
    billing?.currency === currency;

  const fetchBilling = useCallback(async (signal?: AbortSignal): Promise<BillingInfo | null> => {
    if (!user) return null;
    const token = await user.getIdToken();
    const res = await fetch(api.endpoints.subscriptions, {
      signal, cache: 'no-store', headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) throw new Error('Subscription status unavailable');
    return res.json();
  }, [user]);

  const refreshBilling = useCallback((signal?: AbortSignal) => {
    return fetchBilling(signal).then(info => {
      if (!signal?.aborted) setBilling(info);
    }).catch(() => {
      if (!signal?.aborted) setError('Could not refresh billing status. Reopen plans to retry.');
    });
  }, [fetchBilling]);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    void refreshBilling(controller.signal);
    return () => controller.abort();
  }, [isOpen, refreshBilling]);

  const cancel = async () => {
    if (!user || actionInFlightRef.current) return;
    if (!window.confirm(billing?.status === 'created'
      ? 'Discard this unfinished checkout?' : 'Stop automatic renewal? Access continues through the paid period.')) return;
    actionInFlightRef.current = true;
    setCancelling(true);
    setError(null);
    try {
      const token = await user.getIdToken();
      const res = await fetch(`${api.endpoints.subscriptions}/cancel`, {
        method: 'POST', headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) return setError(await extractErrorMessage(res, 'Could not cancel. Please retry.'));
      setBilling(await res.json());
    } catch {
      setError(networkErrorMessage());
    } finally {
      actionInFlightRef.current = false;
      setCancelling(false);
    }
  };

  const handleClose = useCallback(() => {
    if (isLoading || actionInFlightRef.current) return;
    setError(null);
    onClose();
  }, [isLoading, onClose]);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') handleClose();
    };
    window.addEventListener('keydown', onKeyDown);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = previousOverflow;
    };
  }, [isOpen, handleClose]);

  if (!isOpen) return null;

  const handleRazorpayCheckout = async (tierId: PaidTierId, token: string) => {
    if (!user) {
      resetCheckoutState();
      return;
    }
    const sdkLoaded = await loadScript(RAZORPAY_SDK);
    if (!sdkLoaded) {
      setError('Could not load the payment provider. Check your connection or any ad blockers.');
      resetCheckoutState();
      return;
    }

    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    const checkoutRes = await fetch(api.endpoints.subscriptions, {
      method: 'POST',
      headers,
      body: JSON.stringify({ plan: billingCycle, tier: tierId, currency }),
    });

    if (!checkoutRes.ok) {
      setError(await extractErrorMessage(checkoutRes, 'Could not start checkout. Please try again.'));
      resetCheckoutState();
      return;
    }

    const subscription = (await checkoutRes.json()) as SubscriptionResponse;
    if (!/^rzp_(live|test)_/.test(subscription.key) || !subscription.subscription_id) {
      setError('Invalid checkout configuration. Please contact support.');
      resetCheckoutState();
      return;
    }
    const tierMeta = TIERS.find((t) => t.id === tierId);

    try {
      const paymentObject = new window.Razorpay({
        key: subscription.key,
        name: 'Tuff',
        description: `Tuff ${tierMeta?.name ?? tierId} (${billingCycle})`,
        subscription_id: subscription.subscription_id,
        prefill: { email: user.email || '' },
        theme: { color: '#745638' },
        modal: {
          ondismiss: () => {
            resetCheckoutState();
            void refreshBilling();
          },
        },
        handler: async (response: RazorpayPaymentResponse) => {
          try {
            const verifyRes = await fetch(api.endpoints.verifyPayment, {
              method: 'POST',
              headers,
              body: JSON.stringify({
                razorpay_subscription_id: response.razorpay_subscription_id,
                razorpay_payment_id: response.razorpay_payment_id,
                razorpay_signature: response.razorpay_signature,
              }),
            });

            if (verifyRes.status === 202) {
              setError('Awaiting payment confirmation. Refresh your dashboard shortly. Please do not pay again.');
              void refreshBilling();
              return;
            }
            if (!verifyRes.ok) {
              setError(
                await extractErrorMessage(
                  verifyRes,
                  'We could not confirm your payment. If you were charged, contact support and we will sort it out.',
                ),
              );
              return;
            }

            const verifyData = (await verifyRes.json()) as RazorpayVerifyResponse;
            onSuccess(verifyData.credits ?? 0, verifyData.tier ?? tierId);
            onClose();
          } catch (e) {
            devError('Payment verification failed', e);
            setError('Payment went through but confirmation failed. Please contact support.');
          } finally {
            resetCheckoutState();
          }
        },
      });

      paymentObject.on('payment.failed', (resp: RazorpayPaymentFailedResponse) => {
        devError('Razorpay payment failed', {
          code: resp?.error?.code,
          reason: resp?.error?.reason,
          step: resp?.error?.step,
        });
        resetCheckoutState();
        setError(formatPaymentFailureMessage(resp));
      });

      paymentObject.open();
    } catch (e) {
      devError('Razorpay checkout failed to open', e);
      setError('Could not open checkout right now. Please refresh and try again.');
      resetCheckoutState();
    }
  };

  const handleSelectTier = async (tierId: TierId) => {
    if (tierId === 'free') {
      handleClose();
      return;
    }

    if (actionInFlightRef.current) return;

    if (hasUnfinishedCheckout && !matchesUnfinishedCheckout(tierId)) {
      setError(
        `Resume or discard your unfinished ${unfinishedTierName} (${billing?.plan}, ${billing?.currency}) checkout before choosing another plan.`,
      );
      return;
    }

    setSelectedTier(tierId);

    if (!user) {
      setError('Please sign in again before upgrading.');
      return;
    }

    actionInFlightRef.current = true;
    setLoadingTier(tierId);
    setError(null);

    try {
      const token = await user.getIdToken();
      await handleRazorpayCheckout(tierId, token);
    } catch (e) {
      devError('Payment initialisation failed', e);
      setError(networkErrorMessage());
      resetCheckoutState();
    }
  };

  const periodSuffix = billingCycle === 'monthly' ? '/mo' : '/yr';

  return (
    <div
      className="tuff-pricing-overlay"
      onClick={handleClose}
      role="presentation"
    >
      <div
        className="tuff-pricing-modal"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-labelledby="pricing-title"
      >
        <button
          type="button"
          onClick={handleClose}
          className="tuff-pricing-close"
          aria-label="Close pricing dialog"
          disabled={isLoading}
        >
          <X size={20} />
        </button>

        <div className="tuff-pricing-header">
          <h2 id="pricing-title" className="tuff-pricing-title">
            Plans and billing
          </h2>
          <p className="tuff-pricing-subtitle">
            Start free with local <code>uvx tuff-mcp</code>, or automate AWS waste detection across
            accounts, Slack/Discord, and GitHub Fix-as-a-PR.
          </p>

          <div className="tuff-pricing-controls">
            {/* Billing cycle toggle */}
            <div className="tuff-pill-toggle" role="group" aria-label="Billing cycle">
              {(['monthly', 'yearly'] as const).map((cycle) => {
                const active = billingCycle === cycle;
                return (
                  <button
                    key={cycle}
                    type="button"
                    onClick={() => setBillingCycle(cycle)}
                    aria-pressed={active}
                    className={`tuff-pill-btn ${active ? 'is-active' : ''}`}
                  >
                    <span>{cycle === 'monthly' ? 'Monthly' : 'Yearly'}</span>
                    {cycle === 'yearly' && (
                      <span className="tuff-save-badge">Save ~17%</span>
                    )}
                  </button>
                );
              })}
            </div>

            {/* Currency toggle */}
            <div className="tuff-pill-toggle" role="group" aria-label="Currency and payment region">
              <button
                type="button"
                onClick={() => setCurrency('USD')}
                aria-pressed={currency === 'USD'}
                className={`tuff-pill-btn ${currency === 'USD' ? 'is-active' : ''}`}
              >
                <Globe size={13} aria-hidden="true" />
                <span>USD (International cards)</span>
              </button>
              <button
                type="button"
                onClick={() => setCurrency('INR')}
                aria-pressed={currency === 'INR'}
                className={`tuff-pill-btn ${currency === 'INR' ? 'is-active' : ''}`}
              >
                <IndianRupee size={13} aria-hidden="true" />
                <span>INR (India)</span>
              </button>
            </div>
          </div>
        </div>

        {billing?.status && (!ended || subscribed) && (
          <div className="tuff-pricing-footer tuff-billing-status" role="status">
            <span>
              {hasUnfinishedCheckout ? (
                <>
                  Unfinished checkout: {unfinishedTierName} · {billing.currency} · {billing.plan}.
                  {' '}Resume it below or discard it to switch plans.
                </>
              ) : (
                <>
                  {billing.tier} · {billing.currency} · {billing.plan} · {billing.status}
                  {paidThrough && ` · Paid through ${paidThrough.toLocaleDateString()}`}
                  {billing.cancel_requested && ' · Renewal off'}
                </>
              )}
            </span>
            {!ended && !billing.cancel_requested && (
              <button className="tuff-pill-btn" type="button" disabled={isLoading} onClick={cancel}>
                {hasUnfinishedCheckout ? 'Discard checkout' : 'Cancel renewal'}
              </button>
            )}
          </div>
        )}

        {error && (
          <div className="tuff-pricing-error" role="alert">
            {error}
          </div>
        )}

        <div className="tuff-pricing-grid">
          {TIERS.map((tier) => {
            const isPaid = tier.id !== 'free';
            const isUnfinishedMatch = isPaid && matchesUnfinishedCheckout(tier.id);
            const isBlockedByUnfinished = hasUnfinishedCheckout && isPaid && !isUnfinishedMatch;
            const isSelected = isPaid && (isUnfinishedMatch || (!hasUnfinishedCheckout && selectedTier === tier.id));
            const isBusy = loadingTier === tier.id;
            const price = tier.prices[currency][billingCycle];
            const helperId = isBlockedByUnfinished ? `tier-helper-${tier.id}` : undefined;
            const isDisabled = isLoading || (isPaid && Boolean(subscribed)) || isBlockedByUnfinished;
            const helperText = isBlockedByUnfinished
              ? billing?.tier === tier.id
                ? `Switch to ${billing.plan} · ${billing.currency} to resume, or discard the unfinished checkout first.`
                : 'Resume or discard your unfinished checkout first.'
              : null;

            return (
              <div
                key={tier.id}
                onClick={() => {
                  if (isPaid && !isBlockedByUnfinished) setSelectedTier(tier.id as PaidTierId);
                }}
                className={`tuff-tier-card ${tier.recommended ? 'is-recommended' : ''} ${
                  isSelected ? 'is-selected' : ''
                } ${isBlockedByUnfinished ? 'is-muted' : ''}`}
              >
                {tier.recommended && (
                  <div className="tuff-tier-badge">
                    <Sparkles size={11} aria-hidden="true" />
                    Recommended
                  </div>
                )}

                <div className="tuff-tier-top">
                  <h3 className="tuff-tier-name">{tier.name}</h3>
                  <p className="tuff-tier-tagline">{tier.tagline}</p>

                  <div className="tuff-tier-price-row">
                    <span className="tuff-tier-price">{price}</span>
                    <span className="tuff-tier-period">
                      {tier.id === 'free' ? '/forever' : periodSuffix}
                    </span>
                  </div>
                </div>

                <ul className="tuff-tier-features">
                  {tier.features.map((feat) => (
                    <li key={feat} className="tuff-tier-feature">
                      <Check
                        size={15}
                        strokeWidth={2.5}
                        style={{ color: 'var(--accent-strong)', flexShrink: 0, marginTop: '2px' }}
                        aria-hidden="true"
                      />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>

                <div className="tuff-tier-action">
                  <button
                    type="button"
                    disabled={isDisabled}
                    aria-describedby={helperId}
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleSelectTier(tier.id);
                    }}
                    className={`tuff-tier-cta ${isLoading ? 'is-busy' : ''} ${
                      tier.recommended ? 'is-primary' : isPaid ? 'is-secondary' : 'is-ghost'
                    }`}
                  >
                    {isBusy
                      ? 'Starting Checkout…'
                      : isUnfinishedMatch
                        ? 'Resume Checkout'
                        : tier.ctaLabel}
                  </button>
                  {helperText && (
                    <p id={helperId} className="tuff-tier-helper">
                      {helperText}
                    </p>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        <div className="tuff-pricing-footer">
          <ShieldCheck size={14} aria-hidden="true" />
          <span>
            Razorpay bills {billingCycle} for up to 10 years. Cancel renewal here anytime.
          </span>
        </div>
      </div>

      <style
        dangerouslySetInnerHTML={{
          __html: `
        @keyframes tuffFadeIn {
          from { opacity: 0; }
          to { opacity: 1; }
        }
        .tuff-pricing-overlay {
          position: fixed;
          inset: 0;
          z-index: 1200;
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 12px;
          background-color: var(--bg-overlay);
          backdrop-filter: blur(12px);
          -webkit-backdrop-filter: blur(12px);
          font-family: "Jost", sans-serif;
          animation: tuffFadeIn 240ms ease-out forwards;
        }
        .tuff-pricing-modal {
          position: relative;
          width: 100%;
          max-width: 1080px;
          max-height: 92vh;
          overflow-y: auto;
          border-radius: 20px;
          box-shadow: var(--shadow-lg);
          background: var(--bg-surface-elevated);
          border: 1px solid var(--border-default);
          padding: clamp(20px, 3.5vw, 34px) clamp(14px, 3vw, 30px);
          color: var(--text-primary);
        }
        .tuff-pricing-close {
          position: absolute;
          top: 14px;
          right: 14px;
          width: 36px;
          height: 36px;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          border-radius: 9999px;
          border: 1px solid var(--border-subtle);
          background: var(--bg-surface);
          color: var(--text-secondary);
          cursor: pointer;
          transition: transform 180ms ease, background-color 180ms ease;
        }
        .tuff-pricing-close:hover {
          transform: scale(1.06);
          background: var(--bg-surface-hover);
        }
        .tuff-pricing-header {
          text-align: center;
          max-width: 680px;
          margin: 0 auto 22px;
          padding-right: 28px;
          padding-left: 28px;
        }
        .tuff-pricing-title {
          font-family: "Cormorant Garamond", serif;
          font-size: clamp(26px, 4vw, 34px);
          font-weight: 600;
          margin: 0 0 8px;
          color: var(--text-primary);
        }
        .tuff-pricing-subtitle {
          font-size: 13.5px;
          line-height: 1.55;
          color: var(--text-secondary);
          margin: 0 0 18px;
        }
        .tuff-pricing-subtitle code {
          background: var(--bg-subtle);
          color: var(--accent-strong);
          padding: 1px 5px;
          border-radius: 4px;
          font-size: 12px;
        }
        .tuff-pricing-controls {
          display: flex;
          flex-wrap: wrap;
          justify-content: center;
          gap: 10px;
        }
        .tuff-pill-toggle {
          display: inline-flex;
          flex-wrap: wrap;
          align-items: center;
          gap: 4px;
          padding: 4px;
          border-radius: 9999px;
          background: var(--bg-subtle);
          border: 1px solid var(--border-subtle);
          max-width: 100%;
        }
        .tuff-pill-btn {
          display: inline-flex;
          align-items: center;
          justify-content: center;
          gap: 6px;
          padding: 7px 13px;
          font-size: 12.5px;
          font-weight: 600;
          border-radius: 9999px;
          border: none;
          cursor: pointer;
          background: transparent;
          color: var(--text-muted);
          transition: all 200ms ease;
          white-space: nowrap;
        }
        .tuff-pill-btn.is-active {
          background: var(--bg-surface-elevated);
          color: var(--text-primary);
          box-shadow: var(--shadow-sm);
        }
        .tuff-save-badge {
          font-size: 10px;
          text-transform: uppercase;
          font-weight: 700;
          color: var(--success);
          background: var(--success-bg);
          padding: 2px 6px;
          border-radius: 9999px;
        }
        .tuff-pricing-error {
          margin: 0 auto 16px;
          max-width: 680px;
          padding: 12px 16px;
          border-radius: 12px;
          background: var(--danger-bg);
          border: 1px solid var(--danger-border);
          color: var(--danger);
          font-size: 13px;
          line-height: 1.5;
          text-align: center;
        }
        .tuff-pricing-grid {
          display: grid;
          grid-template-columns: repeat(4, minmax(0, 1fr));
          gap: 14px;
          align-items: stretch;
        }
        .tuff-tier-card {
          position: relative;
          display: flex;
          flex-direction: column;
          justify-content: space-between;
          border-radius: 16px;
          padding: 20px 16px 16px;
          background: var(--bg-surface);
          border: 1px solid var(--border-subtle);
          transition: border-color 180ms ease, box-shadow 180ms ease, transform 180ms ease;
        }
        .tuff-tier-card:hover {
          border-color: var(--border-default);
          box-shadow: var(--shadow-sm);
        }
        .tuff-tier-card.is-recommended {
          border-color: var(--accent);
          background: var(--bg-surface-elevated);
          box-shadow: var(--shadow-md);
        }
        .tuff-tier-card.is-selected {
          border-color: var(--accent-strong);
        }
        .tuff-tier-card.is-muted {
          opacity: 0.78;
        }
        .tuff-tier-action {
          display: flex;
          flex-direction: column;
          gap: 6px;
        }
        .tuff-tier-helper {
          margin: 0;
          font-size: 11px;
          line-height: 1.35;
          color: var(--text-muted);
          text-align: center;
        }
        .tuff-billing-status {
          flex-wrap: wrap;
          margin-top: 0;
          margin-bottom: 16px;
        }
        .tuff-tier-badge {
          position: absolute;
          top: -11px;
          left: 16px;
          display: inline-flex;
          align-items: center;
          gap: 4px;
          padding: 3px 10px;
          border-radius: 9999px;
          font-size: 10px;
          font-weight: 700;
          letter-spacing: 0.08em;
          text-transform: uppercase;
          background: var(--accent-gradient);
          color: var(--accent-contrast);
          box-shadow: var(--shadow-sm);
        }
        .tuff-tier-top {
          margin-bottom: 14px;
        }
        .tuff-tier-name {
          font-family: "Cormorant Garamond", serif;
          font-size: 22px;
          font-weight: 600;
          margin: 0 0 4px;
          color: var(--text-primary);
        }
        .tuff-tier-tagline {
          font-size: 12px;
          color: var(--text-muted);
          margin: 0 0 14px;
          min-height: 32px;
          line-height: 1.4;
        }
        .tuff-tier-price-row {
          display: flex;
          align-items: baseline;
          gap: 4px;
        }
        .tuff-tier-price {
          font-size: 32px;
          font-weight: 600;
          letter-spacing: -0.02em;
          color: var(--text-primary);
          line-height: 1;
        }
        .tuff-tier-period {
          font-size: 12.5px;
          color: var(--text-muted);
        }
        .tuff-tier-features {
          list-style: none;
          padding: 0;
          margin: 0 0 18px;
          display: flex;
          flex-direction: column;
          gap: 9px;
          flex: 1;
        }
        .tuff-tier-feature {
          display: flex;
          align-items: flex-start;
          gap: 8px;
          font-size: 12.5px;
          line-height: 1.45;
          color: var(--text-secondary);
        }
        .tuff-tier-cta {
          width: 100%;
          min-height: 42px;
          padding: 10px 14px;
          border-radius: 10px;
          font-size: 12.5px;
          font-weight: 600;
          letter-spacing: 0.06em;
          text-transform: uppercase;
          cursor: pointer;
          transition: opacity 180ms ease, transform 180ms ease, background-color 180ms ease;
          border: none;
        }
        .tuff-tier-cta:disabled {
          opacity: 0.65;
          cursor: not-allowed;
        }
        .tuff-tier-cta.is-busy:disabled {
          cursor: wait;
        }
        .tuff-tier-cta.is-primary {
          background: var(--accent-gradient);
          color: var(--accent-contrast);
        }
        .tuff-tier-cta.is-primary:hover:not(:disabled) {
          background: var(--accent-gradient-hover);
        }
        .tuff-tier-cta.is-secondary {
          background: var(--bg-subtle-strong);
          color: var(--text-primary);
          border: 1px solid var(--border-default);
        }
        .tuff-tier-cta.is-secondary:hover:not(:disabled) {
          background: var(--bg-surface-hover);
        }
        .tuff-tier-cta.is-ghost {
          background: transparent;
          color: var(--text-secondary);
          border: 1px solid var(--border-subtle);
        }
        .tuff-tier-cta.is-ghost:hover:not(:disabled) {
          background: var(--bg-subtle);
          color: var(--text-primary);
        }
        .tuff-pricing-footer {
          display: flex;
          align-items: center;
          justify-content: center;
          gap: 7px;
          margin-top: 20px;
          font-size: 12px;
          color: var(--text-muted);
          text-align: center;
          line-height: 1.45;
        }
        @media (max-width: 960px) {
          .tuff-pricing-grid {
            grid-template-columns: repeat(2, minmax(0, 1fr));
          }
        }
        @media (max-width: 560px) {
          .tuff-pricing-header {
            padding-left: 4px;
            padding-right: 32px;
          }
          .tuff-pricing-grid {
            grid-template-columns: 1fr;
            gap: 16px;
          }
          .tuff-pill-toggle {
            border-radius: 14px;
            width: 100%;
            justify-content: center;
          }
          .tuff-pill-btn {
            flex: 1 1 auto;
            font-size: 11.5px;
            padding: 7px 10px;
            white-space: normal;
          }
          .tuff-tier-tagline {
            min-height: 0;
          }
        }
      `,
        }}
      />
    </div>
  );
}
