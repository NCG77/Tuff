'use client';

import React, { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { Check, Globe, IndianRupee, ShieldCheck, Sparkles, X } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { api, devError, extractErrorMessage, extractSafeErrorMessageFromBody, networkErrorMessage, parseErrorDetail } from '../lib/config';
import type { LoaderResult } from '../lib/bootstrapLoaders';
import AccessibleDialog from './AccessibleDialog';
import InlineErrorState from './InlineErrorState';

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

interface PayPalCheckoutResponse {
  provider: 'paypal';
  approval_url: string;
}

interface RazorpayVerifyResponse {
  credits?: number;
  ai_explanations_per_month?: number;
  tier?: string;
}

interface UpgradeResponse {
  status?: string;
  message?: string;
  tier?: string;
  credits?: number;
  ai_explanations_per_month?: number;
  requires_confirmation?: boolean;
  approval_url?: string;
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
    Razorpay: new (options: RazorpayCheckoutOptions) => { open: () => void };
  }
}

const RAZORPAY_SDK = 'https://checkout.razorpay.com/v1/checkout.js';

const TIER_RANK: Record<TierId, number> = {
  free: 0,
  indie: 1,
  startup: 2,
  agency: 3,
};

const NOOP_SUBSCRIBE = () => () => {};

function detectDefaultCurrency(): Currency {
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

function isSafePayPalApprovalUrl(rawUrl: string | undefined): URL | null {
  if (!rawUrl) return null;
  try {
    const approval = new URL(rawUrl);
    if (
      approval.protocol !== 'https:' ||
      !['www.paypal.com', 'www.sandbox.paypal.com'].includes(approval.host) ||
      approval.username ||
      approval.password
    ) {
      return null;
    }
    return approval;
  } catch {
    return null;
  }
}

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

function loadScript(src: string): Promise<boolean> {
  return new Promise((resolve) => {
    if (document.querySelector(`script[src="${src}"]`)) {
      resolve(true);
      return;
    }
    const script = document.createElement('script');
    script.src = src;
    script.onload = () => resolve(true);
    script.onerror = () => resolve(false);
    document.body.appendChild(script);
  });
}

export async function fetchBillingStatus(
  token: string,
  signal?: AbortSignal,
): Promise<LoaderResult<BillingInfo | null>> {
  try {
    const res = await fetch(api.endpoints.subscriptions, {
      signal,
      cache: 'no-store',
      headers: { Authorization: `Bearer ${token}` },
    });
    if (signal?.aborted) return { ok: false, aborted: true };
    if (!res.ok) {
      const error = await extractErrorMessage(res, 'Could not load your billing status.');
      if (signal?.aborted) return { ok: false, aborted: true };
      return { ok: false, aborted: false, error };
    }
    const info = (await res.json()) as BillingInfo | null;
    if (signal?.aborted) return { ok: false, aborted: true };
    return { ok: true, data: info };
  } catch (err) {
    if (signal?.aborted) return { ok: false, aborted: true };
    return {
      ok: false,
      aborted: false,
      error:
        err instanceof SyntaxError
          ? 'Could not load your billing status.'
          : networkErrorMessage(),
    };
  }
}

export default function PricingModal({ isOpen, onClose, onSuccess }: PricingModalProps) {
  const { user } = useAuth();
  const [loadingTier, setLoadingTier] = useState<PaidTierId | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [billingError, setBillingError] = useState<string | null>(null);
  const [retryingBilling, setRetryingBilling] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const billingAbortRef = useRef<AbortController | null>(null);
  const [billingCycle, setBillingCycle] = useState<BillingCycle>('monthly');
  const defaultCurrency = useSyncExternalStore(
    NOOP_SUBSCRIBE,
    detectDefaultCurrency,
    (): Currency => 'USD',
  );
  const [currencyOverride, setCurrencyOverride] = useState<Currency | null>(null);
  const currency = currencyOverride ?? defaultCurrency;
  const [unsupportedCurrency, setUnsupportedCurrency] = useState<Currency | null>(null);
  const [selectedTier, setSelectedTier] = useState<PaidTierId>('indie');

  const [billing, setBilling] = useState<BillingInfo | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [isRazorpayOpen, setIsRazorpayOpen] = useState(false);
  const isLoading = loadingTier !== null || cancelling;
  const ended = !billing?.status || ['completed', 'cancelled', 'expired'].includes(billing.status);
  const paidThrough = billing?.paid_until ? new Date(billing.paid_until) : null;
  const subscribed = (!ended && billing?.status !== 'created') || billing?.has_access;
  const currentTier: TierId = subscribed && billing?.tier ? billing.tier : 'free';

  const refreshBilling = useCallback(async (externalSignal?: AbortSignal) => {
    if (!user) return;
    billingAbortRef.current?.abort();
    const controller = new AbortController();
    billingAbortRef.current = controller;

    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort();
        return;
      }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    try {
      const token = await user.getIdToken();
      if (controller.signal.aborted) return;
      const result = await fetchBillingStatus(token, controller.signal);
      if (controller.signal.aborted || (!result.ok && result.aborted)) return;
      if (result.ok) {
        setBilling(result.data);
        setBillingError(null);
      } else {
        setBillingError(result.error);
      }
    } catch {
      if (!controller.signal.aborted) {
        setBillingError(networkErrorMessage());
      }
    } finally {
      externalSignal?.removeEventListener('abort', onExternalAbort);
      if (billingAbortRef.current === controller) {
        billingAbortRef.current = null;
      }
      if (!controller.signal.aborted) {
        setRetryingBilling(false);
      }
    }
  }, [user]);

  const handleRetryBilling = useCallback(() => {
    setRetryingBilling(true);
    void refreshBilling();
  }, [refreshBilling]);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    void Promise.resolve().then(() => {
      if (!controller.signal.aborted) {
        void refreshBilling(controller.signal);
      }
    });
    return () => {
      controller.abort();
      billingAbortRef.current?.abort();
    };
  }, [isOpen, refreshBilling]);

  const cancel = async () => {
    if (!user || !window.confirm(billing?.status === 'created'
      ? 'Discard this unfinished checkout?' : 'Stop automatic renewal? Access continues through the paid period.')) return;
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
      setCancelling(false);
    }
  };

  const handleClose = useCallback(() => {
    if (isLoading) return;
    billingAbortRef.current?.abort();
    setIsRazorpayOpen(false);
    setUnsupportedCurrency(null);
    setError(null);
    setBillingError(null);
    setRetryingBilling(false);
    setNotice(null);
    onClose();
  }, [isLoading, onClose]);

  if (!isOpen) return null;

  const handleCheckout = async (tierId: PaidTierId, token: string) => {
    if (!user) return;
    if (currency === 'INR' && !(await loadScript(RAZORPAY_SDK))) {
      setError('Could not load the payment provider. Check your connection or any ad blockers.');
      setLoadingTier(null);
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
      const body = await checkoutRes.text();
      const detail = parseErrorDetail(body);
      if (detail && typeof detail === 'object' && 'code' in detail &&
          detail.code === 'TUFF_SUBSCRIPTION_CURRENCY_UNAVAILABLE') {
        setUnsupportedCurrency(currency);
      } else {
        setError(extractSafeErrorMessageFromBody(checkoutRes.status, body, 'Could not start checkout. Please try again.'));
      }
      setLoadingTier(null);
      return;
    }

    if (currency === 'USD') {
      const checkout = (await checkoutRes.json()) as PayPalCheckoutResponse;
      const approval = isSafePayPalApprovalUrl(checkout.approval_url);
      if (checkout.provider !== 'paypal' || !approval) {
        setError('Invalid PayPal checkout link. Please contact support.');
        setLoadingTier(null);
        return;
      }
      window.location.assign(approval.href);
      return;
    }

    const subscription = (await checkoutRes.json()) as SubscriptionResponse;
    if (!/^rzp_(live|test)_/.test(subscription.key) || !subscription.subscription_id) {
      setError('Invalid checkout configuration. Please contact support.');
      setLoadingTier(null);
      return;
    }
    const tierMeta = TIERS.find((t) => t.id === tierId);

    const paymentObject = new window.Razorpay({
      key: subscription.key,
      name: 'Tuff',
      description: `Tuff ${tierMeta?.name ?? tierId} (${billingCycle})`,
      subscription_id: subscription.subscription_id,
      prefill: { email: user.email || '' },
      theme: { color: '#745638' },
      modal: {
        ondismiss: () => { setIsRazorpayOpen(false); setLoadingTier(null); void refreshBilling(); },
      },
      handler: async (response: RazorpayPaymentResponse) => {
        setIsRazorpayOpen(false);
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
          onSuccess(
            verifyData.ai_explanations_per_month ?? verifyData.credits ?? 0,
            verifyData.tier ?? tierId,
          );
          onClose();
        } catch (e) {
          devError('Payment verification failed', e);
          setError('Payment went through but confirmation failed. Please contact support.');
        } finally {
          setLoadingTier(null);
        }
      },
    });

    setIsRazorpayOpen(true);
    paymentObject.open();
  };

  const handleUpgrade = async (tierId: PaidTierId, token: string) => {
    const upgradeUrl = `${api.baseURL}/api/subscriptions/upgrade`;
    const upgradeRes = await fetch(upgradeUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        tier: tierId,
        plan: billingCycle,
        currency: billing?.currency ?? currency,
      }),
    });

    if (upgradeRes.status === 202) {
      setNotice('Upgrade request submitted and awaiting confirmation from your payment provider. Please refresh shortly.');
      void refreshBilling();
      setLoadingTier(null);
      return;
    }

    if (!upgradeRes.ok) {
      const body = await upgradeRes.text();
      setError(
        extractSafeErrorMessageFromBody(
          upgradeRes.status,
          body,
          'Upgrading this subscription requires confirmation with your payment provider. Cancel renewal or contact support to switch plans.',
        ),
      );
      setLoadingTier(null);
      return;
    }

    const data = (await upgradeRes.json()) as UpgradeResponse;
    if (data.approval_url) {
      const approval = isSafePayPalApprovalUrl(data.approval_url);
      if (!approval) {
        setError('Invalid PayPal confirmation link. Please contact support.');
        setLoadingTier(null);
        return;
      }
      window.location.assign(approval.href);
      return;
    }

    if (
      data.requires_confirmation ||
      data.status === 'pending' ||
      data.status === 'requires_confirmation'
    ) {
      setNotice(
        data.message ||
          'Your upgrade requires confirmation with your payment provider before activating. Please check your email or billing portal.',
      );
      void refreshBilling();
      setLoadingTier(null);
      return;
    }

    onSuccess(data.ai_explanations_per_month ?? data.credits ?? 0, data.tier ?? tierId);
    void refreshBilling();
    setLoadingTier(null);
    onClose();
  };

  const handleSelectTier = async (tierId: TierId) => {
    if (tierId === 'free') {
      handleClose();
      return;
    }

    const isUpgrade = Boolean(subscribed && TIER_RANK[tierId] > TIER_RANK[currentTier]);
    if (subscribed && !isUpgrade) {
      return;
    }

    setSelectedTier(tierId);

    if (!user) {
      setError('Please sign in again before upgrading.');
      return;
    }

    setLoadingTier(tierId);
    setUnsupportedCurrency(null);
    setError(null);
    setNotice(null);

    try {
      const token = await user.getIdToken();
      if (isUpgrade) {
        await handleUpgrade(tierId, token);
      } else {
        await handleCheckout(tierId, token);
      }
    } catch (e) {
      devError('Payment initialisation failed', e);
      setError(networkErrorMessage());
      setLoadingTier(null);
    }
  };

  const periodSuffix = billingCycle === 'monthly' ? '/mo' : '/yr';

  return (
    <AccessibleDialog
      isOpen={isOpen}
      onClose={handleClose}
      ariaLabelledBy="pricing-title"
      backdropClassName="tuff-pricing-overlay"
      dialogClassName="tuff-pricing-modal"
      closeOnBackdropClick={!isLoading}
      closeOnEscape={!isLoading}
      pauseFocusTrap={isRazorpayOpen}
      lockBodyScroll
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
            Start free with local <code>tuff-mcp</code> (run from repo; PyPI soon), or automate AWS waste detection across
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
                disabled={isLoading}
                onClick={() => {
                  setUnsupportedCurrency(null);
                  setCurrencyOverride('USD');
                }}
                aria-pressed={currency === 'USD'}
                className={`tuff-pill-btn ${currency === 'USD' ? 'is-active' : ''}`}
              >
                <Globe size={13} aria-hidden="true" />
                <span>USD (PayPal)</span>
              </button>
              <button
                type="button"
                disabled={isLoading}
                onClick={() => {
                  setUnsupportedCurrency(null);
                  setCurrencyOverride('INR');
                }}
                aria-pressed={currency === 'INR'}
                className={`tuff-pill-btn ${currency === 'INR' ? 'is-active' : ''}`}
              >
                <IndianRupee size={13} aria-hidden="true" />
                <span>INR (Razorpay)</span>
              </button>
            </div>
          </div>
        </div>

        {billing?.status && (!ended || subscribed) && (
          <div className="tuff-pricing-footer" role="status">
            <span>
              {billing.tier} · {billing.currency} · {billing.plan} · {billing.status}
              {paidThrough && ` · Paid through ${paidThrough.toLocaleDateString()}`}
              {billing.cancel_requested && ' · Renewal off'}
            </span>
            {!ended && !billing.cancel_requested && (
              <button className="tuff-pill-btn" type="button" disabled={isLoading} onClick={cancel}>
                {billing.status === 'created' ? 'Discard checkout' : 'Cancel renewal'}
              </button>
            )}
          </div>
        )}

        {unsupportedCurrency && (
          <div className="tuff-pricing-error" role="alert">
            Razorpay currently cannot start {unsupportedCurrency} subscriptions for Tuff.
          </div>
        )}
        {notice && (
          <div className="tuff-pricing-notice" role="status">
            {notice}
          </div>
        )}
        {billingError && (
          <InlineErrorState
            message={billingError}
            onRetry={handleRetryBilling}
            retrying={retryingBilling}
            className="tuff-pricing-error tuff-pricing-billing-error"
            buttonClassName="tuff-pill-btn tuff-pricing-retry-btn"
          />
        )}
        {error && (
          <div className="tuff-pricing-error" role="alert">
            {error}
          </div>
        )}

        <div className="tuff-pricing-grid">
          {TIERS.map((tier) => {
            const isPaid = tier.id !== 'free';
            const isCurrentTier = Boolean(subscribed && tier.id === currentTier);
            const isHigherPaidTier = Boolean(
              isPaid && subscribed && TIER_RANK[tier.id] > TIER_RANK[currentTier],
            );
            const isLowerPaidTier = Boolean(
              isPaid && subscribed && TIER_RANK[tier.id] < TIER_RANK[currentTier],
            );
            const isSelected = isPaid && selectedTier === tier.id;
            const isBusy = loadingTier === tier.id;
            const price = tier.prices[currency][billingCycle];
            const buttonLabel = isBusy
              ? isHigherPaidTier
                ? 'Upgrading…'
                : 'Starting Checkout…'
              : isCurrentTier
                ? 'Current Plan'
                : isHigherPaidTier
                  ? `Upgrade to ${tier.name.split(' ')[0]}`
                  : isLowerPaidTier
                    ? 'Current Plan Higher'
                    : tier.ctaLabel;

            return (
              <div
                key={tier.id}
                onClick={() => {
                  if (isPaid) setSelectedTier(tier.id as PaidTierId);
                }}
                className={`tuff-tier-card ${tier.recommended ? 'is-recommended' : ''} ${
                  isSelected ? 'is-selected' : ''
                }`}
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

                <button
                  type="button"
                  disabled={isLoading || (isPaid && Boolean(subscribed) && !isHigherPaidTier)}
                  onClick={(e) => {
                    e.stopPropagation();
                    void handleSelectTier(tier.id);
                  }}
                  className={`tuff-tier-cta ${
                    tier.recommended || isHigherPaidTier
                      ? 'is-primary'
                      : isPaid
                        ? 'is-secondary'
                        : 'is-ghost'
                  }`}
                >
                  {buttonLabel}
                </button>
              </div>
            );
          })}
        </div>

        <div className="tuff-pricing-footer">
          <ShieldCheck size={14} aria-hidden="true" />
          <span>
            Auto-renews {billingCycle} via {currency === 'USD' ? 'PayPal' : 'Razorpay'} until
            cancelled. Cancel or manage renewal anytime here.
          </span>
        </div>

      <style>{`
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
        .tuff-pricing-notice {
          margin: 0 auto 16px;
          max-width: 680px;
          padding: 12px 16px;
          border-radius: 12px;
          background: var(--success-bg);
          border: 1px solid var(--success-border);
          color: var(--success);
          font-size: 13px;
          line-height: 1.5;
          text-align: center;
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
        .tuff-pricing-billing-error {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 12px;
          flex-wrap: wrap;
          text-align: left;
        }
        .tuff-pricing-retry-btn {
          background: var(--bg-surface-elevated);
          color: var(--text-primary);
          border: 1px solid var(--border-control);
          flex-shrink: 0;
        }
        .tuff-pricing-retry-btn:disabled {
          opacity: 0.6;
          cursor: not-allowed;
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
      `}</style>
    </AccessibleDialog>
  );
}
