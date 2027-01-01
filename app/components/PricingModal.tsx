'use client';

import React, { useCallback, useEffect, useState, useSyncExternalStore } from 'react';
import {
  CalendarClock,
  Check,
  CreditCard,
  Download,
  ExternalLink,
  FileText,
  Globe,
  IndianRupee,
  Receipt,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  api,
  devError,
  extractErrorMessage,
  extractSafeErrorMessageFromBody,
  networkErrorMessage,
  parseErrorDetail,
  type FeatureUpgradeContext,
} from '../lib/config';
import type { PlanIntent } from '../lib/planIntent';
import AccessibleDialog from './AccessibleDialog';

export type PricingModalTab = 'plans' | 'billing';

interface PricingModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSuccess: (credits: number, tier: string) => void;
  initialTab?: PricingModalTab;
  initialPlanIntent?: PlanIntent | null;
  upgradeContext?: FeatureUpgradeContext | null;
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
  change_type?: 'upgrade' | 'cycle_switch' | 'downgrade';
  provider?: 'paypal' | 'razorpay';
  message?: string;
  tier?: string;
  target_tier?: PaidTierId;
  plan?: BillingCycle;
  credits?: number;
  ai_explanations_per_month?: number;
  requires_confirmation?: boolean;
  approval_url?: string;
  subscription_id?: string;
  key?: string;
  billing?: BillingInfo;
}

interface BillingInfo {
  status: string | null;
  cancel_requested: boolean;
  paid_until?: string | null;
  has_access: boolean;
  tier?: PaidTierId | null;
  effective_tier?: TierId;
  plan?: BillingCycle | null;
  currency?: Currency | null;
  provider?: 'paypal' | 'razorpay' | null;
  scheduled_tier?: PaidTierId | null;
  scheduled_cycle?: BillingCycle | null;
  scheduled_currency?: Currency | null;
  scheduled_effective_at?: string | null;
}

interface BillingProfileData {
  billing_name: string;
  billing_email: string;
  address_line1: string;
  address_line2: string;
  city: string;
  state: string;
  postal_code: string;
  country: string;
  tax_id: string;
  updated_at?: string | null;
}

interface BillingInvoiceItem {
  id: string;
  invoice_number: string;
  provider: 'paypal' | 'razorpay' | string;
  provider_payment_id?: string | null;
  subscription_id?: string | null;
  tier: string;
  billing_cycle: string;
  amount_minor: number;
  amount_formatted: string;
  currency: string;
  status: string;
  period_start?: string | null;
  period_end?: string | null;
  issued_at?: string | null;
}

interface PaymentMethodResponse {
  provider: 'paypal' | 'razorpay';
  mode: 'hosted_portal' | 'guided_reauth';
  manage_url?: string | null;
  paid_until?: string | null;
  instructions: string;
}

interface ConfirmDialogState {
  title: string;
  description: string;
  confirmLabel: string;
  tone?: 'danger' | 'primary';
  onConfirm: () => Promise<void>;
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

const EMPTY_BILLING_PROFILE: BillingProfileData = {
  billing_name: '',
  billing_email: '',
  address_line1: '',
  address_line2: '',
  city: '',
  state: '',
  postal_code: '',
  country: '',
  tax_id: '',
  updated_at: null,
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

function isSafeHostedBillingUrl(rawUrl: string | null | undefined): URL | null {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    if (
      parsed.protocol !== 'https:' ||
      parsed.username ||
      parsed.password ||
      ![
        'www.paypal.com',
        'www.sandbox.paypal.com',
        'rzp.io',
        'api.razorpay.com',
        'subscriptions.razorpay.com',
      ].includes(parsed.host)
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function formatDateLabel(iso?: string | null): string {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '—';
  return dt.toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });
}

function capitalize(value?: string | null): string {
  if (!value) return '—';
  return value.charAt(0).toUpperCase() + value.slice(1);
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

export default function PricingModal({
  isOpen,
  onClose,
  onSuccess,
  initialTab = 'plans',
  initialPlanIntent = null,
  upgradeContext = null,
}: PricingModalProps) {
  const { user } = useAuth();
  const [activeTab, setActiveTab] = useState<PricingModalTab>(initialTab);
  const [loadingTier, setLoadingTier] = useState<PaidTierId | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [billingCycle, setBillingCycle] = useState<BillingCycle>(
    initialPlanIntent?.cycle ?? 'monthly',
  );
  const defaultCurrency = useSyncExternalStore(
    NOOP_SUBSCRIBE,
    detectDefaultCurrency,
    (): Currency => 'USD',
  );
  const [currencyOverride, setCurrencyOverride] = useState<Currency | null>(
    initialPlanIntent?.currency ?? null,
  );
  const currency = currencyOverride ?? defaultCurrency;
  const [unsupportedCurrency, setUnsupportedCurrency] = useState<Currency | null>(null);
  const [selectedTier, setSelectedTier] = useState<PaidTierId>(
    upgradeContext?.requiredTier ?? initialPlanIntent?.tier ?? 'indie',
  );

  const [billing, setBilling] = useState<BillingInfo | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [isRazorpayOpen, setIsRazorpayOpen] = useState(false);

  // Billing portal state
  const [profile, setProfile] = useState<BillingProfileData>(EMPTY_BILLING_PROFILE);
  const [savingProfile, setSavingProfile] = useState(false);
  const [profileSavedNotice, setProfileSavedNotice] = useState<string | null>(null);
  const [invoices, setInvoices] = useState<BillingInvoiceItem[]>([]);
  const [loadingPortal, setLoadingPortal] = useState(false);
  const [downloadingInvoiceId, setDownloadingInvoiceId] = useState<string | null>(null);
  const [managingPaymentMethod, setManagingPaymentMethod] = useState(false);
  const [paymentMethodGuidance, setPaymentMethodGuidance] = useState<PaymentMethodResponse | null>(
    null,
  );

  // Accessible confirmation modal state (replaces window.confirm)
  const [confirmDialog, setConfirmDialog] = useState<ConfirmDialogState | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const isLoading = loadingTier !== null || cancelling || confirmBusy;
  const ended = !billing?.status || ['completed', 'cancelled', 'expired'].includes(billing.status);
  const paidThrough = billing?.paid_until ? new Date(billing.paid_until) : null;
  const subscribed = Boolean((!ended && billing?.status !== 'created') || billing?.has_access);
  const currentTier: TierId =
    billing?.effective_tier && billing.effective_tier !== 'free'
      ? billing.effective_tier
      : subscribed && billing?.tier
        ? billing.tier
        : 'free';
  const currentCycle: BillingCycle = billing?.plan === 'yearly' ? 'yearly' : 'monthly';

  const openSyncKey = isOpen
    ? `${initialTab}|${initialPlanIntent?.tier ?? ''}|${initialPlanIntent?.cycle ?? ''}|${initialPlanIntent?.currency ?? ''}|${upgradeContext?.feature ?? ''}|${upgradeContext?.requiredTier ?? ''}`
    : null;
  const [lastOpenSyncKey, setLastOpenSyncKey] = useState<string | null>(null);

  if (openSyncKey !== null && openSyncKey !== lastOpenSyncKey) {
    setLastOpenSyncKey(openSyncKey);
    setActiveTab(initialTab);
    if (initialPlanIntent) {
      setSelectedTier(initialPlanIntent.tier);
      setBillingCycle(initialPlanIntent.cycle);
      setCurrencyOverride(initialPlanIntent.currency);
    } else if (upgradeContext) {
      setSelectedTier(upgradeContext.requiredTier);
    }
  } else if (openSyncKey === null && lastOpenSyncKey !== null) {
    setLastOpenSyncKey(null);
  }

  const fetchBilling = useCallback(async (signal?: AbortSignal): Promise<BillingInfo | null> => {
    if (!user) return null;
    const token = await user.getIdToken();
    const res = await fetch(api.endpoints.subscriptions, {
      signal,
      cache: 'no-store',
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) throw new Error('Subscription status unavailable');
    return res.json();
  }, [user]);

  const loadPortalData = useCallback(
    async (
      signal?: AbortSignal,
    ): Promise<{ profile?: Partial<BillingProfileData>; invoices?: BillingInvoiceItem[] } | null> => {
      if (!user) return null;
      const token = await user.getIdToken();
      const headers = { Authorization: `Bearer ${token}` };
      const [profileRes, invoicesRes] = await Promise.all([
        fetch(api.endpoints.billingProfile, { signal, cache: 'no-store', headers }),
        fetch(api.endpoints.billingInvoices, { signal, cache: 'no-store', headers }),
      ]);
      const result: { profile?: Partial<BillingProfileData>; invoices?: BillingInvoiceItem[] } = {};
      if (profileRes.ok) {
        result.profile = (await profileRes.json()) as Partial<BillingProfileData>;
      }
      if (invoicesRes.ok) {
        const invoiceData = (await invoicesRes.json()) as { invoices?: BillingInvoiceItem[] };
        result.invoices = Array.isArray(invoiceData.invoices) ? invoiceData.invoices : [];
      }
      return result;
    },
    [user],
  );

  const fetchPortalData = useCallback(
    (signal?: AbortSignal) => {
      return loadPortalData(signal)
        .then((data) => {
          if (signal?.aborted || !data) return;
          if (data.profile) {
            setProfile({ ...EMPTY_BILLING_PROFILE, ...data.profile });
          }
          if (data.invoices) {
            setInvoices(data.invoices);
          }
        })
        .catch(() => {
          // Non-fatal; users can retry or save profile directly.
        })
        .finally(() => {
          if (!signal?.aborted) setLoadingPortal(false);
        });
    },
    [loadPortalData],
  );

  const refreshBilling = useCallback(
    (signal?: AbortSignal) => {
      return fetchBilling(signal)
        .then((info) => {
          if (!signal?.aborted) setBilling(info);
        })
        .catch(() => {
          if (!signal?.aborted)
            setError('Could not refresh billing status. Reopen plans to retry.');
        });
    },
    [fetchBilling],
  );

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    void refreshBilling(controller.signal);
    void fetchPortalData(controller.signal);
    return () => controller.abort();
  }, [isOpen, refreshBilling, fetchPortalData]);

  const executeCancel = async () => {
    if (!user) return;
    setCancelling(true);
    setError(null);
    setNotice(null);
    try {
      const token = await user.getIdToken();
      const res = await fetch(`${api.endpoints.subscriptions}/cancel`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        setError(await extractErrorMessage(res, 'Could not cancel. Please retry.'));
        return;
      }
      const updated = (await res.json()) as BillingInfo;
      setBilling(updated);
      setNotice(
        billing?.status === 'created'
          ? 'Unfinished checkout discarded.'
          : 'Automatic renewal turned off. Your paid access continues through the end of the current period.',
      );
    } catch {
      setError(networkErrorMessage());
    } finally {
      setCancelling(false);
    }
  };

  const requestCancel = () => {
    const isDraftCheckout = billing?.status === 'created';
    setConfirmDialog({
      title: isDraftCheckout ? 'Discard unfinished checkout?' : 'Cancel automatic renewal?',
      description: isDraftCheckout
        ? 'This discards your pending checkout session so you can choose a different plan or currency.'
        : `Automatic renewal will be turned off. You will keep full ${capitalize(currentTier)} access through ${formatDateLabel(billing?.paid_until)}.`,
      confirmLabel: isDraftCheckout ? 'Discard checkout' : 'Cancel renewal',
      tone: 'danger',
      onConfirm: executeCancel,
    });
  };

  const executeCancelScheduledChange = async () => {
    if (!user) return;
    setCancelling(true);
    setError(null);
    setNotice(null);
    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.subscriptionsScheduledChange, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        setError(
          await extractErrorMessage(res, 'Could not cancel the scheduled plan change. Please retry.'),
        );
        return;
      }
      setBilling((await res.json()) as BillingInfo);
      setNotice('Scheduled downgrade cancelled. Your current plan remains active.');
    } catch {
      setError(networkErrorMessage());
    } finally {
      setCancelling(false);
    }
  };

  const requestCancelScheduledChange = () => {
    setConfirmDialog({
      title: 'Keep your current plan?',
      description: `This removes your scheduled downgrade to ${capitalize(billing?.scheduled_tier)} (${billing?.scheduled_cycle ?? 'monthly'}).`,
      confirmLabel: 'Keep current plan',
      tone: 'primary',
      onConfirm: executeCancelScheduledChange,
    });
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setSavingProfile(true);
    setError(null);
    setProfileSavedNotice(null);
    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.billingProfile, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          billing_name: profile.billing_name,
          billing_email: profile.billing_email,
          address_line1: profile.address_line1,
          address_line2: profile.address_line2,
          city: profile.city,
          state: profile.state,
          postal_code: profile.postal_code,
          country: profile.country,
          tax_id: profile.tax_id,
        }),
      });
      if (!res.ok) {
        setError(await extractErrorMessage(res, 'Could not save billing profile.'));
        return;
      }
      const saved = (await res.json()) as BillingProfileData;
      setProfile({ ...EMPTY_BILLING_PROFILE, ...saved });
      setProfileSavedNotice(
        'Billing profile saved. Future and downloaded PDF receipts will include these details.',
      );
    } catch {
      setError(networkErrorMessage());
    } finally {
      setSavingProfile(false);
    }
  };

  const handleDownloadInvoicePdf = async (invoice: BillingInvoiceItem) => {
    if (!user) return;
    setDownloadingInvoiceId(invoice.id);
    setError(null);
    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.billingInvoicePdf(invoice.id), {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        setError(await extractErrorMessage(res, 'Could not download PDF receipt.'));
        return;
      }
      const blob = await res.blob();
      const blobUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = blobUrl;
      link.download = `${invoice.invoice_number}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
      setNotice(`Downloaded receipt ${invoice.invoice_number}.pdf`);
    } catch {
      setError(networkErrorMessage());
    } finally {
      setDownloadingInvoiceId(null);
    }
  };

  const handleManagePaymentMethod = async () => {
    if (!user) return;
    setManagingPaymentMethod(true);
    setError(null);
    setPaymentMethodGuidance(null);
    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.billingPaymentMethod, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        setError(
          await extractErrorMessage(res, 'Could not load payment method management options.'),
        );
        return;
      }
      const data = (await res.json()) as PaymentMethodResponse;
      setPaymentMethodGuidance(data);
      const safeUrl = isSafeHostedBillingUrl(data.manage_url);
      if (data.mode === 'hosted_portal' && safeUrl) {
        window.open(safeUrl.href, '_blank', 'noopener,noreferrer');
      }
    } catch {
      setError(networkErrorMessage());
    } finally {
      setManagingPaymentMethod(false);
    }
  };

  const handleClose = useCallback(() => {
    if (isLoading) return;
    setConfirmDialog(null);
    setIsRazorpayOpen(false);
    setUnsupportedCurrency(null);
    setError(null);
    setNotice(null);
    onClose();
  }, [isLoading, onClose]);

  if (!isOpen) return null;

  const openRazorpayCheckout = async (
    tierId: PaidTierId,
    targetCycle: BillingCycle,
    subscription: SubscriptionResponse,
    headers: Record<string, string>,
  ) => {
    if (!user) return;
    if (!(await loadScript(RAZORPAY_SDK))) {
      setError('Could not load the payment provider. Check your connection or any ad blockers.');
      setLoadingTier(null);
      return;
    }
    if (!/^rzp_(live|test)_/.test(subscription.key) || !subscription.subscription_id) {
      setError('Invalid checkout configuration. Please contact support.');
      setLoadingTier(null);
      return;
    }
    const tierMeta = TIERS.find((t) => t.id === tierId);

    const paymentObject = new window.Razorpay({
      key: subscription.key,
      name: 'Tuff',
      description: `Tuff ${tierMeta?.name ?? tierId} (${targetCycle})`,
      subscription_id: subscription.subscription_id,
      prefill: { email: user.email || '' },
      theme: { color: '#745638' },
      modal: {
        ondismiss: () => {
          setIsRazorpayOpen(false);
          setLoadingTier(null);
          void refreshBilling();
        },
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
            setError(
              'Awaiting payment confirmation. Refresh your dashboard shortly. Please do not pay again.',
            );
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
          void refreshBilling();
          void fetchPortalData();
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
      if (
        detail &&
        typeof detail === 'object' &&
        'code' in detail &&
        detail.code === 'TUFF_SUBSCRIPTION_CURRENCY_UNAVAILABLE'
      ) {
        setUnsupportedCurrency(currency);
      } else {
        setError(
          extractSafeErrorMessageFromBody(
            checkoutRes.status,
            body,
            'Could not start checkout. Please try again.',
          ),
        );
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
    await openRazorpayCheckout(tierId, billingCycle, subscription, headers);
  };

  const handlePlanChange = async (
    tierId: PaidTierId,
    targetCycle: BillingCycle,
    token: string,
  ) => {
    const targetCurrency = billing?.currency ?? currency;
    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };
    const upgradeRes = await fetch(api.endpoints.subscriptionsUpgrade, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        tier: tierId,
        plan: targetCycle,
        currency: targetCurrency,
      }),
    });

    if (upgradeRes.status === 202) {
      setNotice(
        'Plan change request submitted and awaiting confirmation from your payment provider. Please refresh shortly.',
      );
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
          'Could not modify this subscription. Please try again or contact support.',
        ),
      );
      setLoadingTier(null);
      return;
    }

    const data = (await upgradeRes.json()) as UpgradeResponse;

    if (data.status === 'scheduled') {
      if (data.billing) {
        setBilling(data.billing);
      } else {
        void refreshBilling();
      }
      setNotice(
        data.message ||
          `Downgrade to ${capitalize(tierId)} (${targetCycle}) scheduled for the end of your current billing period.`,
      );
      setActiveTab('billing');
      setLoadingTier(null);
      return;
    }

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

    if (data.provider === 'razorpay' && data.subscription_id && data.key) {
      await openRazorpayCheckout(
        tierId,
        targetCycle,
        { key: data.key, subscription_id: data.subscription_id },
        headers,
      );
      return;
    }

    if (
      data.requires_confirmation ||
      data.status === 'pending' ||
      data.status === 'requires_confirmation' ||
      data.status === 'pending_confirmation'
    ) {
      setNotice(
        data.message ||
          'Your plan change requires confirmation with your payment provider before activating.',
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

  const runSubscriptionAction = async (
    tierId: PaidTierId,
    targetCycle: BillingCycle,
    isModify: boolean,
  ) => {
    if (!user) {
      setError('Please sign in again before changing plans.');
      return;
    }

    setLoadingTier(tierId);
    setUnsupportedCurrency(null);
    setError(null);
    setNotice(null);

    try {
      const token = await user.getIdToken();
      if (isModify) {
        await handlePlanChange(tierId, targetCycle, token);
      } else {
        await handleCheckout(tierId, token);
      }
    } catch (e) {
      devError('Payment initialisation failed', e);
      setError(networkErrorMessage());
      setLoadingTier(null);
    }
  };

  const handleSelectTier = async (tierId: TierId) => {
    if (tierId === 'free') {
      handleClose();
      return;
    }

    setSelectedTier(tierId);

    if (!subscribed) {
      await runSubscriptionAction(tierId, billingCycle, false);
      return;
    }

    const isSameTier = tierId === currentTier;
    const isCycleSwitch = isSameTier && billingCycle !== currentCycle;
    const isDowngrade = TIER_RANK[tierId] < TIER_RANK[currentTier];
    const isUpgrade = TIER_RANK[tierId] > TIER_RANK[currentTier];

    if (isSameTier && !isCycleSwitch) {
      return;
    }

    if (isDowngrade) {
      setConfirmDialog({
        title: `Schedule downgrade to ${capitalize(tierId)}?`,
        description: `Your ${capitalize(currentTier)} access will remain active through ${formatDateLabel(billing?.paid_until)}. At the end of this billing cycle, your plan will step down to ${capitalize(tierId)} (${billingCycle}).`,
        confirmLabel: 'Schedule downgrade',
        tone: 'primary',
        onConfirm: () => runSubscriptionAction(tierId, billingCycle, true),
      });
      return;
    }

    if (isCycleSwitch) {
      setConfirmDialog({
        title: `Switch ${capitalize(tierId)} to ${billingCycle} billing?`,
        description: `You will authorize ${billingCycle} billing via ${billing?.provider === 'paypal' ? 'PayPal' : 'Razorpay'}. Your current paid access through ${formatDateLabel(billing?.paid_until)} is preserved until the new cycle activates.`,
        confirmLabel: `Switch to ${billingCycle}`,
        tone: 'primary',
        onConfirm: () => runSubscriptionAction(tierId, billingCycle, true),
      });
      return;
    }

    if (isUpgrade) {
      await runSubscriptionAction(tierId, billingCycle, true);
    }
  };

  const requestCycleToggleFromPortal = () => {
    if (currentTier === 'free') return;
    const nextCycle: BillingCycle = currentCycle === 'monthly' ? 'yearly' : 'monthly';
    setConfirmDialog({
      title: `Switch to ${nextCycle} billing?`,
      description:
        nextCycle === 'yearly'
          ? `Switch your ${capitalize(currentTier)} plan from monthly to yearly billing and save ~17%. Your existing paid period through ${formatDateLabel(billing?.paid_until)} remains active until the switch completes.`
          : `Switch your ${capitalize(currentTier)} plan from yearly to monthly billing. Your existing paid period through ${formatDateLabel(billing?.paid_until)} remains active until the switch completes.`,
      confirmLabel: `Switch to ${nextCycle}`,
      tone: 'primary',
      onConfirm: () => runSubscriptionAction(currentTier as PaidTierId, nextCycle, true),
    });
  };

  const periodSuffix = billingCycle === 'monthly' ? '/mo' : '/yr';

  return (
    <>
      <AccessibleDialog
        isOpen={isOpen}
        onClose={handleClose}
        ariaLabelledBy="pricing-title"
        backdropClassName="tuff-pricing-overlay"
        dialogClassName="tuff-pricing-modal"
        closeOnBackdropClick={!isLoading}
        closeOnEscape={!isLoading}
        pauseFocusTrap={isRazorpayOpen || Boolean(confirmDialog)}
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
            Plans &amp; billing
          </h2>
          <p className="tuff-pricing-subtitle">
            Manage your subscription, switch billing cycles, save tax IDs, and download PDF
            receipts.
          </p>

          <div
            className="tuff-portal-tabs"
            role="tablist"
            aria-label="Plans and billing sections"
          >
            <button
              id="tuff-tab-plans"
              type="button"
              role="tab"
              aria-selected={activeTab === 'plans'}
              aria-controls="tuff-panel-plans"
              className={`tuff-pill-btn ${activeTab === 'plans' ? 'is-active' : ''}`}
              onClick={() => setActiveTab('plans')}
            >
              <Sparkles size={13} aria-hidden="true" />
              <span>Plans &amp; Switching</span>
            </button>
            <button
              id="tuff-tab-billing"
              type="button"
              role="tab"
              aria-selected={activeTab === 'billing'}
              aria-controls="tuff-panel-billing"
              className={`tuff-pill-btn ${activeTab === 'billing' ? 'is-active' : ''}`}
              onClick={() => setActiveTab('billing')}
            >
              <Receipt size={13} aria-hidden="true" />
              <span>Billing &amp; Invoices</span>
            </button>
          </div>
        </div>

        {upgradeContext && (
          <div className="tuff-pricing-upgrade-banner" role="status">
            <Sparkles size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: '2px' }} />
            <div>
              <strong>{upgradeContext.featureLabel}</strong> requires the{' '}
              <strong>{capitalize(upgradeContext.requiredTier)}</strong> plan or higher.{' '}
              {upgradeContext.message}
            </div>
          </div>
        )}

        {initialPlanIntent && !subscribed && (
          <div className="tuff-pricing-notice" role="status">
            Pre-selected from your signup choice:{' '}
            <strong>
              {capitalize(initialPlanIntent.tier)} · {capitalize(initialPlanIntent.cycle)} ·{' '}
              {initialPlanIntent.currency}
            </strong>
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
        {error && (
          <div className="tuff-pricing-error" role="alert">
            {error}
          </div>
        )}

        {activeTab === 'plans' && (
          <div id="tuff-panel-plans" role="tabpanel" aria-labelledby="tuff-tab-plans">
            <div className="tuff-pricing-controls" style={{ marginBottom: '18px' }}>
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
                      {cycle === 'yearly' && <span className="tuff-save-badge">Save ~17%</span>}
                    </button>
                  );
                })}
              </div>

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

            <div className="tuff-pricing-grid">
              {TIERS.map((tier) => {
                const isPaid = tier.id !== 'free';
                const isCurrentTier = Boolean(subscribed && tier.id === currentTier);
                const isCycleSwitch = Boolean(isCurrentTier && billingCycle !== currentCycle);
                const isHigherPaidTier = Boolean(
                  isPaid && subscribed && TIER_RANK[tier.id] > TIER_RANK[currentTier],
                );
                const isLowerPaidTier = Boolean(
                  isPaid && subscribed && TIER_RANK[tier.id] < TIER_RANK[currentTier],
                );
                const isScheduledTarget = Boolean(
                  isPaid &&
                    billing?.scheduled_tier === tier.id &&
                    (billing?.scheduled_cycle ?? 'monthly') === billingCycle,
                );
                const isSelected = isPaid && selectedTier === tier.id;
                const isBusy = loadingTier === tier.id;
                const price = tier.prices[currency][billingCycle];
                const buttonLabel = isBusy
                  ? isHigherPaidTier
                    ? 'Upgrading…'
                    : isCycleSwitch
                      ? 'Switching…'
                      : isLowerPaidTier
                        ? 'Scheduling…'
                        : 'Starting Checkout…'
                  : isScheduledTarget
                    ? 'Scheduled Next Cycle'
                    : isCurrentTier
                      ? isCycleSwitch
                        ? `Switch to ${capitalize(billingCycle)}`
                        : 'Current Plan'
                      : isHigherPaidTier
                        ? `Upgrade to ${tier.name.split(' ')[0]}`
                        : isLowerPaidTier
                          ? 'Schedule Downgrade'
                          : tier.ctaLabel;

                const isDisabled =
                  isLoading ||
                  isScheduledTarget ||
                  (isCurrentTier && !isCycleSwitch);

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
                      disabled={isDisabled}
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleSelectTier(tier.id);
                      }}
                      className={`tuff-tier-cta ${
                        tier.recommended || isHigherPaidTier || isCycleSwitch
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
                cancelled. Manage invoices, tax IDs, and renewals in the Billing &amp; Invoices tab.
              </span>
            </div>
          </div>
        )}

        {activeTab === 'billing' && (
          <div
            id="tuff-panel-billing"
            role="tabpanel"
            aria-labelledby="tuff-tab-billing"
            className="tuff-billing-portal"
          >
            {/* 1. Subscription summary card */}
            <section className="tuff-billing-card" aria-labelledby="billing-summary-heading">
              <div className="tuff-billing-card-head">
                <div>
                  <h3 id="billing-summary-heading" className="tuff-billing-section-title">
                    Current Subscription
                  </h3>
                  <p className="tuff-billing-section-sub">
                    Active entitlements, renewal schedule, and payment provider details.
                  </p>
                </div>
                <span className="tuff-status-pill">
                  {billing?.status ? capitalize(billing.status) : 'Free Plan'}
                </span>
              </div>

              <div className="tuff-billing-summary-grid">
                <div className="tuff-summary-metric">
                  <span className="tuff-summary-label">Plan</span>
                  <strong className="tuff-summary-value">{capitalize(currentTier)}</strong>
                </div>
                <div className="tuff-summary-metric">
                  <span className="tuff-summary-label">Billing Cycle</span>
                  <strong className="tuff-summary-value">
                    {subscribed ? capitalize(billing?.plan ?? 'monthly') : '—'}
                  </strong>
                </div>
                <div className="tuff-summary-metric">
                  <span className="tuff-summary-label">Currency &amp; Provider</span>
                  <strong className="tuff-summary-value">
                    {billing?.currency && billing?.provider
                      ? `${billing.currency} (${capitalize(billing.provider)})`
                      : '—'}
                  </strong>
                </div>
                <div className="tuff-summary-metric">
                  <span className="tuff-summary-label">
                    {billing?.cancel_requested ? 'Access Ends' : 'Next Renewal / Paid Through'}
                  </span>
                  <strong className="tuff-summary-value">
                    {paidThrough ? formatDateLabel(billing?.paid_until) : '—'}
                  </strong>
                </div>
              </div>

              {billing?.scheduled_tier && (
                <div className="tuff-scheduled-banner" role="status">
                  <CalendarClock size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <div style={{ flex: 1 }}>
                    <strong>Scheduled downgrade:</strong> Switching to{' '}
                    <strong>
                      {capitalize(billing.scheduled_tier)} ({billing.scheduled_cycle ?? 'monthly'})
                    </strong>{' '}
                    on {formatDateLabel(billing.scheduled_effective_at ?? billing.paid_until)}. Your{' '}
                    {capitalize(currentTier)} access continues until then.
                  </div>
                  <button
                    type="button"
                    className="tuff-inline-btn"
                    disabled={isLoading}
                    onClick={requestCancelScheduledChange}
                  >
                    Keep {capitalize(currentTier)}
                  </button>
                </div>
              )}

              {billing?.cancel_requested && (
                <div className="tuff-scheduled-banner" role="status">
                  <CalendarClock size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
                  <div>
                    <strong>Automatic renewal is off.</strong> Your {capitalize(currentTier)} access
                    continues through {formatDateLabel(billing.paid_until)}.
                  </div>
                </div>
              )}

              <div className="tuff-billing-actions">
                {subscribed && currentTier !== 'free' && (
                  <button
                    type="button"
                    className="tuff-action-btn is-primary"
                    disabled={isLoading}
                    onClick={requestCycleToggleFromPortal}
                  >
                    <CalendarClock size={14} aria-hidden="true" />
                    <span>
                      {currentCycle === 'monthly'
                        ? 'Switch to Yearly (Save ~17%)'
                        : 'Switch to Monthly'}
                    </span>
                  </button>
                )}

                {subscribed && (
                  <button
                    type="button"
                    className="tuff-action-btn"
                    disabled={isLoading || managingPaymentMethod}
                    onClick={() => void handleManagePaymentMethod()}
                  >
                    <CreditCard size={14} aria-hidden="true" />
                    <span>
                      {managingPaymentMethod ? 'Opening…' : 'Update Payment Method'}
                    </span>
                    <ExternalLink size={12} aria-hidden="true" />
                  </button>
                )}

                <button
                  type="button"
                  className="tuff-action-btn"
                  disabled={isLoading}
                  onClick={() => setActiveTab('plans')}
                >
                  <Sparkles size={14} aria-hidden="true" />
                  <span>{subscribed ? 'Change Plan' : 'Explore Paid Plans'}</span>
                </button>

                {billing?.status && !ended && !billing.cancel_requested && (
                  <button
                    type="button"
                    className="tuff-action-btn is-danger"
                    disabled={isLoading}
                    onClick={requestCancel}
                  >
                    {billing.status === 'created' ? 'Discard checkout' : 'Cancel renewal'}
                  </button>
                )}
              </div>

              {paymentMethodGuidance && (
                <div className="tuff-guidance-box" role="status">
                  <p style={{ margin: 0 }}>{paymentMethodGuidance.instructions}</p>
                  {isSafeHostedBillingUrl(paymentMethodGuidance.manage_url) && (
                    <a
                      href={paymentMethodGuidance.manage_url!}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="tuff-inline-link"
                    >
                      Open {capitalize(paymentMethodGuidance.provider)} billing portal{' '}
                      <ExternalLink size={12} aria-hidden="true" />
                    </a>
                  )}
                </div>
              )}
            </section>

            {/* 2. Billing profile & Tax / VAT / GST ID */}
            <section className="tuff-billing-card" aria-labelledby="billing-profile-heading">
              <div className="tuff-billing-card-head">
                <div>
                  <h3 id="billing-profile-heading" className="tuff-billing-section-title">
                    Billing Profile &amp; Tax ID
                  </h3>
                  <p className="tuff-billing-section-sub">
                    Saved per account and printed on every downloaded PDF receipt.
                  </p>
                </div>
              </div>

              {profileSavedNotice && (
                <div className="tuff-pricing-notice" role="status" style={{ maxWidth: 'none' }}>
                  {profileSavedNotice}
                </div>
              )}

              <form onSubmit={handleSaveProfile} className="tuff-profile-form">
                <div className="tuff-profile-grid">
                  <label className="tuff-field">
                    <span>Billing Name / Company</span>
                    <input
                      type="text"
                      value={profile.billing_name}
                      onChange={(e) =>
                        setProfile((prev) => ({ ...prev, billing_name: e.target.value }))
                      }
                      placeholder="Acme Cloud Ltd."
                      maxLength={160}
                    />
                  </label>
                  <label className="tuff-field">
                    <span>Billing Email</span>
                    <input
                      type="email"
                      value={profile.billing_email}
                      onChange={(e) =>
                        setProfile((prev) => ({ ...prev, billing_email: e.target.value }))
                      }
                      placeholder="finance@acme.com"
                      maxLength={160}
                    />
                  </label>
                  <label className="tuff-field">
                    <span>Tax / VAT / GST ID</span>
                    <input
                      type="text"
                      value={profile.tax_id}
                      onChange={(e) =>
                        setProfile((prev) => ({ ...prev, tax_id: e.target.value }))
                      }
                      placeholder="e.g. EU123456789 or 27ABCDE1234F1Z5"
                      maxLength={64}
                    />
                  </label>
                  <label className="tuff-field">
                    <span>Country</span>
                    <input
                      type="text"
                      value={profile.country}
                      onChange={(e) =>
                        setProfile((prev) => ({ ...prev, country: e.target.value }))
                      }
                      placeholder="United States / India"
                      maxLength={80}
                    />
                  </label>
                  <label className="tuff-field tuff-field-span2">
                    <span>Address Line 1</span>
                    <input
                      type="text"
                      value={profile.address_line1}
                      onChange={(e) =>
                        setProfile((prev) => ({ ...prev, address_line1: e.target.value }))
                      }
                      placeholder="123 Market St, Suite 400"
                      maxLength={200}
                    />
                  </label>
                  <label className="tuff-field">
                    <span>City</span>
                    <input
                      type="text"
                      value={profile.city}
                      onChange={(e) => setProfile((prev) => ({ ...prev, city: e.target.value }))}
                      placeholder="San Francisco"
                      maxLength={100}
                    />
                  </label>
                  <label className="tuff-field">
                    <span>State / Postal Code</span>
                    <div className="tuff-split-inputs">
                      <input
                        type="text"
                        aria-label="State or region"
                        value={profile.state}
                        onChange={(e) =>
                          setProfile((prev) => ({ ...prev, state: e.target.value }))
                        }
                        placeholder="CA"
                        maxLength={100}
                      />
                      <input
                        type="text"
                        aria-label="Postal code"
                        value={profile.postal_code}
                        onChange={(e) =>
                          setProfile((prev) => ({ ...prev, postal_code: e.target.value }))
                        }
                        placeholder="94105"
                        maxLength={32}
                      />
                    </div>
                  </label>
                </div>

                <div className="tuff-profile-footer">
                  <button
                    type="submit"
                    className="tuff-action-btn is-primary"
                    disabled={savingProfile}
                  >
                    <FileText size={14} aria-hidden="true" />
                    <span>{savingProfile ? 'Saving…' : 'Save Billing Profile'}</span>
                  </button>
                </div>
              </form>
            </section>

            {/* 3. Billing History & PDF Receipts */}
            <section className="tuff-billing-card" aria-labelledby="billing-invoices-heading">
              <div className="tuff-billing-card-head">
                <div>
                  <h3 id="billing-invoices-heading" className="tuff-billing-section-title">
                    Billing History &amp; Receipts
                  </h3>
                  <p className="tuff-billing-section-sub">
                    Download PDF tax receipts for recorded PayPal and Razorpay payments.
                  </p>
                </div>
              </div>

              {loadingPortal ? (
                <p className="tuff-empty-state">Loading billing history…</p>
              ) : invoices.length === 0 ? (
                <p className="tuff-empty-state">
                  No recorded payments yet. Receipts appear here automatically once a payment clears.
                </p>
              ) : (
                <div className="tuff-invoice-table-wrap">
                  <table className="tuff-invoice-table">
                    <thead>
                      <tr>
                        <th scope="col">Invoice</th>
                        <th scope="col">Date</th>
                        <th scope="col">Plan</th>
                        <th scope="col">Provider</th>
                        <th scope="col">Amount</th>
                        <th scope="col">Receipt</th>
                      </tr>
                    </thead>
                    <tbody>
                      {invoices.map((inv) => (
                        <tr key={inv.id}>
                          <td>
                            <code>{inv.invoice_number}</code>
                          </td>
                          <td>{formatDateLabel(inv.issued_at)}</td>
                          <td>
                            {capitalize(inv.tier)} ({capitalize(inv.billing_cycle)})
                          </td>
                          <td>{capitalize(inv.provider)}</td>
                          <td>{inv.amount_formatted}</td>
                          <td>
                            <button
                              type="button"
                              className="tuff-inline-btn"
                              disabled={downloadingInvoiceId === inv.id}
                              onClick={() => void handleDownloadInvoicePdf(inv)}
                            >
                              <Download size={13} aria-hidden="true" />
                              <span>
                                {downloadingInvoiceId === inv.id ? 'Generating…' : 'PDF'}
                              </span>
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        )}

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
          .tuff-confirm-overlay {
            position: fixed;
            inset: 0;
            z-index: 1300;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 16px;
            background-color: var(--bg-overlay);
            backdrop-filter: blur(8px);
            -webkit-backdrop-filter: blur(8px);
            font-family: "Jost", sans-serif;
          }
          .tuff-confirm-modal {
            width: 100%;
            max-width: 440px;
            border-radius: 16px;
            padding: 24px;
            background: var(--bg-surface-elevated);
            border: 1px solid var(--border-default);
            box-shadow: var(--shadow-lg);
            color: var(--text-primary);
          }
          .tuff-confirm-title {
            margin: 0 0 8px;
            font-family: "Cormorant Garamond", serif;
            font-size: 24px;
            font-weight: 600;
            color: var(--text-primary);
          }
          .tuff-confirm-desc {
            margin: 0 0 20px;
            font-size: 13.5px;
            line-height: 1.55;
            color: var(--text-secondary);
          }
          .tuff-confirm-actions {
            display: flex;
            justify-content: flex-end;
            gap: 10px;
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
            margin: 0 auto 18px;
            padding-right: 28px;
            padding-left: 28px;
          }
          .tuff-pricing-title {
            font-family: "Cormorant Garamond", serif;
            font-size: clamp(26px, 4vw, 34px);
            font-weight: 600;
            margin: 0 0 6px;
            color: var(--text-primary);
          }
          .tuff-pricing-subtitle {
            font-size: 13.5px;
            line-height: 1.55;
            color: var(--text-secondary);
            margin: 0 0 14px;
          }
          .tuff-portal-tabs {
            display: inline-flex;
            align-items: center;
            gap: 4px;
            padding: 4px;
            border-radius: 9999px;
            background: var(--bg-subtle);
            border: 1px solid var(--border-subtle);
          }
          .tuff-pricing-upgrade-banner {
            display: flex;
            align-items: flex-start;
            gap: 10px;
            margin: 0 auto 16px;
            max-width: 780px;
            padding: 12px 16px;
            border-radius: 12px;
            background: var(--bg-subtle);
            border: 1px solid var(--accent);
            color: var(--text-primary);
            font-size: 13px;
            line-height: 1.5;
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
            max-width: 780px;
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
            max-width: 780px;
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
            opacity: 0.6;
            cursor: not-allowed;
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
          .tuff-billing-portal {
            display: flex;
            flex-direction: column;
            gap: 16px;
          }
          .tuff-billing-card {
            border-radius: 16px;
            padding: 18px 20px;
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
          }
          .tuff-billing-card-head {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 14px;
          }
          .tuff-billing-section-title {
            margin: 0 0 2px;
            font-size: 16px;
            font-weight: 600;
            color: var(--text-primary);
          }
          .tuff-billing-section-sub {
            margin: 0;
            font-size: 12.5px;
            color: var(--text-muted);
          }
          .tuff-status-pill {
            padding: 4px 10px;
            border-radius: 9999px;
            font-size: 11.5px;
            font-weight: 600;
            background: var(--bg-subtle);
            border: 1px solid var(--border-control);
            color: var(--text-primary);
            white-space: nowrap;
          }
          .tuff-billing-summary-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 12px;
            margin-bottom: 14px;
          }
          .tuff-summary-metric {
            padding: 10px 12px;
            border-radius: 10px;
            background: var(--bg-surface-elevated);
            border: 1px solid var(--border-subtle);
            display: flex;
            flex-direction: column;
            gap: 4px;
          }
          .tuff-summary-label {
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: var(--text-muted);
          }
          .tuff-summary-value {
            font-size: 14px;
            font-weight: 600;
            color: var(--text-primary);
          }
          .tuff-scheduled-banner {
            display: flex;
            align-items: center;
            gap: 10px;
            padding: 10px 14px;
            border-radius: 10px;
            background: var(--bg-subtle);
            border: 1px solid var(--accent);
            font-size: 12.5px;
            color: var(--text-primary);
            margin-bottom: 14px;
          }
          .tuff-billing-actions {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
          }
          .tuff-action-btn {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 8px 14px;
            border-radius: 10px;
            font-size: 12.5px;
            font-weight: 600;
            cursor: pointer;
            background: var(--bg-subtle-strong);
            color: var(--text-primary);
            border: 1px solid var(--border-default);
          }
          .tuff-action-btn:hover:not(:disabled) {
            background: var(--bg-surface-hover);
          }
          .tuff-action-btn:disabled {
            opacity: 0.6;
            cursor: not-allowed;
          }
          .tuff-action-btn.is-primary {
            background: var(--accent-gradient);
            color: var(--accent-contrast);
            border-color: transparent;
          }
          .tuff-action-btn.is-danger {
            background: var(--danger-bg);
            color: var(--danger);
            border-color: var(--danger-border);
          }
          .tuff-inline-btn {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 5px 10px;
            border-radius: 8px;
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
            background: var(--bg-surface-elevated);
            color: var(--text-primary);
            border: 1px solid var(--border-control);
          }
          .tuff-guidance-box {
            margin-top: 12px;
            padding: 10px 14px;
            border-radius: 10px;
            background: var(--bg-surface-elevated);
            border: 1px solid var(--border-control);
            font-size: 12.5px;
            color: var(--text-secondary);
            display: flex;
            flex-direction: column;
            gap: 6px;
          }
          .tuff-inline-link {
            display: inline-flex;
            align-items: center;
            gap: 4px;
            font-weight: 600;
            color: var(--accent-strong);
            text-decoration: underline;
          }
          .tuff-profile-form {
            display: flex;
            flex-direction: column;
            gap: 14px;
          }
          .tuff-profile-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 12px;
          }
          .tuff-field {
            display: flex;
            flex-direction: column;
            gap: 5px;
            font-size: 12px;
            font-weight: 600;
            color: var(--text-secondary);
          }
          .tuff-field-span2 {
            grid-column: span 2;
          }
          .tuff-field input {
            padding: 8px 10px;
            border-radius: 8px;
            border: 1px solid var(--border-control);
            background: var(--bg-surface-elevated);
            color: var(--text-primary);
            font-size: 13px;
            font-family: inherit;
          }
          .tuff-split-inputs {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px;
          }
          .tuff-profile-footer {
            display: flex;
            justify-content: flex-end;
          }
          .tuff-empty-state {
            margin: 0;
            font-size: 13px;
            color: var(--text-muted);
          }
          .tuff-invoice-table-wrap {
            overflow-x: auto;
          }
          .tuff-invoice-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 12.5px;
          }
          .tuff-invoice-table th,
          .tuff-invoice-table td {
            text-align: left;
            padding: 9px 10px;
            border-bottom: 1px solid var(--border-subtle);
            white-space: nowrap;
          }
          .tuff-invoice-table th {
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: var(--text-muted);
          }
          @media (max-width: 960px) {
            .tuff-pricing-grid {
              grid-template-columns: repeat(2, minmax(0, 1fr));
            }
            .tuff-billing-summary-grid {
              grid-template-columns: repeat(2, minmax(0, 1fr));
            }
          }
          @media (max-width: 560px) {
            .tuff-pricing-header {
              padding-left: 4px;
              padding-right: 32px;
            }
            .tuff-pricing-grid,
            .tuff-billing-summary-grid,
            .tuff-profile-grid {
              grid-template-columns: 1fr;
              gap: 12px;
            }
            .tuff-field-span2 {
              grid-column: span 1;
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

      <AccessibleDialog
        isOpen={Boolean(confirmDialog)}
        onClose={() => {
          if (!confirmBusy) setConfirmDialog(null);
        }}
        ariaLabelledBy="tuff-billing-confirm-title"
        backdropClassName="tuff-confirm-overlay"
        dialogClassName="tuff-confirm-modal"
        closeOnBackdropClick={!confirmBusy}
        closeOnEscape={!confirmBusy}
      >
        {confirmDialog && (
          <>
            <h3 id="tuff-billing-confirm-title" className="tuff-confirm-title">
              {confirmDialog.title}
            </h3>
            <p className="tuff-confirm-desc">{confirmDialog.description}</p>
            <div className="tuff-confirm-actions">
              <button
                type="button"
                className="tuff-action-btn"
                disabled={confirmBusy}
                onClick={() => setConfirmDialog(null)}
              >
                Keep as is
              </button>
              <button
                type="button"
                className={`tuff-action-btn ${
                  confirmDialog.tone === 'danger' ? 'is-danger' : 'is-primary'
                }`}
                disabled={confirmBusy}
                onClick={async () => {
                  const action = confirmDialog.onConfirm;
                  setConfirmBusy(true);
                  try {
                    await action();
                  } finally {
                    setConfirmBusy(false);
                    setConfirmDialog(null);
                  }
                }}
              >
                {confirmBusy ? 'Working…' : confirmDialog.confirmLabel}
              </button>
            </div>
          </>
        )}
      </AccessibleDialog>
    </>
  );
}
