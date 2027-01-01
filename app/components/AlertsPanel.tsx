import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import CheckboxGroup from "@/app/components/CheckboxGroup";
import FormField from "@/app/components/FormField";
import DataTable from "@/app/components/DataTable";
import InlineErrorState from "@/app/components/InlineErrorState";
import { useAuth } from "@/app/context/AuthContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import type { LoaderResult } from "@/app/lib/bootstrapLoaders";
import { formatTimestamp } from "@/app/lib/format";
import {
  ALERT_RESOURCE_TYPES,
  type AlertConfig,
  type NotificationChannel,
  type ScanSchedule,
  type TierEntitlements,
  type TriggeredAlert,
} from "@/app/lib/types";

const METRIC_LABELS: Record<string, string> = {
  cpu: "CPU utilisation (%)",
  save: "Monthly savings ($)",
  cur: "Current cost ($)",
};

const SCHEDULE_REGION_OPTIONS = [
  "us-east-1",
  "us-east-2",
  "us-west-2",
  "eu-west-1",
  "eu-central-1",
  "ap-southeast-1",
  "ap-south-1",
];

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

interface AlertsPanelProps {
  alertConfigs: AlertConfig[];
  triggeredAlerts: TriggeredAlert[];
  onAddAlert: (alert: Omit<AlertConfig, "id">) => void;
  onRemoveAlert: (alertId: string) => void;
  entitlements?: TierEntitlements | null;
  onUpgradeClick?: () => void;
}

function maskWebhookUrl(url: string): string {
  if (!url) return "Configured (hidden)";
  if (url.includes("@")) {
    const [local, domain] = url.split("@");
    return `${local.slice(0, 2)}***@${domain}`;
  }
  if (url.length <= 44) return url;
  return `${url.slice(0, 28)}…${url.slice(-10)}`;
}

export async function fetchNotificationChannels(
  token: string,
  signal?: AbortSignal,
): Promise<LoaderResult<NotificationChannel[]>> {
  try {
    const res = await fetch(api.endpoints.notifications, {
      signal,
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
    });
    if (signal?.aborted) return { ok: false, aborted: true };
    if (!res.ok) {
      const error = await extractErrorMessage(res, "Could not load notification channels.");
      if (signal?.aborted) return { ok: false, aborted: true };
      return { ok: false, aborted: false, error };
    }
    const data = await res.json();
    if (signal?.aborted) return { ok: false, aborted: true };
    const list = Array.isArray(data?.channels)
      ? data.channels
      : Array.isArray(data)
        ? data
        : [];
    return { ok: true, data: list as NotificationChannel[] };
  } catch (err) {
    if (signal?.aborted) return { ok: false, aborted: true };
    return {
      ok: false,
      aborted: false,
      error:
        err instanceof SyntaxError
          ? "Could not load notification channels."
          : networkErrorMessage(),
    };
  }
}

export async function fetchScanSchedules(
  token: string,
  signal?: AbortSignal,
): Promise<LoaderResult<ScanSchedule[]>> {
  try {
    const res = await fetch(api.endpoints.schedules, {
      signal,
      headers: { Authorization: `Bearer ${token}` },
    });
    if (signal?.aborted) return { ok: false, aborted: true };
    if (!res.ok) {
      const error = await extractErrorMessage(res, "Could not load scheduled scans.");
      if (signal?.aborted) return { ok: false, aborted: true };
      return { ok: false, aborted: false, error };
    }
    const data = await res.json();
    if (signal?.aborted) return { ok: false, aborted: true };
    const list = Array.isArray(data?.schedules)
      ? data.schedules
      : Array.isArray(data)
        ? data
        : [];
    return { ok: true, data: list as ScanSchedule[] };
  } catch (err) {
    if (signal?.aborted) return { ok: false, aborted: true };
    return {
      ok: false,
      aborted: false,
      error:
        err instanceof SyntaxError ? "Could not load scheduled scans." : networkErrorMessage(),
    };
  }
}

export default function AlertsPanel({
  alertConfigs,
  triggeredAlerts,
  onAddAlert,
  onRemoveAlert,
  entitlements,
  onUpgradeClick,
}: AlertsPanelProps) {
  const { user } = useAuth();
  const digestErrorId = useId();
  const scheduleErrorId = useId();
  const alertFormErrorId = useId();
  const [showAlertForm, setShowAlertForm] = useState(false);

  // Entitlement gates (default open only while profile entitlements haven't loaded yet)
  const alertsLocked = entitlements?.alerts === false;
  const notificationsLocked = entitlements?.notifications === false;
  const schedulesLocked = entitlements?.scheduled_scans === false;

  // Slack / Discord / Email Drift & Weekly Digest state
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [channelType, setChannelType] = useState<"slack" | "discord" | "email">("slack");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [channelsLoadedFor, setChannelsLoadedFor] = useState<string | null>(null);
  const [channelsLoadError, setChannelsLoadError] = useState<string | null>(null);
  const [retryingChannels, setRetryingChannels] = useState(false);
  const [savingChannel, setSavingChannel] = useState(false);
  const [sendingDigest, setSendingDigest] = useState(false);
  const [digestError, setDigestError] = useState<string | null>(null);
  const [digestNotice, setDigestNotice] = useState<string | null>(null);

  // Self-serve scheduled scans state
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);
  const [schedulesLoadedFor, setSchedulesLoadedFor] = useState<string | null>(null);
  const [schedulesLoadError, setSchedulesLoadError] = useState<string | null>(null);
  const [retryingSchedules, setRetryingSchedules] = useState(false);
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [scheduleCadence, setScheduleCadence] = useState<"daily" | "weekly">("daily");
  const [scheduleRegions, setScheduleRegions] = useState<string[]>(["us-east-1"]);
  const [scheduleUseAi, setScheduleUseAi] = useState(false);
  const [scheduleSendDigest, setScheduleSendDigest] = useState(true);
  const [scheduleError, setScheduleError] = useState<string | null>(null);
  const [scheduleNotice, setScheduleNotice] = useState<string | null>(null);

  const channelsAbortRef = useRef<AbortController | null>(null);
  const schedulesAbortRef = useRef<AbortController | null>(null);

  const loadingChannels = Boolean(user && !notificationsLocked && channelsLoadedFor !== user.uid);
  const loadingSchedules = Boolean(user && !schedulesLocked && schedulesLoadedFor !== user.uid);

  const orderedAlerts = useMemo(
    () =>
      [...triggeredAlerts].sort(
        (a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime(),
      ),
    [triggeredAlerts],
  );

  const [newAlert, setNewAlert] = useState({
    resourceType: "EC2",
    metric: "cpu",
    threshold: 10,
    thresholdType: "below",
  });
  const [formError, setFormError] = useState<string | null>(null);

  const loadChannels = useCallback(async () => {
    if (!user || notificationsLocked) return;
    channelsAbortRef.current?.abort();
    const controller = new AbortController();
    channelsAbortRef.current = controller;
    const uid = user.uid;

    try {
      const token = await user.getIdToken();
      if (controller.signal.aborted) return;
      const result = await fetchNotificationChannels(token, controller.signal);
      if (controller.signal.aborted || (!result.ok && result.aborted)) return;
      if (result.ok) {
        setChannels(result.data);
        setChannelsLoadError(null);
      } else {
        setChannelsLoadError(result.error);
      }
    } catch {
      if (!controller.signal.aborted) {
        setChannelsLoadError(networkErrorMessage());
      }
    } finally {
      if (channelsAbortRef.current === controller) {
        channelsAbortRef.current = null;
      }
      if (!controller.signal.aborted) {
        setChannelsLoadedFor(uid);
        setRetryingChannels(false);
      }
    }
  }, [user, notificationsLocked]);

  const handleRetryChannels = useCallback(() => {
    setRetryingChannels(true);
    void loadChannels();
  }, [loadChannels]);

  const loadSchedules = useCallback(async () => {
    if (!user || schedulesLocked) return;
    schedulesAbortRef.current?.abort();
    const controller = new AbortController();
    schedulesAbortRef.current = controller;
    const uid = user.uid;

    try {
      const token = await user.getIdToken();
      if (controller.signal.aborted) return;
      const result = await fetchScanSchedules(token, controller.signal);
      if (controller.signal.aborted || (!result.ok && result.aborted)) return;
      if (result.ok) {
        setSchedules(result.data);
        setSchedulesLoadError(null);
      } else {
        setSchedulesLoadError(result.error);
      }
    } catch {
      if (!controller.signal.aborted) {
        setSchedulesLoadError(networkErrorMessage());
      }
    } finally {
      if (schedulesAbortRef.current === controller) {
        schedulesAbortRef.current = null;
      }
      if (!controller.signal.aborted) {
        setSchedulesLoadedFor(uid);
        setRetryingSchedules(false);
      }
    }
  }, [user, schedulesLocked]);

  const handleRetrySchedules = useCallback(() => {
    setRetryingSchedules(true);
    void loadSchedules();
  }, [loadSchedules]);

  useEffect(() => {
    if (!user || notificationsLocked) return;
    let cancelled = false;
    void Promise.resolve().then(() => {
      if (!cancelled) void loadChannels();
    });
    return () => {
      cancelled = true;
      channelsAbortRef.current?.abort();
    };
  }, [user, notificationsLocked, loadChannels]);

  useEffect(() => {
    if (!user || schedulesLocked) return;
    let cancelled = false;
    void Promise.resolve().then(() => {
      if (!cancelled) void loadSchedules();
    });
    return () => {
      cancelled = true;
      schedulesAbortRef.current?.abort();
    };
  }, [user, schedulesLocked, loadSchedules]);

  const handleAddChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;

    const trimmed = webhookUrl.trim();
    if (channelType === "email") {
      if (!EMAIL_PATTERN.test(trimmed)) {
        setDigestError("Enter a valid email address.");
        return;
      }
    } else if (!trimmed.startsWith("https://")) {
      setDigestError("Webhook URL must start with https://");
      return;
    }

    setSavingChannel(true);
    setDigestError(null);
    setDigestNotice(null);

    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.notifications, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          channel_type: channelType,
          webhook_url: trimmed,
          enabled: true,
        }),
      });
      if (!res.ok) {
        setDigestError(
          await extractErrorMessage(res, "Could not add notification channel."),
        );
        return;
      }
      const data = await res.json();
      const created: NotificationChannel = data.channel || data;
      setChannels((prev) => [created, ...prev]);
      setWebhookUrl("");
      setDigestNotice(`${channelType.toUpperCase()} channel connected.`);
    } catch {
      setDigestError(networkErrorMessage());
    } finally {
      setSavingChannel(false);
    }
  };

  const handleDeleteChannel = async (channelId: string | number) => {
    if (!user) return;
    const prevChannels = channels;
    setChannels((prev) => prev.filter((c) => c.id !== channelId));
    setDigestError(null);
    setDigestNotice(null);

    try {
      const token = await user.getIdToken();
      const res = await fetch(`${api.endpoints.notifications}/${channelId}`, {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${token}`,
        },
      });
      if (!res.ok) {
        setChannels(prevChannels);
        setDigestError(
          await extractErrorMessage(res, "Could not remove notification channel."),
        );
      }
    } catch {
      setChannels(prevChannels);
      setDigestError(networkErrorMessage());
    }
  };

  const handleSendDigestNow = async () => {
    if (!user) return;
    setSendingDigest(true);
    setDigestError(null);
    setDigestNotice(null);

    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.notificationsDigest, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
      });
      if (!res.ok) {
        setDigestError(
          await extractErrorMessage(res, "Could not send drift & savings digest."),
        );
        return;
      }
      const data = await res.json();
      setDigestNotice(
        data.message || "Drift & weekly savings digest dispatched to configured channels.",
      );
    } catch {
      setDigestError(networkErrorMessage());
    } finally {
      setSendingDigest(false);
    }
  };

  const toggleScheduleRegion = (region: string) => {
    setScheduleRegions((prev) => {
      if (prev.includes(region)) {
        return prev.length === 1 ? prev : prev.filter((r) => r !== region);
      }
      return [...prev, region];
    });
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || schedulesLocked) return;
    if (scheduleRegions.length === 0) {
      setScheduleError("Select at least one AWS region.");
      return;
    }

    setSavingSchedule(true);
    setScheduleError(null);
    setScheduleNotice(null);

    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.schedules, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          cadence: scheduleCadence,
          regions: scheduleRegions,
          use_ai: scheduleUseAi,
          send_digest: scheduleSendDigest,
          enabled: true,
        }),
      });
      if (!res.ok) {
        setScheduleError(await extractErrorMessage(res, "Could not create scan schedule."));
        return;
      }
      const data = await res.json();
      const created: ScanSchedule = data.schedule || data;
      setSchedules((prev) => [created, ...prev]);
      setScheduleNotice(`Scheduled ${scheduleCadence} scan saved.`);
    } catch {
      setScheduleError(networkErrorMessage());
    } finally {
      setSavingSchedule(false);
    }
  };

  const handleDeleteSchedule = async (scheduleId: string | number) => {
    if (!user) return;
    const prev = schedules;
    setSchedules((curr) => curr.filter((s) => s.id !== scheduleId));
    setScheduleError(null);
    setScheduleNotice(null);

    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.scheduleById(scheduleId), {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        setSchedules(prev);
        setScheduleError(await extractErrorMessage(res, "Could not delete scan schedule."));
      }
    } catch {
      setSchedules(prev);
      setScheduleError(networkErrorMessage());
    }
  };

  const handleCreateAlert = () => {
    if (!Number.isFinite(newAlert.threshold)) {
      setFormError("Enter a numeric threshold value.");
      return;
    }
    const duplicate = alertConfigs.some(
      (config) =>
        config.resourceType === newAlert.resourceType &&
        config.metric === newAlert.metric &&
        config.thresholdType === newAlert.thresholdType &&
        config.threshold === newAlert.threshold,
    );
    if (duplicate) {
      setFormError("You already have an identical alert.");
      return;
    }

    setFormError(null);
    onAddAlert(newAlert as Omit<AlertConfig, "id">);
    setNewAlert({
      resourceType: "EC2",
      metric: "cpu",
      threshold: 10,
      thresholdType: "below",
    });
    setShowAlertForm(false);
  };

  return (
    <>
      <div className={`${styles.largeCard} ${styles.digestCard}`}>
        <div className={styles.cardHeader}>
          <div>
            <h2>Slack, Discord &amp; Email Drift Digest</h2>
            <p className={styles.digestSubtitle}>
              Deliver weekly FinOps savings summaries and security drift alerts to Slack,
              Discord webhooks, or email addresses.
            </p>
          </div>
          <button
            type="button"
            onClick={handleSendDigestNow}
            disabled={notificationsLocked || sendingDigest || channels.length === 0}
            className={styles.sendDigestBtn}
          >
            {sendingDigest ? "Sending…" : "Send Digest Now"}
          </button>
        </div>

        {notificationsLocked ? (
          <div className={`${styles.insightBox} ${styles.insightBoxAccent}`}>
            <div className={styles.insightLabel}>Paid Plan Feature</div>
            <p className={styles.insightText}>
              Slack, Discord, and Email drift digests are available starting on Indie plans.
            </p>
            {onUpgradeClick && (
              <button
                type="button"
                onClick={onUpgradeClick}
                className={styles.upgradeInlineBtn}
              >
                Upgrade plan
              </button>
            )}
          </div>
        ) : (
          <>
            {digestError && (
              <p id={digestErrorId} role="alert" className={styles.awsError}>
                {digestError}
              </p>
            )}
            {digestNotice && (
              <p role="status" className={styles.awsSuccess}>
                ✓ {digestNotice}
              </p>
            )}

            <form onSubmit={handleAddChannel} className={styles.digestForm}>
              <FormField label="Channel" className={styles.formGroup}>
                {(fieldProps) => (
                  <select
                    {...fieldProps}
                    value={channelType}
                    onChange={(e) => {
                      setChannelType(e.target.value as "slack" | "discord" | "email");
                      setWebhookUrl("");
                      setDigestError(null);
                    }}
                    className={styles.formInput}
                  >
                    <option value="slack">Slack Webhook</option>
                    <option value="discord">Discord Webhook</option>
                    <option value="email">Email Digest</option>
                  </select>
                )}
              </FormField>

              <FormField
                label={channelType === "email" ? "Email Address" : "Webhook URL"}
                className={styles.formGroup}
                invalid={Boolean(digestError)}
                externalErrorId={digestError ? digestErrorId : undefined}
              >
                {(fieldProps) => (
                  <input
                    {...fieldProps}
                    type={channelType === "email" ? "email" : "url"}
                    autoComplete={channelType === "email" ? "email" : "url"}
                    placeholder={
                      channelType === "email"
                        ? "finops@company.com"
                        : channelType === "discord"
                          ? "https://discord.com/api/webhooks/..."
                          : "https://hooks.slack.com/services/..."
                    }
                    value={webhookUrl}
                    onChange={(e) => setWebhookUrl(e.target.value)}
                    required
                    className={styles.formInput}
                  />
                )}
              </FormField>

              <button
                type="submit"
                disabled={savingChannel}
                className={styles.addAlertBtn}
              >
                {savingChannel ? "Adding…" : "+ Add Channel"}
              </button>
            </form>

            <div className={styles.channelList}>
              {channelsLoadError ? (
                <InlineErrorState
                  message={channelsLoadError}
                  onRetry={handleRetryChannels}
                  retrying={retryingChannels}
                  buttonClassName={styles.secondaryActionBtn}
                />
              ) : loadingChannels ? (
                <div className={styles.emptyState}>Loading notification channels…</div>
              ) : channels.length === 0 ? (
                <div className={styles.emptyState}>
                  No Slack, Discord, or email channels configured yet.
                </div>
              ) : (
                channels.map((ch) => {
                  const preview = ch.webhook_url_preview ?? maskWebhookUrl(ch.webhook_url ?? "");
                  return (
                    <div key={ch.id} className={styles.channelRow}>
                      <div className={styles.channelInfo}>
                        <span className={styles.channelBadge}>
                          {String(ch.channel_type).toUpperCase()}
                        </span>
                        <span className={styles.channelUrl}>{preview}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleDeleteChannel(ch.id)}
                        className={styles.removeAlertBtn}
                        aria-label={`Remove ${ch.channel_type} channel`}
                      >
                        Remove
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          </>
        )}
      </div>

      <div className={`${styles.largeCard} ${styles.digestCard}`}>
        <div className={styles.cardHeader}>
          <div>
            <h2>Self-Serve Scheduled Scans</h2>
            <p className={styles.digestSubtitle}>
              Run automated daily or weekly scans across selected AWS regions and optionally
              dispatch drift digests.
            </p>
          </div>
          {schedulesLocked && <span className={styles.badge}>Indie+</span>}
        </div>

        {schedulesLocked ? (
          <div className={`${styles.insightBox} ${styles.insightBoxAccent}`}>
            <div className={styles.insightLabel}>Scheduled Automation Locked</div>
            <p className={styles.insightText}>
              Self-serve daily and weekly cloud scans require an Indie, Startup, or Agency plan.
            </p>
            {onUpgradeClick && (
              <button
                type="button"
                onClick={onUpgradeClick}
                className={styles.upgradeInlineBtn}
              >
                Upgrade plan
              </button>
            )}
          </div>
        ) : (
          <>
            {scheduleError && (
              <p id={scheduleErrorId} role="alert" className={styles.awsError}>
                {scheduleError}
              </p>
            )}
            {scheduleNotice && (
              <p role="status" className={styles.awsSuccess}>
                ✓ {scheduleNotice}
              </p>
            )}

            <form onSubmit={handleCreateSchedule} className={styles.awsForm}>
              <div className={styles.awsInlineFields}>
                <div className={styles.formGroup}>
                  <label htmlFor="schedule-cadence">Cadence</label>
                  <select
                    id="schedule-cadence"
                    value={scheduleCadence}
                    onChange={(e) => setScheduleCadence(e.target.value as "daily" | "weekly")}
                    className={styles.formInput}
                  >
                    <option value="daily">Daily</option>
                    <option value="weekly">Weekly</option>
                  </select>
                </div>

                <div className={styles.formGroup}>
                  <label className={styles.checkboxRow} style={{ marginTop: "1.6rem" }}>
                    <input
                      type="checkbox"
                      checked={scheduleSendDigest}
                      onChange={(e) => setScheduleSendDigest(e.target.checked)}
                      className={styles.checkboxInput}
                    />
                    <span>Send digest after scan</span>
                  </label>
                </div>
              </div>

              <CheckboxGroup
                legend="Regions"
                className={styles.formGroup}
                legendClassName={styles.awsLabel}
                legendStyle={{ marginBottom: "8px" }}
                optionsStyle={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}
                invalid={Boolean(scheduleError && scheduleRegions.length === 0)}
                externalErrorId={scheduleError ? scheduleErrorId : undefined}
              >
                {SCHEDULE_REGION_OPTIONS.map((r) => {
                  const checked = scheduleRegions.includes(r);
                  return (
                    <label
                      key={r}
                      className={styles.checkboxRow}
                      style={{ margin: 0, paddingRight: "0.5rem" }}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleScheduleRegion(r)}
                        className={styles.checkboxInput}
                      />
                      <span>{r}</span>
                    </label>
                  );
                })}
              </CheckboxGroup>

              <label className={styles.checkboxRow}>
                <input
                  type="checkbox"
                  checked={scheduleUseAi}
                  onChange={(e) => setScheduleUseAi(e.target.checked)}
                  className={styles.checkboxInput}
                />
                <span>Include AI explanations (uses monthly AI quota)</span>
              </label>

              <button
                type="submit"
                disabled={savingSchedule}
                className={styles.addAlertBtn}
                style={{ alignSelf: "flex-start" }}
              >
                {savingSchedule ? "Saving…" : "+ Save Schedule"}
              </button>
            </form>

            <div className={styles.channelList} style={{ marginTop: "1rem" }}>
              {schedulesLoadError ? (
                <InlineErrorState
                  message={schedulesLoadError}
                  onRetry={handleRetrySchedules}
                  retrying={retryingSchedules}
                  buttonClassName={styles.secondaryActionBtn}
                />
              ) : loadingSchedules ? (
                <div className={styles.emptyState}>Loading scheduled scans…</div>
              ) : schedules.length === 0 ? (
                <div className={styles.emptyState}>No scheduled scans configured yet.</div>
              ) : (
                schedules.map((s) => (
                  <div key={s.id} className={styles.channelRow}>
                    <div className={styles.channelInfo} style={{ flexWrap: "wrap" }}>
                      <span className={styles.channelBadge}>
                        {String(s.cadence).toUpperCase()}
                      </span>
                      <span className={styles.channelUrl}>
                        {(s.regions ?? []).join(", ") || "us-east-1"}
                        {s.send_digest ? " · digest on" : " · digest off"}
                        {s.last_status ? ` · last: ${s.last_status}` : ""}
                        {s.last_run_at ? ` (${formatTimestamp(s.last_run_at)})` : ""}
                      </span>
                      {s.last_error && (
                        <span className={styles.awsError} style={{ width: "100%", margin: "0.2rem 0 0" }}>
                          Last error: {s.last_error}
                        </span>
                      )}
                    </div>
                    <button
                      type="button"
                      onClick={() => handleDeleteSchedule(s.id)}
                      className={styles.removeAlertBtn}
                      aria-label={`Delete ${s.cadence} schedule`}
                    >
                      Delete
                    </button>
                  </div>
                ))
              )}
            </div>
          </>
        )}
      </div>

      <div className={`${styles.largeCard} ${styles.alertConfigCard}`}>
        <div className={styles.cardHeader}>
          <h2>Configure Alerts</h2>
          {!alertsLocked && (
            <button
              type="button"
              className={styles.addAlertBtn}
              onClick={() => setShowAlertForm(!showAlertForm)}
            >
              {showAlertForm ? "✕ Close" : "+ Add Alert"}
            </button>
          )}
        </div>

        {alertsLocked ? (
          <div className={styles.insightBox} style={{ marginTop: "0.75rem" }}>
            <strong>Indie+ Feature:</strong> Custom threshold alerts automatically evaluate your
            findings and route breaches to Slack, Discord, or Email.
            {onUpgradeClick && (
              <div style={{ marginTop: "0.65rem" }}>
                <button
                  type="button"
                  className={styles.createAlertBtn}
                  onClick={onUpgradeClick}
                >
                  Upgrade plan
                </button>
              </div>
            )}
          </div>
        ) : (
          <>
            {showAlertForm && (
          <div className={styles.alertForm}>
            <FormField
              label="Resource Type"
              className={styles.formGroup}
              invalid={Boolean(formError)}
              externalErrorId={formError ? alertFormErrorId : undefined}
            >
              {(fieldProps) => (
                <select
                  {...fieldProps}
                  value={newAlert.resourceType}
                  onChange={(e) =>
                    setNewAlert({
                      ...newAlert,
                      resourceType: e.target.value,
                    })
                  }
                  className={styles.formInput}
                >
                  {ALERT_RESOURCE_TYPES.map((rt) => (
                    <option key={rt.value} value={rt.value}>
                      {rt.label}
                    </option>
                  ))}
                </select>
              )}
            </FormField>

            <FormField
              label="Metric"
              className={styles.formGroup}
              invalid={Boolean(formError)}
              externalErrorId={formError ? alertFormErrorId : undefined}
            >
              {(fieldProps) => (
                <select
                  {...fieldProps}
                  value={newAlert.metric}
                  onChange={(e) =>
                    setNewAlert({ ...newAlert, metric: e.target.value })
                  }
                  className={styles.formInput}
                >
                  <option value="cpu">CPU Utilization (%)</option>
                  <option value="save">Monthly Savings ($)</option>
                  <option value="cur">Current Cost ($)</option>
                </select>
              )}
            </FormField>

            <FormField
              label="Condition"
              className={styles.formGroup}
              invalid={Boolean(formError)}
              externalErrorId={formError ? alertFormErrorId : undefined}
            >
              {(fieldProps) => (
                <select
                  {...fieldProps}
                  value={newAlert.thresholdType}
                  onChange={(e) =>
                    setNewAlert({
                      ...newAlert,
                      thresholdType: e.target.value,
                    })
                  }
                  className={styles.formInput}
                >
                  <option value="below">Below</option>
                  <option value="above">Above</option>
                </select>
              )}
            </FormField>

            <FormField
              label="Threshold Value"
              className={styles.formGroup}
              invalid={Boolean(formError)}
              externalErrorId={formError ? alertFormErrorId : undefined}
            >
              {(fieldProps) => (
                <input
                  {...fieldProps}
                  type="number"
                  value={newAlert.threshold}
                  onChange={(e) =>
                    setNewAlert({
                      ...newAlert,
                      threshold: parseFloat(e.target.value) || 0,
                    })
                  }
                  className={styles.formInput}
                  placeholder="Enter threshold value"
                />
              )}
            </FormField>

            {formError && (
              <p id={alertFormErrorId} role="alert" className={styles.formErrorText}>
                {formError}
              </p>
            )}

            <button
              type="button"
              className={styles.createAlertBtn}
              onClick={handleCreateAlert}
            >
              Create Alert
            </button>
          </div>
        )}
          </>
        )}

        <div className={styles.alertConfigList}>
          <DataTable
            caption="Configured alerts"
            rows={alertConfigs}
            getRowKey={(config) => config.id}
            emptyState={
              <div className={styles.emptyState}>
                No alerts configured yet. Create one to get started.
              </div>
            }
            classNames={{
              region: styles.tableRegion,
              table: `${styles.dataTable} ${styles.alertConfigTable}`,
              thead: styles.tableHead,
              th: styles.configCol,
              row: styles.alertConfigRow,
              cell: styles.configCell,
            }}
            columns={[
              {
                id: "resource-type",
                header: "Resource Type",
                isRowHeader: true,
                renderCell: (config) => config.resourceType,
              },
              {
                id: "metric",
                header: "Metric",
                renderCell: (config) => METRIC_LABELS[config.metric] ?? config.metric,
              },
              {
                id: "condition",
                header: "Condition",
                renderCell: (config) => config.thresholdType,
              },
              {
                id: "threshold",
                header: "Threshold",
                renderCell: (config) => config.threshold,
              },
              {
                id: "action",
                header: "Action",
                align: "right",
                renderCell: (config) => (
                  <button
                    type="button"
                    className={styles.removeAlertBtn}
                    onClick={() => onRemoveAlert(config.id)}
                    aria-label={`Remove ${config.resourceType} ${config.metric} alert`}
                  >
                    Remove
                  </button>
                ),
              },
            ]}
          />
        </div>
      </div>

      <div className={`${styles.largeCard} ${styles.alertHistoryCard}`}>
        <div className={styles.cardHeader}>
          <h2>Triggered Alerts ({triggeredAlerts.length})</h2>
          {triggeredAlerts.length > 0 && (
            <span className={styles.headerMetaText}>newest first</span>
          )}
        </div>

        <DataTable
          caption="Triggered alerts"
          rows={orderedAlerts}
          getRowKey={(alert) => `${alert.configId}-${alert.resourceId}-${alert.timestamp}`}
          stickyHeader
          emptyState={
            <div className={styles.emptyState}>
              No alerts triggered. All resources within configured thresholds.
            </div>
          }
          classNames={{
            region: `${styles.tableRegion} ${styles.alertHistoryContainer}`,
            table: `${styles.dataTable} ${styles.alertHistoryTable}`,
            thead: styles.tableHead,
            th: styles.historyCol,
            row: styles.alertHistoryRow,
            cell: styles.historyCell,
          }}
          columns={[
            {
              id: "timestamp",
              header: "Timestamp",
              renderCell: (alert) => formatTimestamp(alert.timestamp),
            },
            {
              id: "resource-id",
              header: "Resource ID",
              isRowHeader: true,
              renderCell: (alert) => alert.resourceId,
            },
            {
              id: "type",
              header: "Type",
              renderCell: (alert) => alert.resourceType,
            },
            {
              id: "metric",
              header: "Metric",
              renderCell: (alert) => METRIC_LABELS[alert.metric] ?? alert.metric,
            },
            {
              id: "value",
              header: "Value",
              renderCell: (alert) =>
                Number.isFinite(alert.value) ? Number(alert.value).toFixed(2) : "—",
            },
            {
              id: "threshold",
              header: "Threshold",
              renderCell: (alert) => alert.threshold,
            },
            {
              id: "condition",
              header: "Condition",
              renderCell: (alert) => (
                <span className={styles[`alertCondition${alert.condition}`]}>
                  {alert.condition}
                </span>
              ),
            },
          ]}
        />
      </div>
    </>
  );
}
