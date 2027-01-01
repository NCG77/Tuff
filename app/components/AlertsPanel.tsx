import { useEffect, useId, useMemo, useState } from "react";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import CheckboxGroup from "@/app/components/CheckboxGroup";
import FormField from "@/app/components/FormField";
import DataTable from "@/app/components/DataTable";
import { useAuth } from "@/app/context/AuthContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatTimestamp } from "@/app/lib/format";
import {
  ALERT_RESOURCE_TYPES,
  type AlertConfig,
  type AwsConnectionItem,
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
  initialConnections?: AwsConnectionItem[];
  initialSchedules?: ScanSchedule[];
}

function formatConnectionOptionLabel(conn: AwsConnectionItem): string {
  const base = conn.account_alias
    ? `${conn.account_alias} (${conn.role_arn})`
    : conn.role_arn;
  return conn.is_default ? `${base} · Default` : base;
}

function formatScheduleAccountLabel(
  connectionId: number | null | undefined,
  connections: AwsConnectionItem[],
): string {
  if (connectionId != null) {
    const match = connections.find((c) => Number(c.id) === Number(connectionId));
    if (match) {
      return match.account_alias || match.role_arn;
    }
    return `Account #${connectionId}`;
  }
  return "Default AWS account";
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

export default function AlertsPanel({
  alertConfigs,
  triggeredAlerts,
  onAddAlert,
  onRemoveAlert,
  entitlements,
  onUpgradeClick,
  initialConnections,
  initialSchedules,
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
  const [savingChannel, setSavingChannel] = useState(false);
  const [sendingDigest, setSendingDigest] = useState(false);
  const [digestError, setDigestError] = useState<string | null>(null);
  const [digestNotice, setDigestNotice] = useState<string | null>(null);

  // Self-serve scheduled scans state
  const [awsConnections, setAwsConnections] = useState<AwsConnectionItem[]>(
    () => (initialConnections ?? []).filter((c) => Boolean(c.role_arn) && c.id != null),
  );
  const [connectionsLoadedFor, setConnectionsLoadedFor] = useState<string | null>(null);
  const [selectedConnectionId, setSelectedConnectionId] = useState<string>(() => {
    const configured = (initialConnections ?? []).filter((c) => Boolean(c.role_arn) && c.id != null);
    const preferred = configured.find((c) => c.is_default) ?? configured[0];
    return preferred?.id != null ? String(preferred.id) : "";
  });
  const [schedules, setSchedules] = useState<ScanSchedule[]>(() => initialSchedules ?? []);
  const [schedulesLoadedFor, setSchedulesLoadedFor] = useState<string | null>(null);
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [togglingScheduleIds, setTogglingScheduleIds] = useState<Record<string, boolean>>({});
  const [scheduleCadence, setScheduleCadence] = useState<"daily" | "weekly">("daily");
  const [scheduleRegions, setScheduleRegions] = useState<string[]>(["us-east-1"]);
  const [scheduleUseAi, setScheduleUseAi] = useState(false);
  const [scheduleSendDigest, setScheduleSendDigest] = useState(true);
  const [scheduleError, setScheduleError] = useState<string | null>(null);
  const [scheduleNotice, setScheduleNotice] = useState<string | null>(null);

  const loadingChannels = Boolean(user && !notificationsLocked && channelsLoadedFor !== user.uid);
  const loadingSchedules = Boolean(user && !schedulesLocked && schedulesLoadedFor !== user.uid);
  const loadingConnections = Boolean(user && !schedulesLocked && connectionsLoadedFor !== user.uid);
  const hasConfiguredConnections = awsConnections.length > 0;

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

  useEffect(() => {
    if (!user || notificationsLocked) return;
    let cancelled = false;
    const uid = user.uid;

    const loadChannels = async () => {
      try {
        const token = await user.getIdToken();
        if (cancelled) return;
        const res = await fetch(api.endpoints.notifications, {
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
        });
        if (!res.ok || cancelled) return;
        const data = await res.json();
        if (cancelled) return;
        const list = Array.isArray(data?.channels)
          ? data.channels
          : Array.isArray(data)
            ? data
            : [];
        setChannels(list as NotificationChannel[]);
      } catch {
        // Non-fatal on initial load; user can still add channels.
      } finally {
        if (!cancelled) setChannelsLoadedFor(uid);
      }
    };

    void loadChannels();
    return () => {
      cancelled = true;
    };
  }, [user, notificationsLocked]);

  useEffect(() => {
    if (!user || schedulesLocked) return;
    let cancelled = false;
    const uid = user.uid;

    const loadSchedules = async () => {
      try {
        const token = await user.getIdToken();
        if (cancelled) return;
        const res = await fetch(api.endpoints.schedules, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok || cancelled) return;
        const data = await res.json();
        if (cancelled) return;
        const list = Array.isArray(data?.schedules)
          ? data.schedules
          : Array.isArray(data)
            ? data
            : [];
        setSchedules(list as ScanSchedule[]);
      } catch {
        // Non-fatal on initial load.
      } finally {
        if (!cancelled) setSchedulesLoadedFor(uid);
      }
    };

    void loadSchedules();
    return () => {
      cancelled = true;
    };
  }, [user, schedulesLocked]);

  useEffect(() => {
    if (!user || schedulesLocked) return;
    let cancelled = false;
    const uid = user.uid;

    const loadConnections = async () => {
      try {
        const token = await user.getIdToken();
        if (cancelled) return;
        const res = await fetch(api.endpoints.awsOnboarding, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok || cancelled) return;
        const data = await res.json();
        if (cancelled) return;
        const rawList = Array.isArray(data?.connections) ? (data.connections as AwsConnectionItem[]) : [];
        const configured = rawList.filter((c) => Boolean(c.role_arn) && c.id != null);
        setAwsConnections(configured);
        setSelectedConnectionId((prev) => {
          if (prev && configured.some((c) => String(c.id) === prev)) {
            return prev;
          }
          const preferred = configured.find((c) => c.is_default) ?? configured[0];
          return preferred?.id != null ? String(preferred.id) : "";
        });
      } catch {
        // Non-fatal on initial load.
      } finally {
        if (!cancelled) setConnectionsLoadedFor(uid);
      }
    };

    void loadConnections();
    return () => {
      cancelled = true;
    };
  }, [user, schedulesLocked]);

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
    if (!selectedConnectionId || !hasConfiguredConnections) {
      setScheduleError("Connect an AWS IAM role before creating a scan schedule.");
      return;
    }
    const parsedConnectionId = Number(selectedConnectionId);
    if (!Number.isInteger(parsedConnectionId) || parsedConnectionId <= 0) {
      setScheduleError("Select a valid AWS account for this scan schedule.");
      return;
    }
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
          connection_id: parsedConnectionId,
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

  const handleToggleSchedule = async (schedule: ScanSchedule) => {
    if (!user) return;
    const key = String(schedule.id);
    if (togglingScheduleIds[key]) return;

    const prevEnabled = schedule.enabled !== false;
    const nextEnabled = !prevEnabled;

    setTogglingScheduleIds((prev) => ({ ...prev, [key]: true }));
    setSchedules((curr) =>
      curr.map((item) =>
        item.id === schedule.id ? { ...item, enabled: nextEnabled } : item,
      ),
    );
    setScheduleError(null);
    setScheduleNotice(null);

    try {
      const token = await user.getIdToken();
      const res = await fetch(api.endpoints.scheduleById(schedule.id), {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ enabled: nextEnabled }),
      });
      if (!res.ok) {
        setSchedules((curr) =>
          curr.map((item) =>
            item.id === schedule.id ? { ...item, enabled: prevEnabled } : item,
          ),
        );
        setScheduleError(await extractErrorMessage(res, "Could not update scan schedule."));
        return;
      }
      const data = await res.json();
      const updated: ScanSchedule = data.schedule || data;
      setSchedules((curr) =>
        curr.map((item) => (item.id === schedule.id ? { ...item, ...updated } : item)),
      );
      setScheduleNotice(nextEnabled ? "Scheduled scan resumed." : "Scheduled scan paused.");
    } catch {
      setSchedules((curr) =>
        curr.map((item) =>
          item.id === schedule.id ? { ...item, enabled: prevEnabled } : item,
        ),
      );
      setScheduleError(networkErrorMessage());
    } finally {
      setTogglingScheduleIds((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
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
              {loadingChannels ? (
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
                <FormField
                  label="AWS Account"
                  className={styles.formGroup}
                  invalid={Boolean(scheduleError && !selectedConnectionId)}
                  externalErrorId={scheduleError ? scheduleErrorId : undefined}
                >
                  {(fieldProps) => (
                    <select
                      {...fieldProps}
                      value={selectedConnectionId}
                      onChange={(e) => setSelectedConnectionId(e.target.value)}
                      disabled={loadingConnections || !hasConfiguredConnections}
                      className={styles.formInput}
                    >
                      {loadingConnections ? (
                        <option value="">Loading AWS accounts…</option>
                      ) : !hasConfiguredConnections ? (
                        <option value="">No connected AWS accounts</option>
                      ) : (
                        awsConnections.map((conn) => (
                          <option key={String(conn.id)} value={String(conn.id)}>
                            {formatConnectionOptionLabel(conn)}
                          </option>
                        ))
                      )}
                    </select>
                  )}
                </FormField>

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

              {!loadingConnections && !hasConfiguredConnections && (
                <p role="status" className={styles.awsError} style={{ margin: 0 }}>
                  Connect an AWS IAM role in the Overview tab before creating a scheduled scan.
                </p>
              )}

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
                disabled={savingSchedule || loadingConnections || !hasConfiguredConnections}
                className={styles.addAlertBtn}
                style={{ alignSelf: "flex-start" }}
              >
                {savingSchedule ? "Saving…" : "+ Save Schedule"}
              </button>
            </form>

            <div className={styles.channelList} style={{ marginTop: "1rem" }}>
              {loadingSchedules ? (
                <div className={styles.emptyState}>Loading scheduled scans…</div>
              ) : schedules.length === 0 ? (
                <div className={styles.emptyState}>No scheduled scans configured yet.</div>
              ) : (
                schedules.map((s) => {
                  const isEnabled = s.enabled !== false;
                  const isToggling = Boolean(togglingScheduleIds[String(s.id)]);
                  const accountLabel = formatScheduleAccountLabel(
                    s.connection_id,
                    awsConnections,
                  );
                  return (
                    <div key={s.id} className={styles.channelRow}>
                      <div className={styles.channelInfo} style={{ flexWrap: "wrap" }}>
                        <span className={styles.channelBadge}>
                          {String(s.cadence).toUpperCase()}
                        </span>
                        <span
                          className={
                            isEnabled ? styles.scheduleStatusActive : styles.scheduleStatusPaused
                          }
                        >
                          {isEnabled ? "Active" : "Paused"}
                        </span>
                        <span className={styles.channelUrl}>
                          {accountLabel}
                          {" · "}
                          {(s.regions ?? []).join(", ") || "us-east-1"}
                          {s.send_digest ? " · digest on" : " · digest off"}
                          {s.last_status ? ` · last: ${s.last_status}` : ""}
                          {s.last_run_at ? ` (${formatTimestamp(s.last_run_at)})` : ""}
                        </span>
                        {s.last_error && (
                          <span
                            className={styles.awsError}
                            style={{ width: "100%", margin: "0.2rem 0 0" }}
                          >
                            Last error: {s.last_error}
                          </span>
                        )}
                      </div>
                      <div className={styles.scheduleRowActions}>
                        <button
                          type="button"
                          onClick={() => handleToggleSchedule(s)}
                          disabled={isToggling}
                          className={styles.toggleScheduleBtn}
                          aria-label={
                            isEnabled
                              ? `Pause ${s.cadence} schedule for ${accountLabel}`
                              : `Resume ${s.cadence} schedule for ${accountLabel}`
                          }
                        >
                          {isToggling
                            ? isEnabled
                              ? "Pausing…"
                              : "Resuming…"
                            : isEnabled
                              ? "Pause"
                              : "Resume"}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteSchedule(s.id)}
                          className={styles.removeAlertBtn}
                          aria-label={`Delete ${s.cadence} schedule`}
                        >
                          Delete
                        </button>
                      </div>
                    </div>
                  );
                })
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
