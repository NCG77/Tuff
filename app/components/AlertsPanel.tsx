import { useEffect, useMemo, useState } from "react";
import styles from "@/app/src/main_page/page.module.css";
import { useAuth } from "@/app/context/AuthContext";
import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import { formatTimestamp } from "@/app/lib/format";
import type { AlertConfig, NotificationChannel, TriggeredAlert } from "@/app/lib/types";

const METRIC_LABELS: Record<string, string> = {
  cpu: "CPU utilisation (%)",
  save: "Monthly savings ($)",
  cur: "Current cost ($)",
};

interface AlertsPanelProps {
  alertConfigs: AlertConfig[];
  triggeredAlerts: TriggeredAlert[];
  onAddAlert: (alert: Omit<AlertConfig, "id">) => void;
  onRemoveAlert: (alertId: string) => void;
}

function maskWebhookUrl(url: string): string {
  if (url.length <= 44) return url;
  return `${url.slice(0, 28)}…${url.slice(-10)}`;
}

export default function AlertsPanel({
  alertConfigs,
  triggeredAlerts,
  onAddAlert,
  onRemoveAlert,
}: AlertsPanelProps) {
  const { user } = useAuth();
  const [showAlertForm, setShowAlertForm] = useState(false);

  // Slack / Discord Drift & Weekly Digest state
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [channelType, setChannelType] = useState<"slack" | "discord">("slack");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [loadingChannels, setLoadingChannels] = useState(false);
  const [savingChannel, setSavingChannel] = useState(false);
  const [sendingDigest, setSendingDigest] = useState(false);
  const [digestError, setDigestError] = useState<string | null>(null);
  const [digestNotice, setDigestNotice] = useState<string | null>(null);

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
    if (!user) return;
    let cancelled = false;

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
        setChannels(list);
      } catch {
        // Non-fatal on initial load; user can still add channels.
      } finally {
        if (!cancelled) setLoadingChannels(false);
      }
    };

    void loadChannels();
    return () => {
      cancelled = true;
    };
  }, [user]);

  const handleAddChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;

    const trimmed = webhookUrl.trim();
    if (!trimmed.startsWith("https://")) {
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
            <h3>Slack / Discord Drift &amp; Weekly Digest</h3>
            <p className={styles.digestSubtitle}>
              Deliver weekly FinOps savings summaries and security drift alerts directly
              to Slack or Discord webhooks.
            </p>
          </div>
          <button
            type="button"
            onClick={handleSendDigestNow}
            disabled={sendingDigest || channels.length === 0}
            className={styles.sendDigestBtn}
          >
            {sendingDigest ? "Sending…" : "Send Digest Now"}
          </button>
        </div>

        {digestError && (
          <p role="alert" className={styles.awsError}>
            {digestError}
          </p>
        )}
        {digestNotice && (
          <p role="status" className={styles.awsSuccess}>
            ✓ {digestNotice}
          </p>
        )}

        <form onSubmit={handleAddChannel} className={styles.digestForm}>
          <div className={styles.formGroup}>
            <label htmlFor="digest-channel-type">Channel</label>
            <select
              id="digest-channel-type"
              value={channelType}
              onChange={(e) => setChannelType(e.target.value as "slack" | "discord")}
              className={styles.formInput}
            >
              <option value="slack">Slack Webhook</option>
              <option value="discord">Discord Webhook</option>
            </select>
          </div>

          <div className={styles.formGroup}>
            <label htmlFor="digest-webhook-url">Webhook URL</label>
            <input
              id="digest-webhook-url"
              type="url"
              placeholder="https://hooks.slack.com/services/..."
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              required
              className={styles.formInput}
            />
          </div>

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
              No Slack or Discord webhooks configured yet.
            </div>
          ) : (
            channels.map((ch) => (
              <div key={ch.id} className={styles.channelRow}>
                <div className={styles.channelInfo}>
                  <span className={styles.channelBadge}>
                    {String(ch.channel_type).toUpperCase()}
                  </span>
                  <span className={styles.channelUrl} title={ch.webhook_url}>
                    {maskWebhookUrl(ch.webhook_url)}
                  </span>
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
            ))
          )}
        </div>
      </div>

      <div className={`${styles.largeCard} ${styles.alertConfigCard}`}>
        <div className={styles.cardHeader}>
          <h3>Configure Alerts</h3>
          <button
            type="button"
            className={styles.addAlertBtn}
            onClick={() => setShowAlertForm(!showAlertForm)}
          >
            {showAlertForm ? "✕ Close" : "+ Add Alert"}
          </button>
        </div>

        {showAlertForm && (
          <div className={styles.alertForm}>
            <div className={styles.formGroup}>
              <label>Resource Type</label>
              <select
                value={newAlert.resourceType}
                onChange={(e) =>
                  setNewAlert({
                    ...newAlert,
                    resourceType: e.target.value,
                  })
                }
                className={styles.formInput}
              >
                <option value="EC2">EC2 Instances</option>
                <option value="Volume">EBS Volumes</option>
                <option value="S3">S3 Buckets</option>
                <option value="RDS">RDS Databases</option>
                <option value="VPC">VPCs</option>
                <option value="NAT">NAT Gateways</option>
                <option value="Elastic IP">Elastic IPs</option>
                <option value="Snapshot">Aged Snapshots</option>
                <option value="Load Balancer">Load Balancers</option>
                <option value="Log">CloudWatch Logs</option>
              </select>
            </div>

            <div className={styles.formGroup}>
              <label>Metric</label>
              <select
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
            </div>

            <div className={styles.formGroup}>
              <label>Condition</label>
              <select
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
            </div>

            <div className={styles.formGroup}>
              <label>Threshold Value</label>
              <input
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
            </div>

            {formError && (
              <p role="alert" className={styles.formErrorText}>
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

        <div className={styles.alertConfigList}>
          {alertConfigs.length === 0 ? (
            <div className={styles.emptyState}>
              No alerts configured yet. Create one to get started.
            </div>
          ) : (
            <>
              <div className={styles.alertConfigHeader}>
                <span className={styles.configCol}>Resource Type</span>
                <span className={styles.configCol}>Metric</span>
                <span className={styles.configCol}>Condition</span>
                <span className={styles.configCol}>Threshold</span>
                <span className={styles.configCol}>Action</span>
              </div>
              {alertConfigs.map((config) => (
                <div key={config.id} className={styles.alertConfigRow}>
                  <span className={styles.configCell} data-label="Resource">
                    {config.resourceType}
                  </span>
                  <span className={styles.configCell} data-label="Metric">
                    {METRIC_LABELS[config.metric] ?? config.metric}
                  </span>
                  <span className={styles.configCell} data-label="Condition">
                    {config.thresholdType}
                  </span>
                  <span className={styles.configCell} data-label="Threshold">{config.threshold}</span>
                  <button
                    type="button"
                    className={styles.removeAlertBtn}
                    onClick={() => onRemoveAlert(config.id)}
                    aria-label={`Remove ${config.resourceType} ${config.metric} alert`}
                  >
                    Remove
                  </button>
                </div>
              ))}
            </>
          )}
        </div>
      </div>

      <div className={`${styles.largeCard} ${styles.alertHistoryCard}`}>
        <div className={styles.cardHeader}>
          <h3>Triggered Alerts ({triggeredAlerts.length})</h3>
          {triggeredAlerts.length > 0 && (
            <span className={styles.headerMetaText}>newest first</span>
          )}
        </div>

        {triggeredAlerts.length === 0 ? (
          <div className={styles.emptyState}>
            No alerts triggered. All resources within configured thresholds.
          </div>
        ) : (
          <>
            <div className={styles.alertHistoryHeader}>
              <span className={styles.historyCol}>Timestamp</span>
              <span className={styles.historyCol}>Resource ID</span>
              <span className={styles.historyCol}>Type</span>
              <span className={styles.historyCol}>Metric</span>
              <span className={styles.historyCol}>Value</span>
              <span className={styles.historyCol}>Threshold</span>
              <span className={styles.historyCol}>Condition</span>
            </div>
            <div
              className={styles.alertHistoryContainer}
              style={{ overflowY: "auto", maxHeight: "400px" }}
            >
              {orderedAlerts.map((alert) => (
                <div
                  key={`${alert.configId}-${alert.resourceId}-${alert.timestamp}`}
                  className={styles.alertHistoryRow}
                >
                  <span className={styles.historyCell} data-label="Timestamp">{formatTimestamp(alert.timestamp)}</span>
                  <span className={styles.historyCell} data-label="Resource ID">{alert.resourceId}</span>
                  <span className={styles.historyCell} data-label="Type">{alert.resourceType}</span>
                  <span className={styles.historyCell} data-label="Metric">
                    {METRIC_LABELS[alert.metric] ?? alert.metric}
                  </span>
                  <span className={styles.historyCell} data-label="Value">
                    {Number.isFinite(alert.value) ? Number(alert.value).toFixed(2) : "—"}
                  </span>
                  <span className={styles.historyCell} data-label="Threshold">{alert.threshold}</span>
                  <span
                    className={`${styles.historyCell} ${styles[`alertCondition${alert.condition}`]}`}
                    data-label="Condition"
                  >
                    {alert.condition}
                  </span>
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </>
  );
}
