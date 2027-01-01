import styles from "@/app/src/(auth)/main_page/page.module.css";
import { formatCurrency } from "@/app/lib/format";
import type {
  AlertConfig,
  Finding,
  ScanDriftSummary,
  TriggeredAlert,
} from "@/app/lib/types";

interface StatsPanelProps {
  findings: Finding[];
  dismissed: Set<string>;
  totalSavings: number;
  approved: Set<string>;
  alertConfigs: AlertConfig[];
  triggeredAlerts: TriggeredAlert[];
  onAlertTabClick: () => void;
  driftSummary?: ScanDriftSummary | null;
}

export default function StatsPanel({
  findings,
  dismissed,
  totalSavings,
  approved,
  alertConfigs,
  triggeredAlerts,
  onAlertTabClick,
  driftSummary,
}: StatsPanelProps) {
  const openFindings = findings.filter((f) => !dismissed.has(f.uid));
  const criticalCount = openFindings.filter(
    (f) => f.severity === "critical" || f.priority === "high",
  ).length;

  const hasDrift = Boolean(driftSummary?.has_comparison);
  const wasteDelta = driftSummary?.waste_delta ?? 0;
  const wasteDeltaSign = wasteDelta > 0 ? "+" : "";
  const hasTriggeredAlerts = triggeredAlerts.length > 0;

  const findingsSubtitleClass = criticalCount > 0 ? styles.warning : styles.positive;
  const savingsSubtitleClass =
    hasDrift && wasteDelta > 0
      ? styles.danger
      : hasDrift && wasteDelta < 0
        ? styles.positive
        : styles.statMuted;

  return (
    <div className={styles.statsGrid}>
      <div className={styles.card}>
        <span className={styles.statLabel}>Open Findings</span>
        <span className={styles.statValue}>{openFindings.length}</span>
        <span className={findingsSubtitleClass}>
          {criticalCount > 0 ? `${criticalCount} high priority` : "none high priority"}
          {hasDrift && driftSummary
            ? ` · +${driftSummary.new_findings_count} / -${driftSummary.resolved_findings_count} vs prev`
            : ""}
        </span>
      </div>

      <div className={styles.card}>
        <span className={styles.statLabel}>Total Potential Savings</span>
        {/* Formatted adaptively: the previous fixed "/1000 + K" rendered $450
            as "$0.5K" and $40 as "$0.0K", which read as no savings at all. */}
        <span className={styles.statValue}>{formatCurrency(totalSavings)}</span>
        <span className={savingsSubtitleClass}>
          {hasDrift && wasteDelta !== 0
            ? `${wasteDeltaSign}${formatCurrency(wasteDelta)}/mo vs prev scan`
            : "per month, estimated"}
        </span>
      </div>

      <div className={styles.card}>
        <span className={styles.statLabel}>Actions Approved</span>
        <span className={styles.statValue}>{approved.size}</span>
        <span className={styles.statMuted}>this session</span>
      </div>

      <button
        type="button"
        className={`${styles.card} ${hasTriggeredAlerts ? styles.alertStatCardTriggered : styles.alertStatCard}`}
        onClick={onAlertTabClick}
      >
        <span className={styles.statLabel}>Alerts</span>
        <span className={styles.statValue}>{alertConfigs.length}</span>
        <span className={hasTriggeredAlerts ? styles.danger : styles.positive}>
          {triggeredAlerts.length} triggered
        </span>
      </button>
    </div>
  );
}
