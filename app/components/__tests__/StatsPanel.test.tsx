import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type {
  AlertConfig,
  Finding,
  ScanDriftSummary,
  TriggeredAlert,
} from "@/app/lib/types";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import StatsPanel from "../StatsPanel";

type AnyElement = React.ReactElement<Record<string, unknown>>;

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    uid: "uid-ec2-1",
    id: "i-0123456789abcdef0",
    type: "Idle EC2",
    inst: "t3.medium",
    region: "us-east-1",
    cur: "$30.37/mo",
    save: "$30.37/mo",
    cpu: "1.2%",
    actionable: true,
    ...overrides,
  };
}

function makeDriftSummary(overrides: Partial<ScanDriftSummary> = {}): ScanDriftSummary {
  return {
    has_comparison: true,
    latest_scan_id: "scan-2",
    previous_scan_id: "scan-1",
    latest_timestamp: "2026-01-02T00:00:00Z",
    previous_timestamp: "2026-01-01T00:00:00Z",
    new_findings_count: 2,
    resolved_findings_count: 1,
    new_security_drift_count: 0,
    latest_monthly_waste: 500,
    previous_monthly_waste: 400,
    waste_delta: 100,
    new_findings: [],
    resolved_findings: [],
    ...overrides,
  };
}

function makeAlertConfig(overrides: Partial<AlertConfig> = {}): AlertConfig {
  return {
    id: "cfg-1",
    resourceType: "EC2",
    metric: "cpu",
    threshold: 5,
    thresholdType: "below",
    ...overrides,
  };
}

function makeTriggeredAlert(overrides: Partial<TriggeredAlert> = {}): TriggeredAlert {
  return {
    id: "trig-1",
    configId: "cfg-1",
    resourceId: "i-0123456789abcdef0",
    resourceType: "EC2",
    metric: "cpu",
    value: 1.2,
    threshold: 5,
    condition: "below",
    timestamp: "2026-01-02T00:00:00Z",
    ...overrides,
  };
}

function renderStatsPanel(
  overrides: Partial<React.ComponentProps<typeof StatsPanel>> = {},
): { cards: AnyElement[]; html: string } {
  const props: React.ComponentProps<typeof StatsPanel> = {
    findings: [],
    dismissed: new Set<string>(),
    totalSavings: 0,
    approved: new Set<string>(),
    alertConfigs: [],
    triggeredAlerts: [],
    onAlertTabClick: vi.fn(),
    driftSummary: null,
    ...overrides,
  };

  const tree = StatsPanel(props) as AnyElement;
  const html = renderToStaticMarkup(tree);
  const cards = React.Children.toArray(tree.props.children as React.ReactNode) as AnyElement[];
  return { cards, html };
}

function getCardChildren(card: AnyElement): AnyElement[] {
  return React.Children.toArray(card.props.children as React.ReactNode).filter(
    React.isValidElement,
  ) as AnyElement[];
}

function hasClass(el: AnyElement, className: string): boolean {
  const cls = el.props.className;
  if (typeof cls !== "string") return false;
  return cls.split(/\s+/).includes(className);
}

describe("StatsPanel", () => {
  describe("Open Findings subtitle semantics", () => {
    it("uses styles.positive when there are zero high-priority or critical findings", () => {
      const { cards, html } = renderStatsPanel({
        findings: [makeFinding({ uid: "f-low", severity: "low", priority: "low" })],
      });

      const openFindingsCard = cards[0];
      const [, valueEl, subtitleEl] = getCardChildren(openFindingsCard);

      expect(valueEl.props.children).toBe(1);
      expect(hasClass(subtitleEl, styles.positive)).toBe(true);
      expect(hasClass(subtitleEl, styles.warning)).toBe(false);
      expect(html).toContain("none high priority");
    });

    it("uses styles.warning when criticalCount is positive", () => {
      const { cards, html } = renderStatsPanel({
        findings: [
          makeFinding({ uid: "f-crit", severity: "critical" }),
          makeFinding({ uid: "f-high", priority: "high" }),
        ],
      });

      const openFindingsCard = cards[0];
      const [, , subtitleEl] = getCardChildren(openFindingsCard);

      expect(hasClass(subtitleEl, styles.warning)).toBe(true);
      expect(hasClass(subtitleEl, styles.positive)).toBe(false);
      expect(html).toContain("2 high priority");
    });

    it("ignores dismissed critical findings and stays styles.positive", () => {
      const { cards } = renderStatsPanel({
        findings: [makeFinding({ uid: "f-crit", severity: "critical" })],
        dismissed: new Set(["f-crit"]),
      });

      const openFindingsCard = cards[0];
      const [, valueEl, subtitleEl] = getCardChildren(openFindingsCard);

      expect(valueEl.props.children).toBe(0);
      expect(hasClass(subtitleEl, styles.positive)).toBe(true);
      expect(hasClass(subtitleEl, styles.warning)).toBe(false);
    });
  });

  describe("Total Potential Savings subtitle semantics", () => {
    it("uses styles.danger when drift shows a positive waste delta", () => {
      const { cards, html } = renderStatsPanel({
        totalSavings: 500,
        driftSummary: makeDriftSummary({ has_comparison: true, waste_delta: 120 }),
      });

      const savingsCard = cards[1];
      const [, , subtitleEl] = getCardChildren(savingsCard);

      expect(hasClass(subtitleEl, styles.danger)).toBe(true);
      expect(hasClass(subtitleEl, styles.positive)).toBe(false);
      expect(hasClass(subtitleEl, styles.statMuted)).toBe(false);
      expect(html).toContain("+$120/mo vs prev scan");
    });

    it("uses styles.positive when drift shows a negative waste delta", () => {
      const { cards, html } = renderStatsPanel({
        totalSavings: 300,
        driftSummary: makeDriftSummary({ has_comparison: true, waste_delta: -80 }),
      });

      const savingsCard = cards[1];
      const [, , subtitleEl] = getCardChildren(savingsCard);

      expect(hasClass(subtitleEl, styles.positive)).toBe(true);
      expect(hasClass(subtitleEl, styles.danger)).toBe(false);
      expect(hasClass(subtitleEl, styles.statMuted)).toBe(false);
      expect(html).toContain("-$80.00/mo vs prev scan");
    });

    it("uses styles.statMuted when wasteDelta is zero", () => {
      const { cards, html } = renderStatsPanel({
        totalSavings: 400,
        driftSummary: makeDriftSummary({ has_comparison: true, waste_delta: 0 }),
      });

      const savingsCard = cards[1];
      const [, , subtitleEl] = getCardChildren(savingsCard);

      expect(hasClass(subtitleEl, styles.statMuted)).toBe(true);
      expect(hasClass(subtitleEl, styles.positive)).toBe(false);
      expect(hasClass(subtitleEl, styles.danger)).toBe(false);
      expect(html).toContain("per month, estimated");
    });

    it("uses styles.statMuted when driftSummary is null or has_comparison is false", () => {
      const nullDrift = renderStatsPanel({
        totalSavings: 400,
        driftSummary: null,
      });
      const [, , nullSubtitleEl] = getCardChildren(nullDrift.cards[1]);
      expect(hasClass(nullSubtitleEl, styles.statMuted)).toBe(true);
      expect(nullDrift.html).toContain("per month, estimated");

      const noComparisonDrift = renderStatsPanel({
        totalSavings: 400,
        driftSummary: makeDriftSummary({ has_comparison: false, waste_delta: 150 }),
      });
      const [, , noCompSubtitleEl] = getCardChildren(noComparisonDrift.cards[1]);
      expect(hasClass(noCompSubtitleEl, styles.statMuted)).toBe(true);
      expect(noComparisonDrift.html).toContain("per month, estimated");
    });
  });

  describe("Actions Approved card", () => {
    it("always renders the fixed 'this session' subtitle with styles.statMuted", () => {
      const { cards, html } = renderStatsPanel({
        approved: new Set(["uid-1", "uid-2"]),
      });

      const approvedCard = cards[2];
      const [, valueEl, subtitleEl] = getCardChildren(approvedCard);

      expect(valueEl.props.children).toBe(2);
      expect(hasClass(subtitleEl, styles.statMuted)).toBe(true);
      expect(subtitleEl.props.children).toBe("this session");
      expect(html).not.toContain("AWS accounts");
    });
  });

  describe("Alerts card semantics", () => {
    it("uses styles.alertStatCard and styles.positive when zero alerts are triggered", () => {
      const { cards, html } = renderStatsPanel({
        alertConfigs: [makeAlertConfig()],
        triggeredAlerts: [],
      });

      const alertsCard = cards[3];
      const [, valueEl, subtitleEl] = getCardChildren(alertsCard);

      expect(alertsCard.type).toBe("button");
      expect(valueEl.props.children).toBe(1);
      expect(hasClass(alertsCard, styles.alertStatCard)).toBe(true);
      expect(hasClass(alertsCard, styles.alertStatCardTriggered)).toBe(false);
      expect(hasClass(subtitleEl, styles.positive)).toBe(true);
      expect(hasClass(subtitleEl, styles.danger)).toBe(false);
      expect(html).toContain("0 triggered");
    });

    it("uses styles.alertStatCardTriggered and styles.danger when alerts are triggered", () => {
      const { cards, html } = renderStatsPanel({
        alertConfigs: [makeAlertConfig()],
        triggeredAlerts: [makeTriggeredAlert()],
      });

      const alertsCard = cards[3];
      const [, , subtitleEl] = getCardChildren(alertsCard);

      expect(alertsCard.type).toBe("button");
      expect(hasClass(alertsCard, styles.alertStatCardTriggered)).toBe(true);
      expect(hasClass(alertsCard, styles.alertStatCard)).toBe(false);
      expect(hasClass(subtitleEl, styles.danger)).toBe(true);
      expect(hasClass(subtitleEl, styles.positive)).toBe(false);
      expect(html).toContain("1 triggered");
    });
  });
});
