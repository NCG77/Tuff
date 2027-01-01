"use client";

import AccessibleTabs, { type AccessibleTabItem } from "@/app/components/AccessibleTabs";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import type { DashboardTab } from "@/app/lib/types";

type FilterTabId = "all" | "cost" | "security";

interface TabFiltersProps {
  activeTab: DashboardTab;
  setActiveTab: (tab: DashboardTab) => void;
  allCount: number;
  costCount: number;
  securityCount: number;
  idPrefix?: string;
  panelId?: string;
}

export default function TabFilters({
  activeTab,
  setActiveTab,
  allCount,
  costCount,
  securityCount,
  idPrefix,
  panelId,
}: TabFiltersProps) {
  const currentTab: FilterTabId =
    activeTab === "cost" || activeTab === "security" ? activeTab : "all";

  const tabs: AccessibleTabItem<FilterTabId>[] = [
    {
      id: "all",
      label: `All Targets (${allCount})`,
      panelId,
      tabClassName: styles.tabFilterBtn,
      activeTabClassName: styles.tabFilterBtnActive,
    },
    {
      id: "cost",
      label: `FinOps Leaks (${costCount})`,
      panelId,
      tabClassName: `${styles.tabFilterBtn} ${styles.tabFilterBtnCost}`,
      activeTabClassName: styles.tabFilterBtnActive,
    },
    {
      id: "security",
      label: `Security Vectors (${securityCount})`,
      panelId,
      tabClassName: `${styles.tabFilterBtn} ${styles.tabFilterBtnSecurity}`,
      activeTabClassName: styles.tabFilterBtnActive,
    },
  ];

  return (
    <AccessibleTabs
      tabs={tabs}
      activeTab={currentTab}
      onChange={setActiveTab}
      ariaLabel="Filter findings"
      idPrefix={idPrefix}
      tabListClassName={styles.tabFiltersBar}
    />
  );
}
