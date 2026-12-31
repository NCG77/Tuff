"use client";

import styles from "@/app/src/(auth)/main_page/page.module.css";
import type { DashboardTab } from "@/app/lib/types";

interface TabFiltersProps {
  activeTab: DashboardTab;
  setActiveTab: (tab: DashboardTab) => void;
  allCount: number;
  costCount: number;
  securityCount: number;
}

export default function TabFilters({
  activeTab,
  setActiveTab,
  allCount,
  costCount,
  securityCount,
}: TabFiltersProps) {
  return (
    <div className={styles.tabFiltersBar}>
      <button
        type="button"
        onClick={() => setActiveTab("all")}
        className={
          activeTab === "all"
            ? `${styles.tabFilterBtn} ${styles.tabFilterBtnActive}`
            : styles.tabFilterBtn
        }
      >
        All Targets ({allCount})
      </button>
      <button
        type="button"
        onClick={() => setActiveTab("cost")}
        className={
          activeTab === "cost"
            ? `${styles.tabFilterBtn} ${styles.tabFilterBtnCost} ${styles.tabFilterBtnActive}`
            : `${styles.tabFilterBtn} ${styles.tabFilterBtnCost}`
        }
      >
        FinOps Leaks ({costCount})
      </button>
      <button
        type="button"
        onClick={() => setActiveTab("security")}
        className={
          activeTab === "security"
            ? `${styles.tabFilterBtn} ${styles.tabFilterBtnSecurity} ${styles.tabFilterBtnActive}`
            : `${styles.tabFilterBtn} ${styles.tabFilterBtnSecurity}`
        }
      >
        Security Vectors ({securityCount})
      </button>
    </div>
  );
}
