"use client";

import { useEffect, useId, useRef, useState } from "react";
import { Check, ChevronDown, Cloud, Plus } from "lucide-react";
import styles from "@/app/src/(auth)/main_page/page.module.css";
import type { AwsConnectionItem } from "@/app/lib/types";

export interface AccountSwitcherProps {
  connections: AwsConnectionItem[];
  activeConnection: AwsConnectionItem | null;
  switching?: boolean;
  onSelectConnection: (connection: AwsConnectionItem) => void;
  onAddAccount: () => void;
}

/** Extract a compact display label for an AWS connection (alias > account ID / role name). */
export function formatConnectionLabel(conn: AwsConnectionItem): string {
  const alias = conn.account_alias?.trim();
  if (alias) return alias;
  const arn = conn.role_arn?.trim() || "";
  const match = arn.match(/^arn:aws(?:-[a-z]+)*:iam::(\d{12}):role\/(.+)$/);
  if (match) {
    return `${match[1]} (${match[2]})`;
  }
  return arn || "AWS Account";
}

export default function AccountSwitcher({
  connections,
  activeConnection,
  switching = false,
  onSelectConnection,
  onAddAccount,
}: AccountSwitcherProps) {
  const [open, setOpen] = useState(false);
  const menuId = useId();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;

    const handlePointerDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
        triggerRef.current?.focus();
      }
    };

    document.addEventListener("mousedown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [open]);

  if (connections.length === 0) {
    return (
      <button
        type="button"
        onClick={onAddAccount}
        className={styles.connectAwsTopbarBtn}
      >
        <Cloud size={15} aria-hidden="true" />
        <span>Connect AWS</span>
      </button>
    );
  }

  const current =
    activeConnection ??
    connections.find((c) => c.is_default) ??
    connections[0];
  const currentLabel = formatConnectionLabel(current);
  const currentRegion = current.region || "us-east-1";

  return (
    <div ref={containerRef} className={styles.accountSwitcher}>
      <button
        ref={triggerRef}
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        disabled={switching}
        className={styles.accountSwitcherTrigger}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={`Active AWS account: ${currentLabel} (${currentRegion}). Switch account`}
        title={`${currentLabel} · ${currentRegion}`}
      >
        <Cloud size={15} className={styles.accountSwitcherIcon} aria-hidden="true" />
        <span className={styles.accountSwitcherLabel}>
          {switching ? "Switching…" : currentLabel}
        </span>
        <span className={styles.accountSwitcherRegion}>{currentRegion}</span>
        <ChevronDown
          size={14}
          className={
            open
              ? `${styles.accountSwitcherChevron} ${styles.accountSwitcherChevronOpen}`
              : styles.accountSwitcherChevron
          }
          aria-hidden="true"
        />
      </button>

      {open && (
        <div
          id={menuId}
          role="menu"
          aria-label="Saved AWS accounts"
          className={styles.accountSwitcherMenu}
        >
          <div className={styles.accountSwitcherHeader}>AWS Accounts</div>
          <div className={styles.accountSwitcherList}>
            {connections.map((conn, idx) => {
              const isActive =
                current.id !== undefined && conn.id !== undefined
                  ? current.id === conn.id
                  : current.role_arn === conn.role_arn;
              const label = formatConnectionLabel(conn);
              const region = conn.region || "us-east-1";
              return (
                <button
                  key={conn.id ?? `${conn.role_arn}-${idx}`}
                  type="button"
                  role="menuitemradio"
                  aria-checked={isActive}
                  disabled={switching}
                  onClick={() => {
                    setOpen(false);
                    if (!isActive) {
                      onSelectConnection(conn);
                    }
                  }}
                  className={
                    isActive
                      ? `${styles.accountSwitcherItem} ${styles.accountSwitcherItemActive}`
                      : styles.accountSwitcherItem
                  }
                >
                  <span className={styles.accountSwitcherItemMeta}>
                    <span className={styles.accountSwitcherItemName}>{label}</span>
                    <span className={styles.accountSwitcherItemSub}>
                      {region}
                      {conn.account_alias ? ` · ${conn.role_arn}` : ""}
                    </span>
                  </span>
                  {isActive && (
                    <span className={styles.accountSwitcherActiveMark} aria-label="Active">
                      <Check size={14} aria-hidden="true" />
                    </span>
                  )}
                </button>
              );
            })}
          </div>
          <div className={styles.accountSwitcherDivider} role="separator" />
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setOpen(false);
              onAddAccount();
            }}
            className={styles.accountSwitcherAddBtn}
          >
            <Plus size={14} aria-hidden="true" />
            <span>Add AWS Account</span>
          </button>
        </div>
      )}
    </div>
  );
}
