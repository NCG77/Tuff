"use client";

import type { CSSProperties } from "react";

export interface InlineErrorStateProps {
  message: string;
  onRetry: () => void;
  retrying?: boolean;
  retryLabel?: string;
  retryingLabel?: string;
  className?: string;
  buttonClassName?: string;
  style?: CSSProperties;
}

const DEFAULT_CONTAINER_STYLE: CSSProperties = {
  display: "flex",
  alignItems: "center",
  justifyContent: "space-between",
  gap: "12px",
  flexWrap: "wrap",
  padding: "12px 14px",
  borderRadius: "8px",
  background: "var(--danger-bg)",
  border: "1px solid var(--danger-border)",
  color: "var(--danger)",
  fontSize: "13px",
  lineHeight: 1.45,
};

const DEFAULT_MESSAGE_STYLE: CSSProperties = {
  margin: 0,
  flex: "1 1 200px",
  fontWeight: 500,
};

const DEFAULT_BUTTON_STYLE: CSSProperties = {
  background: "var(--bg-surface-elevated)",
  border: "1px solid var(--border-control)",
  color: "var(--text-primary)",
  padding: "6px 12px",
  minHeight: "34px",
  borderRadius: "6px",
  cursor: "pointer",
  fontSize: "12px",
  fontWeight: 600,
  letterSpacing: "0.04em",
  whiteSpace: "nowrap",
  flexShrink: 0,
};

export default function InlineErrorState({
  message,
  onRetry,
  retrying = false,
  retryLabel = "Retry",
  retryingLabel = "Retrying…",
  className,
  buttonClassName,
  style,
}: InlineErrorStateProps) {
  return (
    <div
      role="alert"
      className={className}
      style={className ? style : { ...DEFAULT_CONTAINER_STYLE, ...style }}
    >
      <p style={DEFAULT_MESSAGE_STYLE}>{message}</p>
      <button
        type="button"
        onClick={onRetry}
        disabled={retrying}
        aria-busy={retrying || undefined}
        className={buttonClassName}
        style={
          buttonClassName
            ? undefined
            : {
                ...DEFAULT_BUTTON_STYLE,
                opacity: retrying ? 0.6 : 1,
                cursor: retrying ? "not-allowed" : "pointer",
              }
        }
      >
        {retrying ? retryingLabel : retryLabel}
      </button>
    </div>
  );
}
