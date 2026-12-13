"use client";

interface MetricsPanelProps {
  totalSavings: number;
  zombiesCount: number;
  hasFindings: boolean;
}

export default function MetricsPanel({
  totalSavings,
  zombiesCount,
  hasFindings,
}: MetricsPanelProps) {
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(min(280px, 100%), 1fr))",
        gap: "24px",
        padding: "0 4%",
        marginTop: "40px",
        marginBottom: "40px",
      }}
    >
      <div
        style={{
          padding: 0,
          margin: 0,
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(min(180px, 100%), 1fr))",
          gap: "16px",
        }}
      >
        <div
          style={{
            padding: "20px",
            background: "var(--bg-surface)",
            border: "1px solid var(--border-subtle)",
            borderRadius: "8px",
          }}
        >
          <div
            style={{
              fontFamily: "Cormorant Garamond, serif",
              fontSize: "36px",
              color: totalSavings > 0 ? "var(--success)" : "var(--text-primary)",
            }}
          >
            ${totalSavings.toLocaleString()}/mo
          </div>
          <div style={{ fontSize: "11px", textTransform: "uppercase", color: "var(--text-muted)" }}>
            Recoverable Leakage Value
          </div>
        </div>
        <div
          style={{
            padding: "20px",
            background: "var(--bg-surface)",
            border: "1px solid var(--border-subtle)",
            borderRadius: "8px",
          }}
        >
          <div
            style={{
              fontFamily: "Cormorant Garamond, serif",
              fontSize: "36px",
              color: "var(--text-primary)",
            }}
          >
            {zombiesCount}
          </div>
          <div style={{ fontSize: "11px", textTransform: "uppercase", color: "var(--text-muted)" }}>
            Active Anomalous Vectors
          </div>
        </div>
      </div>

      {/* Cumulative Burn Optimization Chart Simulation Box */}
      <div
        style={{
          background: "var(--bg-surface)",
          border: "1px solid var(--border-subtle)",
          borderRadius: "8px",
          padding: "16px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          gap: "12px",
        }}
      >
        <div
          style={{
            fontSize: "10px",
            textTransform: "uppercase",
            letterSpacing: ".1em",
            color: "var(--text-muted)",
            fontWeight: 600,
          }}
        >
          Cost Trajectory Delta Projection
        </div>
        <div
          style={{
            display: "flex",
            alignItems: "flex-end",
            gap: "8px",
            height: "50px",
            paddingBottom: "4px",
            borderBottom: "1px solid var(--border-default)",
          }}
        >
          <div
            style={{
              background: "var(--danger-border)",
              width: "25%",
              height: hasFindings ? "90%" : "20%",
              transition: "all 0.6s",
            }}
          ></div>
          <div
            style={{
              background: "var(--border-default)",
              width: "25%",
              height: hasFindings ? "70%" : "20%",
              transition: "all 0.6s",
            }}
          ></div>
          <div
            style={{
              background: "var(--success)",
              width: "25%",
              height: hasFindings ? "35%" : "20%",
              transition: "all 0.6s",
            }}
          ></div>
          <div
            style={{
              background: "var(--success)",
              width: "25%",
              height: hasFindings ? "12%" : "20%",
              transition: "all 0.6s",
            }}
          ></div>
        </div>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            fontSize: "10px",
            color: "var(--text-muted)",
            fontFamily: "monospace",
          }}
        >
          <span>Wk 1</span>
          <span>Wk 2</span>
          <span>Wk 3</span>
          <span>Optimized</span>
        </div>
      </div>
    </div>
  );
}
