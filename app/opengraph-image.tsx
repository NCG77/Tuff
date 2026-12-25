import { ImageResponse } from "next/og";

export const alt =
  "Tuff — Zero-custody AWS waste & security scanner with Terraform PR diffs and local MCP";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          padding: "64px 72px",
          background: "linear-gradient(135deg, #1F1812 0%, #2C2117 55%, #47311C 100%)",
          color: "#F6F2EC",
          fontFamily: "sans-serif",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "16px" }}>
          <div
            style={{
              width: "48px",
              height: "48px",
              borderRadius: "12px",
              background: "#7C5C3D",
              border: "1px solid rgba(246, 242, 236, 0.25)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              fontSize: "26px",
              fontWeight: 800,
              color: "#FDFAF6",
            }}
          >
            T
          </div>
          <div style={{ fontSize: "32px", fontWeight: 700, letterSpacing: "-0.02em" }}>Tuff</div>
          <div
            style={{
              marginLeft: "auto",
              padding: "8px 18px",
              borderRadius: "999px",
              border: "1px solid rgba(246, 242, 236, 0.28)",
              background: "rgba(124, 92, 61, 0.35)",
              color: "#EDE0D1",
              fontSize: "18px",
              fontWeight: 600,
            }}
          >
            Zero-Custody AWS FinOps &amp; Security
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "20px", maxWidth: "960px" }}>
          <div
            style={{
              fontSize: "64px",
              fontWeight: 800,
              lineHeight: 1.06,
              letterSpacing: "-0.03em",
            }}
          >
            Stop paying for idle AWS infrastructure
          </div>
          <div
            style={{
              fontSize: "26px",
              lineHeight: 1.38,
              color: "#DDD2C4",
            }}
          >
            13+ read-only checks across 12+ AWS services via cross-account IAM, Fix-as-a-PR Terraform
            diffs, and a free local MCP server.
          </div>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            borderTop: "1px solid rgba(246, 242, 236, 0.2)",
            paddingTop: "24px",
            fontSize: "20px",
            color: "#C4B5A3",
          }}
        >
          <div style={{ display: "flex", gap: "24px" }}>
            <span>No static AWS keys</span>
            <span>·</span>
            <span>Deterministic No-AI mode</span>
            <span>·</span>
            <span>Free tier + local MCP</span>
          </div>
          <div style={{ color: "#EDE0D1", fontWeight: 600 }}>tuff-phi.vercel.app</div>
        </div>
      </div>
    ),
    { ...size },
  );
}
