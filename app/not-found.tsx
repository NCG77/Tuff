import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {
  title: "Page Not Found",
};

export default function NotFound() {
  return (
    <main
      id="main-content"
      tabIndex={-1}
      style={{
        minHeight: "100vh",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: "16px",
        padding: "32px",
        textAlign: "center",
        fontFamily: "Jost, sans-serif",
        background: "var(--bg-page-gradient)",
        color: "var(--text-primary)",
      }}
    >
      <h1 style={{ fontSize: "48px", fontWeight: 600, margin: 0 }}>404</h1>
      <p style={{ maxWidth: "420px", margin: 0, lineHeight: 1.6, color: "var(--text-secondary)" }}>
        We couldn&apos;t find that page.
      </p>
      <div style={{ display: "flex", gap: "12px", marginTop: "8px", flexWrap: "wrap", justifyContent: "center" }}>
        <Link
          href="/"
          style={{
            padding: "10px 20px",
            background: "var(--accent-gradient)",
            color: "var(--accent-contrast)",
            borderRadius: "6px",
            textDecoration: "none",
            fontWeight: 600,
          }}
        >
          Go home
        </Link>
        <Link
          href="/src/main_page"
          style={{
            padding: "10px 20px",
            background: "var(--bg-subtle)",
            color: "var(--text-primary)",
            border: "1px solid var(--border-default)",
            borderRadius: "6px",
            textDecoration: "none",
            fontWeight: 600,
          }}
        >
          Dashboard
        </Link>
      </div>
    </main>
  );
}
