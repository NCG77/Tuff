import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { AuthProvider } from "./context/AuthContext";
import { LiveAnnouncerProvider } from "./context/LiveAnnouncerContext";
import { ThemeProvider } from "./context/ThemeContext";
import SkipLink from "./components/SkipLink";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

const THEME_INIT_SCRIPT = `
(function() {
  try {
    var saved = localStorage.getItem('tuff-theme');
    var theme = (saved === 'light' || saved === 'dark')
      ? saved
      : (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
  } catch (e) {}
})();
`;

export const metadata: Metadata = {
  metadataBase: new URL("https://tuff-phi.vercel.app"),
  title: {
    default: "Tuff — Zero-Custody AWS Cost & Security Scanner",
    template: "%s | Tuff",
  },
  description:
    "Audit 12 AWS services via read-only cross-account IAM, generate Fix-as-a-PR Terraform diffs, and run the free local tuff-mcp server — with zero static AWS keys.",
  openGraph: {
    type: "website",
    siteName: "Tuff",
    title: "Tuff — Zero-Custody AWS Cost & Security Scanner",
    description:
      "13+ read-only checks across 12+ AWS services, Terraform PR diffs, ZDR AI insights, and a free local MCP server.",
    url: "https://tuff-phi.vercel.app",
  },
  twitter: {
    card: "summary_large_image",
    title: "Tuff — Zero-Custody AWS Cost & Security Scanner",
    description:
      "Stop paying for idle AWS infrastructure with zero-custody IAM audits, Terraform diffs, and local MCP.",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      data-scroll-behavior="smooth"
      suppressHydrationWarning
      className={`${geistSans.variable} ${geistMono.variable} h-full antialiased`}
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="min-h-full flex flex-col">
        <SkipLink />
        <ThemeProvider>
          <AuthProvider>
            <LiveAnnouncerProvider>{children}</LiveAnnouncerProvider>
          </AuthProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
