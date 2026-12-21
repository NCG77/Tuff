import type { NextConfig } from "next";

const rawApiUrl = (process.env.NEXT_PUBLIC_API_URL || "").trim();
if (process.env.VERCEL_ENV === "production") {
  if (!rawApiUrl || !rawApiUrl.startsWith("https://")) {
    throw new Error(
      "NEXT_PUBLIC_API_URL must be set to an https:// URL in Vercel production builds.",
    );
  }
}

let apiOrigin = "http://localhost:8000";
if (rawApiUrl) {
  try {
    apiOrigin = new URL(rawApiUrl).origin;
  } catch {
    throw new Error(
      `NEXT_PUBLIC_API_URL is not a valid URL: "${rawApiUrl}".`,
    );
  }
}

// Build-time guardrail: never allow Razorpay secrets to be exposed in client bundles.
const forbiddenClientEnvVars = [
  "NEXT_PUBLIC_RAZORPAY_KEY_SECRET",
  "NEXT_PUBLIC_RAZORPAY_WEBHOOK_SECRET",
  "NEXT_PUBLIC_RAZORPAY_SECRET",
];
for (const envName of forbiddenClientEnvVars) {
  if (process.env[envName]?.trim()) {
    throw new Error(
      `${envName} must never be set with a NEXT_PUBLIC_ prefix. Keep Razorpay secrets on the backend only.`,
    );
  }
}
const publicRazorpayKey = process.env.NEXT_PUBLIC_RAZORPAY_KEY_ID?.trim() || "";
if (publicRazorpayKey && !/^rzp_(live|test)_/.test(publicRazorpayKey)) {
  throw new Error(
    "NEXT_PUBLIC_RAZORPAY_KEY_ID must be a publishable Razorpay Key ID starting with 'rzp_live_' or 'rzp_test_'. Do not place your Key Secret here.",
  );
}
// next.config is evaluated at process start. If a parent shell left
// NODE_ENV=production while running `next dev`, the CSP must still allow
// eval or React / Firebase break in the browser.
const isNextDev = process.argv.includes("dev") || process.env.NODE_ENV !== "production";

/**
 * Content-Security-Policy.
 *
 * `unsafe-inline` for styles is required by the inline `style` attributes used
 * throughout the dashboard, and Razorpay's checkout injects its own script and
 * iframe, hence the explicit allowances below.
 */
const contentSecurityPolicy = [
  "default-src 'self'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "img-src 'self' data: blob: https:",
  "font-src 'self' data: https://fonts.gstatic.com",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  // 'unsafe-eval' is required by the Next.js / React dev runtime.
  `script-src 'self' 'unsafe-inline'${isNextDev ? " 'unsafe-eval'" : ""} https://checkout.razorpay.com https://apis.google.com https://www.gstatic.com https://*.firebaseapp.com https://challenges.cloudflare.com`,
  "frame-src 'self' https://checkout.razorpay.com https://api.razorpay.com https://*.firebaseapp.com https://accounts.google.com https://challenges.cloudflare.com",
  `connect-src 'self' ${apiOrigin} https://*.googleapis.com https://*.firebaseio.com https://securetoken.googleapis.com https://identitytoolkit.googleapis.com https://lumberjack.razorpay.com https://api.razorpay.com wss://*.firebaseio.com https://accounts.google.com https://challenges.cloudflare.com https://*.ingest.sentry.io`,
  "worker-src 'self' blob:",
  "manifest-src 'self'",
].join("; ");
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Content-Security-Policy", value: contentSecurityPolicy },
  // Nothing in Tuff needs these device APIs.
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=(self)",
  },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin-allow-popups" },
  {
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
  },
];

const nextConfig: NextConfig = {
  reactStrictMode: true,

  images: {
    formats: ["image/webp"],
    remotePatterns: [
      {
        protocol: "https",
        hostname: "**.firebasestorage.app",
      },
    ],
    deviceSizes: [640, 750, 828, 1080, 1200],
    imageSizes: [16, 32, 48, 64, 96],
    minimumCacheTTL: 60 * 60 * 24 * 365,
    // Remote SVGs are not rendered through the optimizer, so there is no reason
    // to accept them and inherit their script-execution risk.
    dangerouslyAllowSVG: false,
  },

  headers: async () => [
    {
      // Apply security headers everywhere and default to non-cacheable private
      // responses so authenticated dashboard routes cannot be stored by CDNs.
      source: "/:path*",
      headers: [
        ...securityHeaders,
        { key: "Cache-Control", value: "private, no-cache, no-store, max-age=0, must-revalidate" },
      ],
    },
    {
      // Public marketing and trust-pack routes are static and safe to cache.
      source: "/",
      headers: [
        { key: "Cache-Control", value: "public, max-age=0, s-maxage=3600, stale-while-revalidate=86400" },
      ],
    },
    {
      source: "/security",
      headers: [
        { key: "Cache-Control", value: "public, max-age=0, s-maxage=3600, stale-while-revalidate=86400" },
      ],
    },
    {
      // Next.js already sets immutable caching on its own hashed build output,
      // so only the static assets in /public need a rule here.
      source: "/:path*\\.(svg|png|jpg|jpeg|webp|ico|woff|woff2)",
      headers: [{ key: "Cache-Control", value: "public, max-age=86400, stale-while-revalidate=604800" }],
    },
  ],

  compress: true,
  poweredByHeader: false,

  experimental: {
    optimizePackageImports: ["lucide-react"],
  },

  turbopack: {},
};

export default nextConfig;
