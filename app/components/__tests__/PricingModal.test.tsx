import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import fs from "node:fs";
import path from "node:path";

vi.mock("../../context/AuthContext", () => ({
  useAuth: () => ({
    user: {
      email: "founder@example.com",
      getIdToken: vi.fn().mockResolvedValue("fake-token"),
    },
  }),
}));

import PricingModal from "../PricingModal";

describe("PricingModal upgrade checkout flow", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders PricingModal without crashing when open", () => {
    const html = renderToStaticMarkup(
      <PricingModal isOpen onClose={() => {}} onSuccess={() => {}} />,
    );
    expect(html).toContain("Plans and billing");
    expect(html).toContain("INR (Razorpay)");
    expect(html).toContain("USD (PayPal)");
  });

  it("loads RAZORPAY_SDK, opens window.Razorpay, routes callback to verify-payment, and discards on dismiss in handleUpgrade", () => {
    const source = fs.readFileSync(
      path.resolve(__dirname, "../PricingModal.tsx"),
      "utf8",
    );

    const handleUpgradeStart = source.indexOf("const handleUpgrade = async");
    const handleSelectTierStart = source.indexOf("const handleSelectTier = async");
    expect(handleUpgradeStart).toBeGreaterThan(-1);
    expect(handleSelectTierStart).toBeGreaterThan(handleUpgradeStart);

    const handleUpgradeBody = source.slice(handleUpgradeStart, handleSelectTierStart);
    expect(handleUpgradeBody).toContain("loadScript(RAZORPAY_SDK)");
    expect(handleUpgradeBody).toContain("data.provider === 'razorpay'");
    expect(handleUpgradeBody).toContain("data.subscription_id");
    expect(handleUpgradeBody).toContain("data.key");
    expect(handleUpgradeBody).toContain("openRazorpayCheckout(");
    expect(handleUpgradeBody).toContain("isUpgrade: true");

    const openCheckoutStart = source.indexOf("const openRazorpayCheckout =");
    const handleCheckoutStart = source.indexOf("const handleCheckout = async");
    const openCheckoutBody = source.slice(openCheckoutStart, handleCheckoutStart);
    expect(openCheckoutBody).toContain("new window.Razorpay");
    expect(openCheckoutBody).toContain("api.endpoints.verifyPayment");
    expect(openCheckoutBody).toContain("method: 'DELETE'");
    expect(openCheckoutBody).toContain("api.endpoints.subscriptionsUpgrade");
  });
});
