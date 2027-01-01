import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mockUseAuth = vi.fn();

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => mockUseAuth(),
}));

vi.mock("@/app/src/(auth)/main_page/page.module.css", () => ({
  default: new Proxy(
    {},
    {
      get: (_target, prop) => String(prop),
    },
  ),
}));

import AwsConnectForm from "@/app/components/AwsConnectForm";

describe("AwsConnectForm loading state and tabbed workflows", () => {
  beforeEach(() => {
    mockUseAuth.mockReset();
  });

  it("initializes in loading state for an authenticated user without flashing unavailable or reload text", () => {
    mockUseAuth.mockReturnValue({
      user: {
        uid: "auth-user-1",
        email: "user@example.com",
        getIdToken: vi.fn().mockResolvedValue("mock-token"),
      },
      loading: false,
    });

    const html = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: () => {},
        awsAccountsCount: 0,
      }),
    );

    expect(html).toContain('value="Loading ExternalId…"');
    expect(html).toContain('aria-busy="true"');
    expect(html).toContain("Loading onboarding stack…");
    expect(html).not.toContain("Unavailable — retry loading");
    expect(html).not.toContain("Reload Onboarding Stack");
  });

  it("shows retry state when unauthenticated (no active onboarding fetch)", () => {
    mockUseAuth.mockReturnValue({
      user: null,
      loading: false,
    });

    const html = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: () => {},
      }),
    );

    expect(html).toContain("Unavailable — retry loading");
    expect(html).toContain("Reload Onboarding Stack");
  });

  it("defaults to Connect Account when awsAccountsCount is zero and hides secondary panels", () => {
    mockUseAuth.mockReturnValue({
      user: {
        uid: "auth-user-2",
        email: "new@example.com",
        getIdToken: vi.fn().mockResolvedValue("mock-token"),
      },
      loading: false,
    });

    const html = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: () => {},
        awsAccountsCount: 0,
        maxAccounts: 3,
        entitlements: {
          max_aws_accounts: 3,
          ai_explanations_per_month: 10000,
          github_pr: false,
          audit_reports: false,
          cloudtrail_iam: false,
          portfolio_rollup: true,
        },
      }),
    );

    // Top-level tabs are present with Connect Account selected
    expect(html).toContain('aria-label="AWS account setup sections"');
    expect(html).toMatch(/id="aws-connect-sections-tab-connect"[^>]*aria-selected="true"/);
    expect(html).toMatch(/id="aws-connect-sections-tab-accounts"[^>]*aria-selected="false"/);
    expect(html).toMatch(/id="aws-connect-sections-tab-webhooks"[^>]*aria-selected="false"/);

    // Connect Account workflow is visible
    expect(html).toContain("1. Deploy the Read-Only Cross-Account IAM Role");
    expect(html).toContain("2. IAM Role ARN");
    expect(html).toContain("Save Role &amp; Run Scan");

    // Secondary workflows are not rendered in the active Connect Account panel
    expect(html).not.toContain("Saved AWS Accounts / Client Workspaces");
    expect(html).not.toContain("Agency Portfolio Summary (All Accounts)");
    expect(html).not.toContain("EventBridge &amp; SNS Webhook Tokens");
  });

  it("defaults to Saved Accounts when the user already has saved accounts", () => {
    mockUseAuth.mockReturnValue({
      user: {
        uid: "auth-user-3",
        email: "returning@example.com",
        getIdToken: vi.fn().mockResolvedValue("mock-token"),
      },
      loading: false,
    });

    const html = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: () => {},
        awsAccountsCount: 2,
        maxAccounts: 10,
      }),
    );

    expect(html).toMatch(/id="aws-connect-sections-tab-accounts"[^>]*aria-selected="true"/);
    expect(html).toContain("Saved Accounts (2)");
    expect(html).toContain("Saved AWS Accounts / Client Workspaces");
    expect(html).toContain("2 / 10 AWS accounts");
    expect(html).not.toContain("1. Deploy the Read-Only Cross-Account IAM Role");
  });

  it("defaults to Connect Account when preferConnectTab is true even if awsAccountsCount > 0", () => {
    mockUseAuth.mockReturnValue({
      user: {
        uid: "auth-user-4",
        email: "prompt@example.com",
        getIdToken: vi.fn().mockResolvedValue("mock-token"),
      },
      loading: false,
    });

    const html = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: () => {},
        awsAccountsCount: 2,
        preferConnectTab: true,
      }),
    );

    expect(html).toMatch(/id="aws-connect-sections-tab-connect"[^>]*aria-selected="true"/);
    expect(html).toContain("2. IAM Role ARN");
  });

  it("renders Agency Portfolio Summary (when entitled) and Webhook Tokens in Agency & Webhooks tab", () => {
    mockUseAuth.mockReturnValue({
      user: {
        uid: "auth-user-5",
        email: "agency@example.com",
        getIdToken: vi.fn().mockResolvedValue("mock-token"),
      },
      loading: false,
    });

    const withAgencyHtml = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: () => {},
        initialSectionTab: "webhooks",
        entitlements: {
          max_aws_accounts: 25,
          ai_explanations_per_month: 200000,
          github_pr: true,
          audit_reports: true,
          cloudtrail_iam: true,
          portfolio_rollup: true,
        },
      }),
    );

    expect(withAgencyHtml).toMatch(/id="aws-connect-sections-tab-webhooks"[^>]*aria-selected="true"/);
    expect(withAgencyHtml).toContain("Agency Portfolio Summary (All Accounts)");
    expect(withAgencyHtml).toContain("EventBridge &amp; SNS Webhook Tokens");

    const withoutAgencyHtml = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: () => {},
        initialSectionTab: "webhooks",
        entitlements: {
          max_aws_accounts: 3,
          ai_explanations_per_month: 10000,
          github_pr: false,
          audit_reports: false,
          cloudtrail_iam: false,
          portfolio_rollup: false,
        },
      }),
    );

    expect(withoutAgencyHtml).not.toContain("Agency Portfolio Summary (All Accounts)");
    expect(withoutAgencyHtml).toContain("EventBridge &amp; SNS Webhook Tokens");
  });
});
