import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import FormField from "@/app/components/FormField";
import CheckboxGroup from "@/app/components/CheckboxGroup";

// Mock Next.js navigation, links, ThemeToggle, and AuthContext for SSR markup tests
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
}));

vi.mock("next/link", () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) =>
    React.createElement("a", { href, ...rest }, children),
}));

vi.mock("@/app/components/ThemeToggle", () => ({
  default: () => React.createElement("button", { type: "button" }, "Toggle theme"),
}));

vi.mock("@/app/context/AuthContext", () => ({
  useAuth: () => ({
    user: null,
    loading: false,
    signIn: vi.fn(),
    signUp: vi.fn(),
    signInWithGoogle: vi.fn(),
  }),
}));

vi.mock("@/app/src/(auth)/login_page/login.module.css", () => ({ default: {} }));
vi.mock("@/app/src/(auth)/signup_page/index.module.css", () => ({ default: {} }));
vi.mock("@/app/src/(auth)/main_page/page.module.css", () => ({ default: {} }));

import Login from "@/app/src/(auth)/login_page/page";
import SignupPage from "@/app/src/(auth)/signup_page/page";
import ReportBuilderModal from "@/app/components/ReportBuilderModal";
import AlertsPanel from "@/app/components/AlertsPanel";
import AwsConnectForm from "@/app/components/AwsConnectForm";

describe("FormField", () => {
  it("generates a collision-free id with useId() and binds label htmlFor to control id", () => {
    const html = renderToStaticMarkup(
      <div>
        <FormField label="First Field">
          {(props) => <input {...props} type="text" />}
        </FormField>
        <FormField label="Second Field">
          {(props) => <input {...props} type="text" />}
        </FormField>
      </div>,
    );

    const labelFors = [...html.matchAll(/<label for="([^"]+)"/g)].map((m) => m[1]);
    const inputIds = [...html.matchAll(/<input id="([^"]+)"/g)].map((m) => m[1]);

    expect(labelFors).toHaveLength(2);
    expect(inputIds).toHaveLength(2);
    expect(labelFors[0]).toBe(inputIds[0]);
    expect(labelFors[1]).toBe(inputIds[1]);
    expect(labelFors[0]).not.toBe(labelFors[1]);
  });

  it("orders error IDs before hint IDs in aria-describedby and sets aria-invalid", () => {
    const html = renderToStaticMarkup(
      <FormField
        label="Password"
        hint="Use at least 8 characters."
        error="Password is too short."
      >
        {(props) => <input {...props} type="password" />}
      </FormField>,
    );

    const hintId = html.match(/<p id="([^"]+-hint)">Use at least 8 characters\.<\/p>/)?.[1];
    const errorId = html.match(/<p id="([^"]+-error)" role="alert">Password is too short\.<\/p>/)?.[1];
    const describedBy = html.match(/aria-describedby="([^"]+)"/)?.[1];

    expect(hintId).toBeTruthy();
    expect(errorId).toBeTruthy();
    expect(describedBy).toBe(`${errorId} ${hintId}`);
    expect(html).toContain('aria-invalid="true"');
  });

  it("orders externalErrorId before hint ID in aria-describedby when invalid", () => {
    const html = renderToStaticMarkup(
      <FormField
        label="IAM Role ARN"
        hint="Paste the RoleArn output below."
        hintPosition="before"
        invalid={true}
        externalErrorId="form-error-banner"
      >
        {(props) => <input {...props} type="text" />}
      </FormField>,
    );

    const hintId = html.match(/<p id="([^"]+-hint)">Paste the RoleArn output below\.<\/p>/)?.[1];
    const describedBy = html.match(/aria-describedby="([^"]+)"/)?.[1];

    expect(hintId).toBeTruthy();
    expect(describedBy).toBe(`form-error-banner ${hintId}`);
    expect(html).toContain('aria-invalid="true"');
    expect(html.indexOf(hintId!)).toBeLessThan(html.indexOf("<input"));
  });

  it("omits aria-invalid and aria-describedby when no hint or error is present", () => {
    const html = renderToStaticMarkup(
      <FormField label="Account Alias">
        {(props) => <input {...props} type="text" />}
      </FormField>,
    );

    expect(html).not.toContain("aria-invalid");
    expect(html).not.toContain("aria-describedby");
  });
});

describe("CheckboxGroup", () => {
  it("renders fieldset with reset styles, legend with useId(), and error before hint in aria-describedby", () => {
    const html = renderToStaticMarkup(
      <CheckboxGroup
        legend="Regions"
        hint="Pick at least one AWS region."
        error="Select at least one region."
        optionsStyle={{ display: "flex", flexWrap: "wrap", gap: "0.5rem" }}
      >
        <label>
          <input type="checkbox" />
          us-east-1
        </label>
      </CheckboxGroup>,
    );

    expect(html).toContain("<fieldset");
    expect(html).toContain("border:0");
    expect(html).toContain("padding:0");
    expect(html).toMatch(/<legend id="[^"]+-legend"[^>]*>Regions<\/legend>/);
    const hintId = html.match(/<p id="([^"]+-hint)">Pick at least one AWS region\.<\/p>/)?.[1];
    const errorId = html.match(/<p id="([^"]+-error)" role="alert">Select at least one region\.<\/p>/)?.[1];
    const describedBy = html.match(/aria-describedby="([^"]+)"/)?.[1];

    expect(hintId).toBeTruthy();
    expect(errorId).toBeTruthy();
    expect(describedBy).toBe(`${errorId} ${hintId}`);
    expect(html).toContain('aria-invalid="true"');
  });
});

describe("Adopted form components accessibility semantics", () => {
  it("Login page includes autoComplete tokens and matching label htmlFor/id bindings", () => {
    const html = renderToStaticMarkup(React.createElement(Login));
    expect(html).toMatch(/autocomplete="email"/i);
    expect(html).toMatch(/autocomplete="current-password"/i);
    const labelFors = [...html.matchAll(/<label for="([^"]+)"/g)].map((m) => m[1]);
    const inputIds = [...html.matchAll(/<input id="([^"]+)"/g)].map((m) => m[1]);
    expect(labelFors).toEqual(inputIds);
    expect(labelFors).toHaveLength(2);
  });

  it("Signup page includes autoComplete tokens and links the password hint via aria-describedby", () => {
    const html = renderToStaticMarkup(React.createElement(SignupPage));
    expect(html).toMatch(/autocomplete="email"/i);
    const newPasswordMatches = html.match(/autocomplete="new-password"/gi) ?? [];
    expect(newPasswordMatches).toHaveLength(2);

    const hintId = html.match(/<p id="([^"]+-hint)">At least 8 characters/)?.[1];
    expect(hintId).toBeTruthy();
    expect(html).toContain(`aria-describedby="${hintId}"`);
  });

  it("ReportBuilderModal binds all form controls via FormField labels", () => {
    const html = renderToStaticMarkup(
      React.createElement(ReportBuilderModal, {
        isOpen: true,
        onClose: () => {},
        entitlements: {
          max_aws_accounts: 10,
          ai_explanations_per_month: 500,
          github_pr: true,
          cloudtrail_iam: true,
          audit_reports: true,
          white_label_reports: true,
        },
      }),
    );

    const labelFors = [...html.matchAll(/<label for="([^"]+)"/g)].map((m) => m[1]);
    expect(labelFors.length).toBe(4);
    for (const id of labelFors) {
      expect(html).toContain(`id="${id}"`);
    }
  });

  it("AlertsPanel renders Regions inside fieldset/legend and binds digest inputs", () => {
    const html = renderToStaticMarkup(
      React.createElement(AlertsPanel, {
        alertConfigs: [],
        triggeredAlerts: [],
        onAddAlert: () => {},
        onRemoveAlert: () => {},
      }),
    );

    expect(html).toContain("<fieldset");
    expect(html).toMatch(/<legend id="[^"]+-legend"[^>]*>Regions<\/legend>/);
    const regionCheckboxes = html.match(/type="checkbox"/g) ?? [];
    expect(regionCheckboxes.length).toBeGreaterThanOrEqual(7);

    // AWS Account selector has a matching label htmlFor -> select id binding
    const accountLabelFor = html.match(/<label for="([^"]+)">AWS Account<\/label>/)?.[1];
    expect(accountLabelFor).toBeTruthy();
    expect(html).toContain(`<select id="${accountLabelFor}"`);
    // With zero configured connections, submit button is disabled and helper message is shown
    expect(html).toContain("Connect an AWS IAM role in the Overview tab before creating a scheduled scan.");
    expect(html).toMatch(/<button type="submit" disabled=""[^>]*>\+ Save Schedule<\/button>/);
  });

  it("AlertsPanel renders account selector options and accessible Pause/Resume schedule controls", () => {
    const html = renderToStaticMarkup(
      React.createElement(AlertsPanel, {
        alertConfigs: [],
        triggeredAlerts: [],
        onAddAlert: () => {},
        onRemoveAlert: () => {},
        initialConnections: [
          {
            id: 11,
            role_arn: "arn:aws:iam::111111111111:role/ProdAudit",
            region: "us-east-1",
            account_alias: "Production",
            is_default: true,
          },
          {
            id: 12,
            role_arn: "arn:aws:iam::222222222222:role/StagingAudit",
            region: "us-west-2",
            account_alias: "Staging",
            is_default: false,
          },
        ],
        initialSchedules: [
          {
            id: "sched-active",
            connection_id: 11,
            cadence: "daily",
            regions: ["us-east-1"],
            send_digest: true,
            enabled: true,
          },
          {
            id: "sched-paused",
            connection_id: 12,
            cadence: "weekly",
            regions: ["us-west-2"],
            send_digest: false,
            enabled: false,
          },
        ],
      }),
    );

    const accountLabelFor = html.match(/<label for="([^"]+)">AWS Account<\/label>/)?.[1];
    expect(accountLabelFor).toBeTruthy();
    expect(html).toContain(`<select id="${accountLabelFor}"`);
    expect(html).toContain("Production (arn:aws:iam::111111111111:role/ProdAudit) · Default");
    expect(html).toContain("Staging (arn:aws:iam::222222222222:role/StagingAudit)");

    // Active and Paused badges and accessible Pause/Resume buttons
    expect(html).toContain(">Active<");
    expect(html).toContain(">Paused<");
    expect(html).toContain('aria-label="Pause daily schedule for Production"');
    expect(html).toContain('aria-label="Resume weekly schedule for Staging"');
  });

  it("AwsConnectForm binds IAM Role ARN helper paragraph via aria-describedby", () => {
    const html = renderToStaticMarkup(
      React.createElement(AwsConnectForm, {
        onScanComplete: () => {},
      }),
    );

    const hintId = html.match(/<p id="([^"]+-hint)"[^>]*>After your stack finishes in AWS/)?.[1];
    expect(hintId).toBeTruthy();
    expect(html).toContain(`aria-describedby="${hintId}"`);
  });
});
