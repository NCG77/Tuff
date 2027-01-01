import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import AccountSwitcher, { formatConnectionLabel } from "@/app/components/AccountSwitcher";
import type { AwsConnectionItem } from "@/app/lib/types";

describe("AccountSwitcher", () => {
  it("renders a Connect AWS button when there are zero saved connections", () => {
    const html = renderToStaticMarkup(
      React.createElement(AccountSwitcher, {
        connections: [],
        activeConnection: null,
        onSelectConnection: vi.fn(),
        onAddAccount: vi.fn(),
      }),
    );

    expect(html).toContain("Connect AWS");
    expect(html).not.toContain('aria-haspopup="menu"');
  });

  it("renders the active account alias and region when connections exist", () => {
    const connections: AwsConnectionItem[] = [
      {
        id: 1,
        role_arn: "arn:aws:iam::111111111111:role/TuffAuditRole",
        region: "us-east-1",
        account_alias: "Production",
        is_default: true,
      },
      {
        id: 2,
        role_arn: "arn:aws:iam::222222222222:role/TuffAuditRole",
        region: "eu-west-1",
        account_alias: "Staging",
        is_default: false,
      },
    ];

    const html = renderToStaticMarkup(
      React.createElement(AccountSwitcher, {
        connections,
        activeConnection: connections[0],
        onSelectConnection: vi.fn(),
        onAddAccount: vi.fn(),
      }),
    );

    expect(html).toContain('aria-haspopup="menu"');
    expect(html).toContain("Production");
    expect(html).toContain("us-east-1");
  });

  it("shows a loading label while switching accounts", () => {
    const conn: AwsConnectionItem = {
      id: 1,
      role_arn: "arn:aws:iam::111111111111:role/TuffAuditRole",
      region: "us-west-2",
      account_alias: "Production",
      is_default: true,
    };

    const html = renderToStaticMarkup(
      React.createElement(AccountSwitcher, {
        connections: [conn],
        activeConnection: conn,
        switching: true,
        onSelectConnection: vi.fn(),
        onAddAccount: vi.fn(),
      }),
    );

    expect(html).toContain("Switching…");
    expect(html).toContain("disabled");
  });

  it("formats connection label using alias or parsed account ID and role name", () => {
    expect(
      formatConnectionLabel({
        role_arn: "arn:aws:iam::111111111111:role/TuffAuditRole",
        region: "us-east-1",
        account_alias: "Client Alpha",
      }),
    ).toBe("Client Alpha");

    expect(
      formatConnectionLabel({
        role_arn: "arn:aws:iam::111111111111:role/TuffAuditRole",
        region: "us-east-1",
        account_alias: null,
      }),
    ).toBe("111111111111 (TuffAuditRole)");
  });
});
