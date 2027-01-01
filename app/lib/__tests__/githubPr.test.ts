import { describe, expect, it, vi } from "vitest";
import type { Finding } from "@/app/lib/types";
import {
  buildGithubConfigUrl,
  buildGithubPrPayload,
  deleteGithubConfig,
  fetchGithubConfig,
  saveGithubConfig,
  submitGithubPr,
} from "@/app/lib/githubPr";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    uid: "uid-ec2-1",
    id: "i-0123456789abcdef0",
    type: "Idle EC2",
    inst: "t3.medium",
    region: "us-east-1",
    cur: "$30.37/mo",
    save: "$30.37/mo",
    cpu: "1.2%",
    actionable: true,
    ...overrides,
  };
}

describe("githubPr client helpers", () => {
  it("always includes resource_id in PR payload and omits github_token when using saved token", () => {
    const findingA = makeFinding({ id: "i-0123456789abcdef0" });
    const findingB = makeFinding({ id: "vol-0987654321fedcba0", type: "Unattached EBS Volume" });

    const payloadA = buildGithubPrPayload({
      finding: findingA,
      repo: "acme/infra",
      baseBranch: "main",
      filePath: "infra/main.tf",
      title: "Fix EC2",
      manualToken: "",
      hasSavedToken: true,
      connectionId: 42,
      terraformDiff: "- resource {}",
    });
    const payloadB = buildGithubPrPayload({
      finding: findingB,
      repo: "acme/infra",
      baseBranch: "main",
      filePath: "infra/main.tf",
      title: "Fix EBS",
      manualToken: "",
      hasSavedToken: true,
      connectionId: 42,
      terraformDiff: "- resource {}",
    });

    expect(payloadA.resource_id).toBe("i-0123456789abcdef0");
    expect(payloadB.resource_id).toBe("vol-0987654321fedcba0");
    expect(payloadA.connection_id).toBe(42);
    expect("github_token" in payloadA).toBe(false);
  });

  it("submits PR without manual token when saved credential exists and clears token on 200", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          status: "success",
          pr_url: "https://github.com/acme/infra/pull/77",
          proposal_path: ".tuff/remediations/i-0123456789abcdef0.md",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const res = await submitGithubPr(
      "firebase-jwt",
      {
        finding: makeFinding(),
        repo: "acme/infra",
        baseBranch: "main",
        filePath: "infra/main.tf",
        title: "Fix idle EC2",
        manualToken: "",
        hasSavedToken: true,
        connectionId: 9,
        terraformDiff: "- resource {}",
      },
      fetchMock as unknown as typeof fetch,
    );

    expect(res.ok).toBe(true);
    expect(res.clearManualToken).toBe(true);
    expect(res.prUrl).toBe("https://github.com/acme/infra/pull/77");

    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const sent = JSON.parse(String(init.body));
    expect(sent.resource_id).toBe("i-0123456789abcdef0");
    expect(sent.connection_id).toBe(9);
    expect(sent.github_token).toBeUndefined();
  });

  it("preserves manual token (clearManualToken=false) on 502 and 400 errors", async () => {
    for (const status of [400, 502]) {
      const fetchMock = vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "Branch not found." }), {
          status,
          headers: { "Content-Type": "application/json" },
        }),
      );

      const res = await submitGithubPr(
        "firebase-jwt",
        {
          finding: makeFinding(),
          repo: "acme/infra",
          baseBranch: "typo-branch",
          filePath: "infra/main.tf",
          title: "Fix idle EC2",
          manualToken: "ghp_manualRetryToken1234567890",
          hasSavedToken: false,
          terraformDiff: "- resource {}",
        },
        fetchMock as unknown as typeof fetch,
      );

      expect(res.ok).toBe(false);
      expect(res.clearManualToken).toBe(false);
      expect(res.error).toContain("Branch not found.");
    }
  });

  it("preserves manual token on network errors", async () => {
    const fetchMock = vi.fn().mockRejectedValue(new Error("ECONNRESET"));
    const res = await submitGithubPr(
      "firebase-jwt",
      {
        finding: makeFinding(),
        repo: "acme/infra",
        baseBranch: "main",
        filePath: "infra/main.tf",
        title: "Fix idle EC2",
        manualToken: "ghp_manualRetryToken1234567890",
        hasSavedToken: false,
        terraformDiff: "- resource {}",
      },
      fetchMock as unknown as typeof fetch,
    );

    expect(res.ok).toBe(false);
    expect(res.clearManualToken).toBe(false);
    expect(res.error).toBeTruthy();
  });

  it("fetches, saves, revokes token, and deletes per-connection GitHub config", async () => {
    expect(buildGithubConfigUrl(5)).toContain("connection_id=5");
    expect(buildGithubConfigUrl(5, { tokenOnly: true })).toContain("token_only=true");

    const mockConfig = {
      id: 1,
      connection_id: 5,
      repo: "acme/infra",
      base_branch: "main",
      file_path: "infra/main.tf",
      has_token: true,
      token_preview: "ghp_••••9999",
    };

    const getFetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ status: "success", config: mockConfig }), { status: 200 }),
    );
    const loaded = await fetchGithubConfig("jwt", 5, getFetch as unknown as typeof fetch);
    expect(loaded.error).toBeNull();
    expect(loaded.config?.token_preview).toBe("ghp_••••9999");

    const putFetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ status: "success", config: mockConfig }), { status: 200 }),
    );
    const saved = await saveGithubConfig(
      "jwt",
      {
        connectionId: 5,
        repo: "acme/infra",
        baseBranch: "main",
        filePath: "infra/main.tf",
        githubToken: "ghp_secret9999",
      },
      putFetch as unknown as typeof fetch,
    );
    expect(saved.error).toBeNull();
    expect(saved.config?.has_token).toBe(true);

    const delFetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          status: "success",
          message: "Saved GitHub token revoked.",
          config: { ...mockConfig, has_token: false, token_preview: null },
        }),
        { status: 200 },
      ),
    );
    const revoked = await deleteGithubConfig(
      "jwt",
      { connectionId: 5, tokenOnly: true },
      delFetch as unknown as typeof fetch,
    );
    expect(revoked.error).toBeNull();
    expect(revoked.config?.has_token).toBe(false);
  });
});
