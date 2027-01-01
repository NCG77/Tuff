import { api, extractErrorMessage, networkErrorMessage } from "@/app/lib/config";
import type { Finding, GitHubIntegrationConfig } from "@/app/lib/types";

export interface GitHubPrSubmitInput {
  finding: Finding;
  repo: string;
  baseBranch: string;
  filePath: string;
  title: string;
  manualToken: string;
  hasSavedToken: boolean;
  connectionId?: number;
  terraformDiff: string;
}

export interface GitHubPrSubmitResult {
  ok: boolean;
  prUrl: string | null;
  message: string | null;
  error: string | null;
  /** True only when the submission succeeded and any manually entered token should be wiped. */
  clearManualToken: boolean;
}

export function buildGithubConfigUrl(
  connectionId?: number,
  options?: { tokenOnly?: boolean },
): string {
  const params = new URLSearchParams();
  if (typeof connectionId === "number" && Number.isFinite(connectionId)) {
    params.set("connection_id", String(connectionId));
  }
  if (options?.tokenOnly) {
    params.set("token_only", "true");
  }
  const qs = params.toString();
  return qs ? `${api.endpoints.githubConfig}?${qs}` : api.endpoints.githubConfig;
}

export function buildGithubPrPayload(input: GitHubPrSubmitInput): Record<string, unknown> {
  const payload: Record<string, unknown> = {
    repo: input.repo.trim(),
    base_branch: input.baseBranch.trim() || "main",
    file_path: input.filePath.trim(),
    terraform_diff: input.terraformDiff,
    title: input.title.trim() || `chore(tuff): remediate ${input.finding.id}`,
    resource_id: input.finding.id,
  };
  if (typeof input.connectionId === "number" && Number.isFinite(input.connectionId)) {
    payload.connection_id = input.connectionId;
  }
  const trimmedToken = input.manualToken.trim();
  if (trimmedToken) {
    payload.github_token = trimmedToken;
  }
  return payload;
}

export async function fetchGithubConfig(
  authToken: string,
  connectionId?: number,
  fetchImpl: typeof fetch = fetch,
): Promise<{ config: GitHubIntegrationConfig | null; error: string | null }> {
  try {
    const res = await fetchImpl(buildGithubConfigUrl(connectionId), {
      method: "GET",
      headers: { Authorization: `Bearer ${authToken}` },
    });
    if (!res.ok) {
      return {
        config: null,
        error: await extractErrorMessage(res, "Could not load saved GitHub defaults."),
      };
    }
    const data = await res.json();
    return {
      config: (data?.config as GitHubIntegrationConfig | null) ?? null,
      error: null,
    };
  } catch {
    return { config: null, error: networkErrorMessage() };
  }
}

export async function saveGithubConfig(
  authToken: string,
  params: {
    connectionId?: number;
    repo: string;
    baseBranch: string;
    filePath: string;
    githubToken?: string;
    revokeToken?: boolean;
  },
  fetchImpl: typeof fetch = fetch,
): Promise<{ config: GitHubIntegrationConfig | null; error: string | null }> {
  try {
    const body: Record<string, unknown> = {
      repo: params.repo.trim(),
      base_branch: params.baseBranch.trim() || "main",
      file_path: params.filePath.trim(),
    };
    if (typeof params.connectionId === "number" && Number.isFinite(params.connectionId)) {
      body.connection_id = params.connectionId;
    }
    if (params.revokeToken) {
      body.revoke_token = true;
    } else if (params.githubToken && params.githubToken.trim()) {
      body.github_token = params.githubToken.trim();
    }

    const res = await fetchImpl(api.endpoints.githubConfig, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      return {
        config: null,
        error: await extractErrorMessage(res, "Could not save GitHub defaults."),
      };
    }
    const data = await res.json();
    return {
      config: (data?.config as GitHubIntegrationConfig | null) ?? null,
      error: null,
    };
  } catch {
    return { config: null, error: networkErrorMessage() };
  }
}

export async function deleteGithubConfig(
  authToken: string,
  params: { connectionId?: number; tokenOnly?: boolean },
  fetchImpl: typeof fetch = fetch,
): Promise<{ config: GitHubIntegrationConfig | null; message: string | null; error: string | null }> {
  try {
    const res = await fetchImpl(
      buildGithubConfigUrl(params.connectionId, { tokenOnly: params.tokenOnly }),
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${authToken}` },
      },
    );
    if (!res.ok) {
      return {
        config: null,
        message: null,
        error: await extractErrorMessage(
          res,
          params.tokenOnly
            ? "Could not revoke saved GitHub token."
            : "Could not delete saved GitHub defaults.",
        ),
      };
    }
    const data = await res.json();
    return {
      config: (data?.config as GitHubIntegrationConfig | null) ?? null,
      message: typeof data?.message === "string" ? data.message : null,
      error: null,
    };
  } catch {
    return { config: null, message: null, error: networkErrorMessage() };
  }
}

export async function submitGithubPr(
  authToken: string,
  input: GitHubPrSubmitInput,
  fetchImpl: typeof fetch = fetch,
): Promise<GitHubPrSubmitResult> {
  if (!input.repo.trim() || !input.filePath.trim()) {
    return {
      ok: false,
      prUrl: null,
      message: null,
      error: "Repository and Terraform file path are required.",
      clearManualToken: false,
    };
  }
  if (!input.manualToken.trim() && !input.hasSavedToken) {
    return {
      ok: false,
      prUrl: null,
      message: null,
      error: "Enter a GitHub token or save one for this AWS connection first.",
      clearManualToken: false,
    };
  }

  try {
    const res = await fetchImpl(api.endpoints.githubPr, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${authToken}`,
      },
      body: JSON.stringify(buildGithubPrPayload(input)),
    });

    if (!res.ok) {
      return {
        ok: false,
        prUrl: null,
        message: null,
        error: await extractErrorMessage(res, "Could not create GitHub Pull Request."),
        clearManualToken: false,
      };
    }

    const data = await res.json();
    const prLink = data.pr_url || data.html_url || data.url || null;
    return {
      ok: true,
      prUrl: typeof prLink === "string" ? prLink : null,
      message: data.message || "Pull Request created successfully.",
      error: null,
      clearManualToken: true,
    };
  } catch {
    return {
      ok: false,
      prUrl: null,
      message: null,
      error: networkErrorMessage(),
      clearManualToken: false,
    };
  }
}
