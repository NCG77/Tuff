# Tuff Model Context Protocol (MCP) Server

The **Tuff MCP Server** connects AI development environments—such as Claude Desktop, Cursor, Claude Code, Antigravity, and Windsurf—directly to Tuff's Cloud Infrastructure Analysis Engine. It exposes 8 tools for AWS cost optimization, security audits, root-cause diagnostics, Terraform/CLI Fix-as-a-PR artifacts, single-use confirmation preparation, and gated remediation over `stdio` or multi-tenant Bearer-authenticated `streamable-http`.

```mermaid
flowchart LR
    subgraph Clients["MCP Clients"]
        direction TB
        C1["Claude Desktop"]
        C2["Cursor"]
        C3["Claude Code / CLI"]
        C4["Windsurf / IDEs"]
    end

    subgraph Server["Tuff MCP Server (tuff-mcp / mcp_server.py)"]
        direction TB
        AUTH["BearerAuthMiddleware\n(streamable-http only)"]
        T["8 MCP Tools, Prompts & Resource\n(ToolAnnotations + --allow-write gate)"]
        E["AWSEngine (boto3)\nPer-Tenant AwsConnection / Ambient (stdio)"]
        AI["ZDR AI Insights Engine\n(Fail-Closed ZDR + Redaction)"]
        DB["PostgreSQL (bind_rls_user) / SQLite"]
    end

    subgraph Cloud["AWS & External Services"]
        direction TB
        AWS["12 AWS Services\n(EC2, EBS, S3, RDS, VPC, NAT, EIP, Snapshots, ELB, Logs, SG, AI)"]
        LLM["ZDR AI Providers\n(OpenRouter ZDR / Opt-In Groq ZDR)"]
    end

    Clients -- "stdio (local) / streamable-http + Bearer" --> AUTH
    AUTH --> T
    T --> E
    T --> AI
    T --> DB
    E -- "boto3 API" --> AWS
    AI --> LLM
```

---

## ⚡ One-Command Quick Start (`uvx`)

`backend/pyproject.toml` (`tuff-mcp` v0.2.0, `requires-python = ">=3.11"`) exposes the `tuff-mcp` console script (`mcp_server:main`), so you can run Tuff with `uv` / `uvx` without manually activating a virtualenv:

```bash
# Run directly from this repository in read-only mode (default):
uvx --from ./backend tuff-mcp

# Or once published to PyPI:
uvx tuff-mcp

# Opt in to live AWS mutations in tuff_remediate_resource:
uvx --from ./backend tuff-mcp --allow-write
```

You can also invoke `backend/.venv/Scripts/python.exe backend/mcp_server.py` (Windows) or `backend/.venv/bin/python backend/mcp_server.py` (macOS/Linux) directly.

---

## 🛡️ Tool Annotations & Read-Only Opt-In Gate

Every tool declares explicit MCP `ToolAnnotations` so AI clients know which calls are safe to auto-approve and which can mutate infrastructure:

1. **Read-Only Tools (`readOnlyHint=True`, `destructiveHint=False`):**
   `tuff_audit_aws`, `tuff_get_cost_waste_report`, `tuff_get_security_risks`, `tuff_explain_finding`, `tuff_get_least_privilege_iam_policy`, `tuff_get_scan_history`, and **`tuff_prepare_remediation`** (issues a single-use 5-minute confirmation token).
2. **Remediation Tool (`readOnlyHint=False`, `destructiveHint=True`):**
   `tuff_remediate_resource` defaults to `dry_run=True` and is **blocked from live execution by default**. Calling it with `dry_run=False` returns `"status": "blocked_read_only"` along with deterministic Terraform HCL and AWS CLI remediation `artifacts` unless started with `--allow-write` or `TUFF_MCP_ALLOW_WRITE=true`. In `streamable-http` mode, live execution also requires a single-use `confirmation_token` from `tuff_prepare_remediation` (and Startup+ tier + `TUFF_ALLOW_LIVE_DESTRUCTIVE=true` for destructive actions).

---

## 🛠️ Tool Catalog

### 1. `tuff_audit_aws`
*Annotations:* `readOnlyHint=True`, `destructiveHint=False`

Performs a comprehensive cost and security audit across 12 AWS service scopes in a given region using ambient or STS `AssumeRole` credentials.

* **Parameters:**
  * `region` *(string, default: `"us-east-1"`)*: Target AWS region (e.g., `us-east-1`, `eu-west-1`, `ap-south-1`).
  * `services` *(string, default: `"all"`)*: `"all"` or a comma-separated subset of `ec2,ebs,s3,rds,vpc,nat,eip,snapshots,elb,logs,sg,ai` (`sg` scans open `0.0.0.0/0` and `::/0` Security Group ingress; `ai` scans idle SageMaker real-time endpoints and active Bedrock provisioned model throughputs).
  * `include_global` *(boolean, default: `true`)*: Whether to inspect global resources (e.g., S3 buckets).
  * `explain_with_ai` *(boolean, default: `false`)*: Enriches `critical`/`high` findings with ZDR AI root-cause analysis if `OPENROUTER_API_KEY` or `GROQ_API_KEY` is configured.
* **Returns:**
  ```json
  {
    "scan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "region": "us-east-1",
    "total_findings": 14,
    "estimated_monthly_savings_usd": 384.50,
    "estimated_annual_savings_usd": 4614.00,
    "severity_counts": { "critical": 2, "high": 3, "medium": 5, "low": 4 },
    "findings": [
      {
        "resource_id": "i-0123456789abcdef0",
        "resource_type": "ec2",
        "issue": "Idle EC2 instance (m5.xlarge)",
        "severity": "high",
        "estimated_monthly_savings": 140.16,
        "recommendation": "Stop or downsize idle instance",
        "action_type": "stop_instance"
      }
    ]
  }
  ```

---

### 2. `tuff_get_cost_waste_report`
*Annotations:* `readOnlyHint=True`, `destructiveHint=False`

Generates a targeted FinOps waste report ranking idle or oversized AWS resources by monthly savings.

* **Parameters:**
  * `region` *(string, default: `"us-east-1"`)*: AWS region to evaluate.
* **Returns:**
  ```json
  {
    "region": "us-east-1",
    "total_wasteful_resources": 8,
    "total_monthly_waste_usd": 512.40,
    "total_annual_waste_usd": 6148.80,
    "categories": {
      "ec2": { "count": 3, "monthly_savings": 320.00, "items": [] },
      "ebs": { "count": 4, "monthly_savings": 112.40, "items": [] },
      "rds": { "count": 1, "monthly_savings": 80.00, "items": [] }
    },
    "top_waste_opportunities": []
  }
  ```

---

### 3. `tuff_get_security_risks`
*Annotations:* `readOnlyHint=True`, `destructiveHint=False`

Scans AWS infrastructure for public S3 buckets, open security groups, orphaned VPCs, and `critical`/`high` security risks.

* **Parameters:**
  * `region` *(string, default: `"us-east-1"`)*: AWS region to evaluate.
* **Returns:**
  ```json
  {
    "region": "us-east-1",
    "total_security_issues": 4,
    "critical_count": 1,
    "high_count": 2,
    "medium_count": 1,
    "critical_risks": [],
    "high_risks": [],
    "other_risks": []
  }
  ```

---

### 4. `tuff_explain_finding`
*Annotations:* `readOnlyHint=True`, `destructiveHint=False`

Generates root-cause analysis, business impact, exact AWS CLI remediation commands, and Terraform HCL diffs for a finding (uses ZDR AI if configured, or deterministic expert playbooks otherwise).

* **Parameters:**
  * `resource_id` *(string, required)*: AWS resource identifier (e.g., `i-0123456789abcdef0`, `production-data-bucket`).
  * `issue` *(string, required)*: Issue title (e.g., `"Public S3 Bucket"`).
  * `resource_type` *(string, required)*: Resource type (`"ec2"`, `"ebs"`, `"s3"`, `"rds"`, `"vpc"`, `"nat_gateway"`, `"elastic_ip"`, `"ebs_snapshot"`, `"load_balancer"`, `"cloudwatch_log_group"`, `"security_group"`, `"sagemaker_endpoint"`, `"bedrock_provisioned_model"`).
  * `details` *(string, default: `""`)*: Diagnostic metrics or technical context.
  * `severity` *(string, default: `"medium"`)*: Severity level (`"critical"`, `"high"`, `"medium"`, `"low"`).
* **Returns:**
  ```json
  {
    "source": "tuff_ai_engine",
    "finding": { "...": "..." },
    "analysis": {
      "root_cause": "The S3 bucket lacks Public Access Block settings and has an unrestricted bucket policy.",
      "business_impact": "Exposure of sensitive customer data, regulatory penalties, and potential data leakage.",
      "security_risk": "Elevated",
      "remediation_guide": [
        "1. Verify whether public read access is required.",
        "2. Apply S3 Public Access Block immediately.",
        "3. Review bucket ACLs and policies for wildcard principals."
      ],
      "aws_cli_command": "aws s3api put-public-access-block --bucket my-bucket --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
      "terraform_diff": "resource \"aws_s3_bucket_public_access_block\" \"my_bucket\" { ... }"
    }
  }
  ```

---

### 5. `tuff_get_least_privilege_iam_policy`
*Annotations:* `readOnlyHint=True`, `destructiveHint=False`

Returns the official least-privilege AWS IAM policy JSON required for Tuff to inspect or remediate infrastructure.

* **Parameters:**
  * `include_remediation` *(boolean, default: `false`)*: When `false`, returns read-only audit permissions (`Describe*`, `Get*`, `List*`, `sagemaker:ListEndpoints`, `sagemaker:DescribeEndpoint`, `bedrock:ListProvisionedModelThroughputs`). When `true`, includes safe remediation actions (`StopInstances`, `CreateSnapshot`, `DeleteVolume`, `PutBucketPublicAccessBlock`, `PutRetentionPolicy`, `ec2:RevokeSecurityGroupIngress`, etc.).
* **Returns:**
  ```json
  {
    "type": "read_only",
    "policy_json": {
      "Version": "2012-10-17",
      "Statement": []
    }
  }
  ```

---

### 6. `tuff_get_scan_history`
*Annotations:* `readOnlyHint=True`, `destructiveHint=False`

Retrieves past audit records and summaries for the current tenant (`_current_tenant_id`, enforced via PostgreSQL RLS context `bind_rls_user`), ordered newest first.

* **Parameters:**
  * `limit` *(integer, default: `5`)*: Maximum number of historical records to return.
* **Returns:**
  ```json
  [
    {
      "scan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
      "region": "us-east-1",
      "timestamp": "2026-11-10T12:00:00Z",
      "findings_count": 14,
      "status": "completed",
      "error_message": null
    }
  ]
  ```

---

### 7. `tuff_prepare_remediation`
*Annotations:* `readOnlyHint=True`, `destructiveHint=False` · *HTTP Rate Limit:* `20 / 60s`

Runs read-only preflight checks and issues a single-use, 5-minute SHA-256-hashed `confirmation_token` bound to `(user_id, resource_id, region, action_type, target_type, connection_id)` (with `connection_id` matching the resolved `AwsConnection`, or `null` when none). Returns deterministic `artifacts`, `is_destructive`, `snapshot_available`, `rollback_note`, and `expires_at`.

* **Parameters:**
  * `resource_id` *(string, required)*: Target resource ID.
  * `action_type` *(string, required)*: One of the 12 supported actions below.
  * `region` *(string, default: `"us-east-1"`)*: Resource AWS region.
  * `target_type` *(string, default: `"t3.micro"`)*: Target instance type for `scale_instance`.
  * `retention_days` *(integer, default: `30`)*: Log retention days for `set_log_retention`.
  * `connection_id` *(integer, optional)*: Specific tenant `AwsConnection` ID.
  * `scan_id` *(string, default: `""`)*: Optional originating scan ID.

---

### 8. `tuff_remediate_resource`
*Annotations:* `readOnlyHint=False`, `destructiveHint=True` · *HTTP Rate Limit:* `10 / 60s`

Validates or executes automated remediation actions on flagged AWS resources. Always generates deterministic Fix-as-a-PR `artifacts` (`cli_command`, `terraform_diff`, `reversible`, `summary`).

> [!CAUTION]
> Always run with `dry_run=true` (the default) first. Live execution (`dry_run=false`) requires `--allow-write` or `TUFF_MCP_ALLOW_WRITE=true`; in `streamable-http` mode it also requires a single-use `confirmation_token` from `tuff_prepare_remediation` (and Startup+ tier + `TUFF_ALLOW_LIVE_DESTRUCTIVE=true` for destructive actions).

* **Supported Actions (`action_type` — 12 total, parity with REST API):**
  * Non-destructive: `stop_instance`, `scale_instance`, `stop_rds`, `secure_s3`, `set_log_retention`, `revoke_sg_ingress`
  * Destructive: `delete_instance`, `delete_volume`, `delete_vpc`, `delete_rds`, `delete_nat_gateway`, `release_eip`
* **Parameters:**
  * `resource_id` *(string, required)*: Target resource ID.
  * `action_type` *(string, required)*: One of the 12 supported actions above.
  * `region` *(string, default: `"us-east-1"`)*: Resource AWS region.
  * `dry_run` *(boolean, default: `true`)*: When `true`, runs pre-flight checks without mutating AWS.
  * `target_type` *(string, default: `"t3.micro"`)*: Target instance type when resizing via `scale_instance`.
  * `retention_days` *(integer, default: `30`)*: Log retention period in days for `set_log_retention`.
  * `confirmation_token` *(string, default: `""`)*: Single-use token from `tuff_prepare_remediation` (required for live `streamable-http` runs).
  * `connection_id` *(integer, optional)*: Specific tenant `AwsConnection` ID.
* **Returns:**
  ```json
  {
    "dry_run": true,
    "status": "validated",
    "message": "Pre-flight check passed for stop_instance on i-0123456789abcdef0. No changes were made.",
    "action_type": "stop_instance",
    "resource_id": "i-0123456789abcdef0",
    "region": "us-east-1",
    "artifacts": {
      "cli_command": "aws ec2 stop-instances --instance-ids i-0123456789abcdef0 --region us-east-1",
      "terraform_diff": "...",
      "reversible": true,
      "summary": "Stop idle EC2 instance i-0123456789abcdef0 in us-east-1."
    }
  }
  ```

---

## 📋 Prompts & Resources

### Prompts
* `audit_cloud_costs(region="us-east-1")`: Predefined prompt workflow that runs `tuff_get_cost_waste_report`, aggregates wasted spend, and lists step-by-step savings opportunities.
* `audit_security_hardening(region="us-east-1")`: Predefined prompt workflow that triggers `tuff_get_security_risks` to surface exposed buckets, unprotected VPCs, and remediation steps.

### Resources
* `tuff://policies/read-only-iam`: Direct access to the official AWS IAM policy JSON document for read-only audits.

---

## 🔑 AWS Credential Resolution (No Raw Key Tool Args)

MCP tools **never** accept `aws_access_key` or `aws_secret_key` arguments. Resolution depends on transport mode:
- **Multi-Tenant `streamable-http` Mode:** Resolves strictly from the authenticated tenant's saved `AwsConnection` in the database and **requires a non-empty `external_id`** (fails closed otherwise). **Never** reads server environment credentials or ambient `boto3` credentials.
- **Local `stdio` Mode:**
  1. **Cross-Account IAM Role (`sts:AssumeRole`):** Uses `TUFF_AWS_ROLE_ARN` (and optionally `TUFF_AWS_EXTERNAL_ID`) from the environment or MCP client `"env"` block.
  2. **Ambient AWS Credentials:** Standard `boto3` credential chain (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`, AWS SSO, `~/.aws/credentials`, or instance/task role).
  3. **Region Resolution:** Tool `region` argument (default `"us-east-1"`), falling back to `AWS_REGION` / `AWS_DEFAULT_REGION`.

> [!TIP]
> If your workstation is already configured with AWS SSO or `~/.aws/credentials`, or if you configure `TUFF_AWS_ROLE_ARN` + `TUFF_AWS_EXTERNAL_ID`, you do not need to put static AWS access keys into any MCP client JSON file.

---

## 🗄️ Environment & Database Loading

Because MCP clients (Claude Desktop, Cursor, Windsurf) may launch `tuff-mcp` from any working directory, `mcp_server.py` resolves environment files relative to its own `backend/` directory:

1. **AI & App Settings (`backend/mcp_server.py`, `backend/ai_insights.py`):** Loads `backend/.env.local`, then `backend/.env` (without overriding variables passed in the MCP client JSON `"env"` block). OpenRouter ZDR is enforced; Groq fallback requires `TUFF_GROQ_ZDR_VERIFIED=true`.
2. **Database Persistence & RLS (`backend/db.py`):** Loads `backend/.env.local`, then `backend/.env`, then falls back to the repository root `.env` (e.g., `DATABASE_URL` created by `neon init`).
   - Every scan, confirmation, and remediation log call binds PostgreSQL RLS tenant context via `bind_rls_user(db, tenant_id)` (`local_stdio_user` in `stdio` mode, or the authenticated Bearer/Firebase UID in `streamable-http` mode).
   - If `DATABASE_URL` is unset outside production, `backend/db.py` falls back to `sqlite:///./tuff_local.db`.

---

## ⚙️ Client Configuration Guides

### 1. Claude Desktop

Add Tuff to your `claude_desktop_config.json`:
* **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
* **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`

#### Local `uvx` Configuration (Recommended)
```json
{
  "mcpServers": {
    "tuff": {
      "command": "uvx",
      "args": [
        "--from",
        "D:/Projects/Github/Tuff/backend",
        "tuff-mcp"
      ],
      "env": {
        "AWS_DEFAULT_REGION": "us-east-1"
      }
    }
  }
}
```
*(Replace `D:/Projects/Github/Tuff/backend` with `/absolute/path/to/Tuff/backend` on macOS/Linux, or omit `--from ...` once `tuff-mcp` is installed from PyPI. Optionally add `"TUFF_AWS_ROLE_ARN"` and `"TUFF_AWS_EXTERNAL_ID"` to `"env"`.)*

---

### 2. Cursor IDE

#### Option A: Project Configuration (`.cursor/mcp.json`)
Create `.cursor/mcp.json` in your repository root:
```json
{
  "mcpServers": {
    "tuff": {
      "command": "uvx",
      "args": [
        "--from",
        "./backend",
        "tuff-mcp"
      ],
      "env": {
        "AWS_DEFAULT_REGION": "us-east-1"
      }
    }
  }
}
```

#### Option B: Global Settings
1. Open **Settings** $\rightarrow$ **Features** $\rightarrow$ **MCP**.
2. Click **+ Add New MCP Server**.
3. Set **Type** to `command`.
4. Enter `uvx --from /absolute/path/to/Tuff/backend tuff-mcp`.

---

### 3. Claude Code CLI

Add the Tuff MCP server using the `claude mcp` CLI command:
```bash
claude mcp add tuff -- uvx --from /absolute/path/to/Tuff/backend tuff-mcp
```

---

### 4. Windsurf

Add Tuff to `~/.codeium/windsurf/mcp_config.json`:
```json
{
  "mcpServers": {
    "tuff": {
      "command": "uvx",
      "args": [
        "--from",
        "/absolute/path/to/Tuff/backend",
        "tuff-mcp"
      ],
      "env": {
        "AWS_DEFAULT_REGION": "us-east-1"
      }
    }
  }
}
```

---

## 🌐 Remote / Hosted `streamable-http` Mode (Bearer Authenticated)

Legacy unauthenticated `--transport sse` has been **removed** (passing `--transport sse` raises a `ValueError`). Remote deployments must use the authenticated **`streamable-http`** transport, which fails closed at startup unless `TUFF_MCP_BEARER_TOKEN` or `FIREBASE_PROJECT_ID` is configured:

```bash
export TUFF_MCP_BEARER_TOKEN="$(openssl rand -hex 32)"
# Optional: map static bearer token to a specific tenant ID (defaults to "mcp-local-user")
export TUFF_MCP_USER_ID="team-finops-agent"

uvx --from ./backend tuff-mcp --transport streamable-http --host 127.0.0.1 --port 8001
```

### Authentication, Multi-Tenancy, Quotas & Rate Limits
- `BearerAuthMiddleware` requires `Authorization: Bearer <token>` on every HTTP request and returns `401 Unauthorized` (`WWW-Authenticate: Bearer`) when missing or invalid.
- Supports either:
  1. Static `TUFF_MCP_BEARER_TOKEN` (**minimum 32 characters** — shorter tokens are rejected as weak) verified in constant time (`hmac.compare_digest`), mapped to `TUFF_MCP_USER_ID` (default `mcp-local-user`), or
  2. Cryptographically verified Firebase ID tokens (`check_revoked=True`, 5-min cache via `FIREBASE_PROJECT_ID`), scoping scans, connections, confirmations, and history to the caller's Firebase `uid`.
- `_tenant_context_middleware` binds the verified `uid` into `_current_tenant_id` and `_transport_mode="streamable-http"`, and DB sessions call `bind_rls_user(db, tenant_id)`.
- **Per-tenant rate limits (HTTP mode):** `tuff_audit_aws` (`10/60s`), `tuff_explain_finding` (`30/60s`), `tuff_get_least_privilege_iam_policy` (`60/60s`), `tuff_get_scan_history` (`30/60s`), `tuff_prepare_remediation` (`20/60s`), `tuff_remediate_resource` (`10/60s`).
- **AI quotas (HTTP mode):** Shares the single `ai_explanations_per_month` allowance (`free: 15`, `indie: 10,000`, `startup: 50,000`, `agency: 200,000`; legacy `pro` maps to `startup`).
- **Error sanitization:** Tool errors pass through `_ClientSafeError` and `redact_secrets_in_text` (`backend/redaction.py`) so stack traces, ARNs, webhook URLs, and tokens are never returned to MCP clients.

**Minimal cURL verification (unauthenticated rejected, authenticated accepted):**
```bash
# Returns 401 Unauthorized:
curl -i http://127.0.0.1:8001/mcp

# Authenticated Streamable HTTP MCP initialization:
curl -i -X POST http://127.0.0.1:8001/mcp \
  -H "Authorization: Bearer $TUFF_MCP_BEARER_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl-check","version":"1.0"}}}'
```

---

## 🔍 Verification with MCP Inspector

You can test and inspect all Tuff MCP tools, `ToolAnnotations`, prompts, and resources interactively using the official MCP Inspector:

```bash
npx @modelcontextprotocol/inspector uvx --from ./backend tuff-mcp
```

---

## 🔒 Security & Safety Controls

1. **Read-Only by Default (`--allow-write` Gate):** All 7 inspection/preparation tools declare `ToolAnnotations(readOnlyHint=True, destructiveHint=False)`. `tuff_remediate_resource` declares `ToolAnnotations(readOnlyHint=False, destructiveHint=True)`, defaults to `dry_run=True`, and refuses live mutations unless started with `--allow-write` or `TUFF_MCP_ALLOW_WRITE=true` (plus a single-use `confirmation_token` from `tuff_prepare_remediation` in HTTP mode).
2. **No Static AWS Key Arguments & Strict Multi-Tenancy:** Tools never accept `aws_access_key` or `aws_secret_key` parameters. In `streamable-http` mode, credentials come strictly from the caller's `AwsConnection` with a mandatory `external_id`—never server env or ambient AWS credentials.
3. **Authenticated Remote Transport:** Unauthenticated SSE is disabled; `streamable-http` enforces `BearerAuthMiddleware` with a `>=32`-char `TUFF_MCP_BEARER_TOKEN` or verified Firebase ID tokens, per-tenant rate limits, and shared monthly AI quotas.
4. **Execution & Tenant Audit Logging:** Live remediation actions, confirmation tokens, and scan summaries persist to PostgreSQL/SQLite scoped by `bind_rls_user(db, tenant_id)`.
5. **Sanitized Errors & Least-Privilege IAM:** All returned errors are secret-redacted. Read `tuff://policies/read-only-iam` or invoke `tuff_get_least_privilege_iam_policy(include_remediation=false)` for the exact minimal IAM policy.
