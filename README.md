# Tuff 🛡️

> **Zero-Custody Cloud Infrastructure & FinOps Analysis Engine**

Tuff connects to your AWS environment via short-lived cross-account IAM roles (`sts:AssumeRole` + `ExternalId`) to uncover cloud waste, generate Fix-as-a-PR Terraform & CLI remediations, harden IAM policies, and deliver Zero Data Retention (ZDR) AI insights—without ever storing static AWS access keys.

[<img width="1000" height="500" alt="EDIT-Screenshot 2026-06-05 174329" src="https://github.com/user-attachments/assets/b9cf7831-7ef8-4775-a152-8138d8f6f6fb" />](https://youtu.be/WhWnkBHnzdY)
<p align="center">
  <em>Click the Image to watch the full demonstration.</em>
</p>

## ✨ Features

- **12 AWS Service Scanners:** Read-only audits across **EC2** (idle, stopped, rightsizing candidates, and ASG guards), **EBS** (unattached volumes and `gp2`→`gp3` online migration), **S3** (public access exposure & hardening), **VPC** (unused VPCs and dangling dependencies), **RDS** (idle DB instances), **NAT Gateways**, **Elastic IPs**, **Aged EBS Snapshots**, **Idle Load Balancers (ELB/ALB/NLB)**, **CloudWatch Logs** (unbounded retention), **Security Groups** (open `0.0.0.0/0` and `::/0` SSH/RDP, DB/cache ports, and all-traffic ingress with `revoke_sg_ingress` remediation), and **Idle AI Endpoints** (zero-invocation SageMaker real-time endpoints and Bedrock provisioned model throughputs with CloudWatch checks). Pricing uses the free, 7-day-cached AWS Price List API (`backend/aws_pricing.py`) — never paid Cost Explorer.
- **Zero-Custody AWS Onboarding & Multi-Account Workspaces (`sts:AssumeRole` + `ExternalId`):** Server-generated per-tenant `ExternalId` with one-click AWS CloudFormation Quick-Create and Terraform module (`terraform_module`) via `GET /api/aws/onboarding`, multi-account role connection management (`POST /api/aws/connection`, `POST /api/aws/connection/{connection_id}/default`, `DELETE /api/aws/connection/{connection_id}`), per-connection SNS webhook tokens (`POST /api/aws/connection/{connection_id}/webhook-token`), and per-tier AWS account quotas (`TIER_ENTITLEMENTS`)—no static AWS access keys stored in the database or browser bundle.
- **Scan-over-Scan Security Drift & Agency Portfolio Rollup:** Compares consecutive scans (`GET /api/scans/drift`, Indie+) to surface newly introduced findings, resolved findings, security posture drift (S3, Security Groups, IAM), and monthly waste deltas (`waste_delta`). Agency plans also get cross-account portfolio summaries (`GET /api/portfolio/summary`).
- **Fail-Closed ZDR LLM Routing, Pseudonymization & No-AI Mode:** Enforces Zero Data Retention on OpenRouter (`zdr: true`, `data_collection: "deny"`). Groq fallback is **fail-closed** and disabled unless `TUFF_GROQ_ZDR_VERIFIED=true`. Strips tags and pseudonymizes ARNs, resource IDs, IPv4/IPv6 addresses, AWS account IDs, and secret values (`backend/redaction.py`) before inference, and supports a deterministic **No-AI mode** (`use_ai=false`) that costs 0 quota.
- **CloudTrail Least-Privilege IAM + Access Analyzer:** Synthesizes minimal IAM policies from CloudTrail `lookup_events` history (`POST /api/iam/least-privilege`, Startup+) and validates them with AWS IAM Access Analyzer (`validate_policy`).
- **Safe Fix-as-a-PR Proposals & Gated Remediation:** Deterministic Terraform HCL diffs and AWS CLI remediation commands for every finding. GitHub PRs (`POST /api/integrations/github/pr`, Startup+) open safe Markdown proposals under `.tuff/remediations/*.md` rather than mutating live `.tf` files directly. Live mutations require single-use 5-minute confirmation tokens (`POST /api/execute/confirm`), async polling for `scale_instance` (`202` + `GET /api/execute/jobs/{job_id}`), and `TUFF_ALLOW_LIVE_DESTRUCTIVE=true` + Startup+ tier + typed `confirm_resource_id` for destructive actions (including `release_eip`).
- **Scheduled Scans & Encrypted Notifications (Slack, Discord, Email):** Manage daily/weekly schedules (`/api/schedules`, Indie+, triggered via `.github/workflows/scheduled-scans.yml`), register SSRF-safe Slack, Discord, and Resend email channels (`/api/integrations/notifications`) encrypted at rest with HKDF-SHA256 + AES-256-GCM (`v3.` envelopes in `backend/crypto.py`), and dispatch drift digests.
- **White-Label Audit Reports:** Export audit summaries in JSON, Markdown (pipe-escaped), or HTML (`Content-Security-Policy` + `Content-Disposition: attachment`) via `GET /api/reports/audit` (Startup+; custom `brand_name`/`logo_url` Agency).
- **Security & Trust Pack (`/security`):** Dedicated transparency page detailing zero-custody architecture, read-only defaults, ZDR AI routing, sub-processor isolation, and liability terms.
- **8-Tool Multi-Tenant MCP Server (`uvx tuff-mcp`):** Model Context Protocol server (`uvx --from ./backend tuff-mcp` or `uvx tuff-mcp`) covering all 12 AWS service scopes and 12 remediation actions (including `delete_rds` and `revoke_sg_ingress`), adding `tuff_prepare_remediation` for single-use confirmation tokens. Read-only by default (`--allow-write` opt-in), with per-tenant `AwsConnection` + mandatory `external_id`, rate limits, AI quotas, sanitized errors, and `>=32`-char `TUFF_MCP_BEARER_TOKEN` in `streamable-http` mode.
- **Responsive Light & Dark UI:** System-aware light/dark theme switching (`ThemeProvider` / `ThemeToggle`) across landing, auth, `/security`, and dashboard views, with compressed WebP background assets.

## 💳 Pricing (2026 Plans)

PayPal handles USD subscriptions. Razorpay handles INR subscriptions. Both support monthly and yearly billing.

| Plan | USD (Monthly / Yearly) | INR (Monthly / Yearly) | Highlights |
| --- | --- | --- | --- |
| **Free / Local MCP** | `$0` | `₹0` | 1 AWS account, manual scans across 12 AWS services, 15 AI explanations/mo, CLI & Terraform Fix-as-a-PR diffs, unlimited local `uvx tuff-mcp` |
| **Indie / Builder** | `$19/mo` · `$190/yr` | `₹999/mo` · `₹9,999/yr` | Up to 3 AWS accounts, drift history, alerts, scheduled scans, Slack/Discord/Email notifications, 10,000 AI explanations/mo |
| **Startup / Team** | `$49/mo` · `$490/yr` | `₹2,999/mo` · `₹29,999/yr` | Up to 10 AWS accounts, 50,000 AI explanations/mo, destructive remediation (gated), GitHub Fix-as-a-PR proposals, CloudTrail least-privilege IAM + Access Analyzer, audit exports |
| **Agency / Consultant** | `$129/mo` · `$1,290/yr` | `₹7,999/mo` · `₹79,999/yr` | Up to 25 client AWS accounts, 200,000 AI explanations/mo, white-label HTML/JSON/Markdown reports, cross-account portfolio rollup |

## 🚀 Quick Start

### 1. Backend Setup
```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env       # Configure DATABASE_URL, FIREBASE_PROJECT_ID, TUFF_AWS_ACCOUNT_ID, & AI/billing keys
uvicorn app:app --reload
```
*Note: The backend loads `backend/.env.local`, then `backend/.env`, then falls back to the repository root `.env` (for example, `DATABASE_URL` written by `neon init`).*

### 2. Frontend Setup
```bash
cp .env.example .env.local # Configure NEXT_PUBLIC_API_URL, Firebase credentials
npm install
npm run dev
```
*Frontend runs on `http://localhost:3000` | Trust Pack at `http://localhost:3000/security` | Backend API runs on `http://localhost:8000`*

### 3. One-Command MCP Server (AI Assistants / Cursor / Claude Desktop)
```bash
# Run directly from the repository with uvx (read-only by default):
uvx --from ./backend tuff-mcp

# Or once published to PyPI:
uvx tuff-mcp

# Opt in to live AWS mutations (otherwise dry-run / Fix-as-a-PR artifacts only):
uvx --from ./backend tuff-mcp --allow-write

# Or run Bearer-authenticated streamable-http transport on port 8001 (32+ char token):
TUFF_MCP_BEARER_TOKEN="$(openssl rand -hex 32)" uvx --from ./backend tuff-mcp --transport streamable-http --port 8001
```
*See [MCP_SETUP.md](MCP_SETUP.md) for Claude Desktop, Cursor, Claude Code, Windsurf, `ToolAnnotations`, and `streamable-http` configuration instructions.*

## 🛠️ Tech Stack

- **Frontend:** Next.js, React, TypeScript, Tailwind CSS, Firebase Auth, Vitest (`npm run test:unit`)
- **Backend:** Python 3.11+ (`.python-version`), FastAPI, SQLAlchemy, Alembic (`0001_baseline`–`0004_scan_schedule_leases`), `psycopg[binary]` v3, PostgreSQL (Neon Serverless PostgreSQL with Row-Level Security & non-owner `tuff_app` role; local SQLite fallback)
- **Cloud, Security & Observability:** AWS SDK (Boto3 STS `AssumeRole`, CloudTrail, IAM Access Analyzer, free cached Price List API), HKDF + AES-256-GCM (`v3.`), SSRF-pinned egress, fail-closed ZDR AI (OpenRouter ZDR / opt-in Groq ZDR), Upstash Redis REST rate limiting, Sentry, Resend Email, Cloudflare Turnstile, structured JSON logging
- **Billing:** PayPal Subscriptions (USD) and Razorpay Subscriptions (INR)
- **Tooling, Deployment & CI:** `uv` / `uvx` (`backend/pyproject.toml`), `backend/Dockerfile`, `render.yaml`, `.nvmrc`, Neon CLI (`neon.ts`), GitHub Actions (`ci.yml`, `scheduled-scans.yml`, `db-backup.yml`, `neon-pr-branch.yml`)

## Documentation

- [SETUP.md](SETUP.md) — Production deployment (`Dockerfile`, `render.yaml`), env vars, Alembic migrations, `tuff_app` RLS role, billing webhooks, `TUFF_ALLOW_LIVE_DESTRUCTIVE`, CI/CD, and Better Stack / Sentry / Upstash / Resend / Turnstile setup
- [MCP_SETUP.md](MCP_SETUP.md) — 8-tool `uvx tuff-mcp` server, `tuff_prepare_remediation`, `--allow-write` gate, multi-tenant `streamable-http` transport, and `>=32`-char `TUFF_MCP_BEARER_TOKEN`
- [docs/API.md](docs/API.md) — FastAPI REST endpoint schemas, auth headers, response payloads, error codes, and cURL examples

---
*Proprietary License - See [LICENSE](LICENSE) for details.*
