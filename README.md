# Tuff 🛡️

> **Zero-Custody Cloud Infrastructure & FinOps Analysis Engine**

Tuff connects to your AWS environment via short-lived cross-account IAM roles (`sts:AssumeRole` + `ExternalId`) to uncover cloud waste, generate Fix-as-a-PR Terraform & CLI remediations, harden IAM policies, and deliver Zero Data Retention (ZDR) AI insights—without ever storing static AWS access keys.

[<img width="1000" height="500" alt="EDIT-Screenshot 2026-06-05 174329" src="https://github.com/user-attachments/assets/b9cf7831-7ef8-4775-a152-8138d8f6f6fb" />](https://youtu.be/WhWnkBHnzdY)
<p align="center">
  <em>Click the Image to watch the full demonstration.</em>
</p>

## ✨ Features

- **12 AWS Service Scanners:** Read-only audits across **EC2** (idle, stopped, and rightsizing candidates), **EBS** (unattached volumes), **S3** (public access exposure), **VPC** (unused VPCs and dangling dependencies), **RDS** (idle DB instances), **NAT Gateways**, **Elastic IPs**, **Aged EBS Snapshots**, **Idle Load Balancers (ELB/ALB/NLB)**, **CloudWatch Logs** (unbounded retention), **Security Groups** (open `0.0.0.0/0` and `::/0` SSH/RDP/all-traffic ingress with `revoke_sg_ingress` remediation), and **Idle AI Endpoints** (zero-invocation SageMaker real-time endpoints and active Bedrock provisioned model throughputs).
- **Zero-Custody AWS Onboarding & Multi-Account Workspaces (`sts:AssumeRole` + `ExternalId`):** Server-generated per-tenant `ExternalId` with one-click AWS CloudFormation Quick-Create (`GET /api/aws/onboarding`), multi-account role connection management (`POST /api/aws/connection`, `POST /api/aws/connection/{connection_id}/default`, `DELETE /api/aws/connection/{connection_id}`), and per-tier AWS account quotas (`TIER_ENTITLEMENTS`)—no static AWS access keys stored in the database or browser bundle.
- **Scan-over-Scan Security Drift & Cost Delta Engine:** Compares consecutive scans (`GET /api/scans/drift`) to surface newly introduced findings, resolved findings, security posture drift (S3, Security Groups, IAM), and monthly waste deltas (`waste_delta`).
- **ZDR LLM Routing, Pseudonymization & No-AI Mode:** Enforces Zero Data Retention on OpenRouter (`zdr: true`, `data_collection: "deny"`) with Groq ZDR fallback, strips tags and pseudonymizes ARNs, resource IDs, IPv4 addresses, and AWS account IDs before inference, and supports a deterministic **No-AI mode** (`use_ai=false`) that costs 0 credits.
- **CloudTrail Least-Privilege IAM + Access Analyzer:** Synthesizes minimal IAM policies from CloudTrail `lookup_events` history (`POST /api/iam/least-privilege`) and validates them with AWS IAM Access Analyzer (`validate_policy`).
- **Fix-as-a-PR Terraform & CLI Diffs:** Deterministic Terraform HCL diffs and AWS CLI remediation commands for every finding, with direct GitHub Pull Request creation (`POST /api/integrations/github/pr`) and a `TUFF_ALLOW_LIVE_DESTRUCTIVE=false` safety gate.
- **Slack & Discord Drift Digests:** Configure outbound Slack and Discord webhook channels (`/api/integrations/notifications`) and dispatch scan + drift summaries (`/api/integrations/notifications/digest`).
- **White-Label Audit Reports:** Export audit summaries in JSON, Markdown, or HTML with custom agency branding and account alias labeling (`GET /api/reports/audit?brand_name=...&account_alias=...`).
- **Security & Trust Pack (`/security`):** Dedicated transparency page detailing zero-custody architecture, read-only defaults, ZDR AI routing, sub-processor isolation, and liability terms.
- **One-Command Local MCP Server (`uvx tuff-mcp`):** 7-tool Model Context Protocol server (`uvx --from ./backend tuff-mcp` or `uvx tuff-mcp`) covering all 12 AWS service scopes (including `sg` and `ai`) and 11 remediation actions (including `revoke_sg_ingress`) for Claude Desktop, Cursor, Claude Code, and Windsurf—read-only by default (`--allow-write` opt-in) with `ToolAnnotations` and Bearer-authenticated `streamable-http` transport.
- **Responsive Light & Dark UI:** System-aware light/dark theme switching (`ThemeProvider` / `ThemeToggle`) across landing, auth, `/security`, and dashboard views.

## 💳 Pricing (2026 Plans)

Global USD billing is powered by **Dodo Payments (Merchant of Record)** and India INR/UPI billing by **Razorpay**:

| Plan | USD (Monthly / Yearly) | INR (Monthly / Yearly) | Highlights |
| --- | --- | --- | --- |
| **Free / Local MCP** | `$0` | `₹0` | 1 AWS account, manual scans across 12 AWS services, 15 AI explanations/mo, CLI & Terraform Fix-as-a-PR diffs, unlimited local `uvx tuff-mcp` |
| **Indie / Builder** | `$19/mo` · `$190/yr` | `₹999/mo` · `₹9,999/yr` | Up to 3 AWS accounts, daily automated scans, Slack & Discord waste alerts, unlimited ZDR AI analysis, 90-day history |
| **Startup / Team** | `$49/mo` · `$490/yr` | `₹2,999/mo` · `₹29,999/yr` | Up to 10 AWS accounts, 5 team seats, GitHub Fix-as-a-PR automation, CloudTrail least-privilege IAM + Access Analyzer, 1-year audit trail |
| **Agency / Consultant** | `$129/mo` · `$1,290/yr` | `₹7,999/mo` · `₹79,999/yr` | Up to 25 client AWS accounts, client-isolated workspaces (RLS), white-label Agency PDF/HTML/Markdown audit reports, everything in Startup |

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
cp .env.example .env.local # Configure NEXT_PUBLIC_API_URL, Firebase credentials, & optional Razorpay key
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

# Or run Bearer-authenticated streamable-http transport on port 8001:
TUFF_MCP_BEARER_TOKEN="your-secret-token" uvx --from ./backend tuff-mcp --transport streamable-http --port 8001
```
*See [MCP_SETUP.md](MCP_SETUP.md) for Claude Desktop, Cursor, Claude Code, Windsurf, `ToolAnnotations`, and `streamable-http` configuration instructions.*

## 🛠️ Tech Stack

- **Frontend:** Next.js, React, TypeScript, Tailwind CSS, Firebase Auth
- **Backend:** Python 3.11+, FastAPI, PostgreSQL (Neon Serverless PostgreSQL with Row-Level Security & local SQLite fallback), SQLAlchemy
- **Cloud & Security:** AWS SDK (Boto3 STS `AssumeRole`, CloudTrail, IAM Access Analyzer), Zero Data Retention AI (OpenRouter ZDR / Groq ZDR)
- **Billing:** Dodo Payments (Global USD MoR) & Razorpay (India INR/UPI)
- **Tooling & CI:** `uv` / `uvx` (`backend/pyproject.toml`), Neon CLI config (`neon.ts`), GitHub Actions (`.github/workflows/ci.yml`)

## Documentation

- [SETUP.md](SETUP.md) — Production deployment, environment variables, Dodo/Razorpay webhooks, `TUFF_ALLOW_LIVE_DESTRUCTIVE`, and PostgreSQL RLS setup
- [MCP_SETUP.md](MCP_SETUP.md) — `uvx tuff-mcp` (`backend/pyproject.toml`), `--allow-write` gate, `ToolAnnotations`, and Bearer-authenticated `streamable-http` transport
- [docs/API.md](docs/API.md) — FastAPI REST endpoint schemas, auth headers, response payloads, error codes, and cURL examples

---
*Proprietary License - See [LICENSE](LICENSE) for details.*
