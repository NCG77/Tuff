# Production Setup Guide

## Overview
This guide explains how to set up the TUFF project for both development and production environments.

## Project Structure
- **Frontend**: Next.js application in the root directory
- **Backend**: FastAPI Python application in the `backend/` directory

## Prerequisites
- Node.js 20+ (pinned in `.nvmrc`)
- Python 3.11+ (pinned in `.python-version`, required by `backend/pyproject.toml` and CI)
- PostgreSQL database (Neon Serverless PostgreSQL recommended, local PostgreSQL, or automatic local SQLite fallback in `development`/`test` when `DATABASE_URL` is unset)
- AWS Account with appropriate permissions

## Frontend Setup

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment Variables

Create a `.env.local` file in the root directory using `.env.example` as a template:

```bash
# Copy the example
cp .env.example .env.local

# Edit with your values
```

**Required & Key Variables:**
- `NEXT_PUBLIC_API_URL` - Backend API URL (default: `http://localhost:8000`)
- `NEXT_PUBLIC_FIREBASE_API_KEY`, `NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN`, `NEXT_PUBLIC_FIREBASE_PROJECT_ID`, `NEXT_PUBLIC_FIREBASE_STORAGE_BUCKET`, `NEXT_PUBLIC_FIREBASE_MESSAGING_SENDER_ID`, `NEXT_PUBLIC_FIREBASE_APP_ID` - Firebase web app config

> **Zero-Custody AWS Onboarding:** Tuff connects to AWS using Cross-Account IAM Roles (`sts:AssumeRole` + server-generated per-tenant `ExternalId`) over HTTPS. Client-side symmetric encryption (`NEXT_PUBLIC_ENCRYPTION_KEY`) has been completely removed so no static AWS credentials are ever stored in the browser bundle or browser storage.

### 3. Development
```bash
npm run dev
```
Access at: http://localhost:3000

### 4. Production Build
```bash
npm run build
npm start
```

## Backend Setup

### 1. Create Virtual Environment
```bash
cd backend
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS/Linux
source .venv/bin/activate
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure Environment Variables

Create `.env` file in the `backend/` directory using `.env.example` as a template:

```bash
# Copy the example
cp .env.example .env

# Edit with your values
```

**Key Variables:**
- `ENVIRONMENT` - Defaults **fail-closed to `production`**. Set explicitly to `development` or `test` only for local dev/CI. Production requires HTTPS `FRONTEND_URL` (no wildcards), valid `FIREBASE_PROJECT_ID`, non-SQLite `DATABASE_URL`, disables `/docs`, and rejects plaintext raw AWS access keys.
- `FIREBASE_PROJECT_ID` - Firebase project ID (required to verify user ID tokens with `check_revoked=True` and a 5-minute verified-token cache; startup fails closed in `production` if missing/placeholder)
- `DATABASE_URL` - PostgreSQL connection string routed through `psycopg[binary]` v3 (`postgresql+psycopg://`). In production, connect as the non-owner DML-only `tuff_app` role (Neon Serverless PostgreSQL recommended with `?sslmode=require`). SQLite fallback (`sqlite:///./tuff_local.db`) is allowed only outside production.
- `DATABASE_URL_UNPOOLED` - Direct unpooled owner URL used **only** by Alembic migrations (`alembic upgrade head`), `provision_db_roles.sql`, and backups (`.github/workflows/db-backup.yml`). Optional Neon CLI metadata (`NEON_BRANCH`, `NEON_BRANCH_ID`, `NEON_FUNCTION_HOST_SUFFIX`) also belongs in `backend/.env`.
- `TUFF_AWS_ACCOUNT_ID` - Tuff's 12-digit AWS Account ID trusted by customer Cross-Account IAM Role Trust Policies (`sts:AssumeRole` + per-tenant `ExternalId`). Must be a valid non-placeholder 12-digit ID (not `000000000000`); otherwise `GET /api/aws/onboarding` returns `tuff_aws_account_id: ""` and `onboarding_configured: false`.
- `TUFF_CFN_TEMPLATE_URL` - Optional hosted S3 URL for the AWS CloudFormation Quick-Create onboarding template. Required (alongside a valid `TUFF_AWS_ACCOUNT_ID`) for `GET /api/aws/onboarding` to set `onboarding_configured: true` and populate `quick_create_url`; otherwise `quick_create_url` is `""`.
- `TUFF_ALLOW_LIVE_DESTRUCTIVE` - Safety gate for live destructive remediations (`false` by default; see [Safety Gates](#live-destructive-remediation-gate-tuff_allow_live_destructive)).
- `TUFF_ENABLE_LIVE_PRICING` - When `true`, fetches live regional pricing from the free AWS Price List API (`pricing:GetProducts`), cached 7 days in `aws_price_cache` (`backend/aws_pricing.py`). Defaults to `false` (offline reference prices). Never calls paid Cost Explorer.
- `OPENROUTER_API_KEY` / `GROQ_API_KEY` - AI provider key(s). OpenRouter requests enforce `provider: {"zdr": true, "data_collection": "deny"}`.
- `TUFF_GROQ_ZDR_VERIFIED` - Fail-closed ZDR gate (`false` by default). Groq fallback is **disabled** unless Zero Data Retention is verified in the Groq Console and this flag is explicitly set to `true`.
- `TUFF_SECRET_ENCRYPTION_KEY` - 32+ char secret (minimum 16 enforced) for HKDF-SHA256 + AES-256-GCM (`v3.`) encryption of stored notification webhook URLs and emails (`backend/crypto.py`). Generate with `openssl rand -hex 32`.
- `ENCRYPTION_KEY` - Optional/legacy backend-only AES key (16+ chars) retained only to decrypt existing `v2.` envelopes.
- `TUFF_ADMIN_SECRET` - Admin/cron secret required in the `X-Tuff-Admin-Secret` header for `GET /api/admin/billing/health` and `POST /api/internal/scheduled-scans/run`.
- `RAZORPAY_KEY_ID` / `RAZORPAY_KEY_SECRET` / `RAZORPAY_WEBHOOK_SECRET` - Backend credentials and HMAC-SHA256 webhook secret for INR subscriptions (`rzp_live_` or `rzp_test_`). Frontend receives only the public key ID during checkout.
- `PAYPAL_MODE` / `PAYPAL_CLIENT_ID` / `PAYPAL_CLIENT_SECRET` / `PAYPAL_WEBHOOK_ID` / `PAYPAL_PRODUCT_ID` - Backend credentials for USD subscriptions (optional legacy `PAYPAL_PLAN_<TIER>_<CYCLE>` fallback when `PAYPAL_PRODUCT_ID` is unset).
- `TUFF_MCP_ALLOW_WRITE` - MCP server mutation gate (`false` by default; `true` or `--allow-write` required for live MCP remediations).
- `TUFF_MCP_BEARER_TOKEN` - Shared bearer token for MCP `streamable-http` transport (**minimum 32 characters**; weak tokens are rejected). Pair optionally with `TUFF_MCP_USER_ID`.
- `UPSTASH_REDIS_REST_URL` / `UPSTASH_REDIS_REST_TOKEN` - Optional Upstash Redis REST credentials for restart-safe distributed sliding-window rate limits (`backend/rate_limit_store.py`), with thread-safe in-memory fallback.
- `SENTRY_DSN` - Optional Sentry DSN (`send_default_pii=False`, secrets scrubbed via `backend/redaction.py`).
- `RESEND_API_KEY` / `RESEND_FROM_EMAIL` - Optional Resend API credentials for email notification digests/alerts (`backend/email_service.py`).
- `TURNSTILE_SECRET_KEY` - Optional Cloudflare Turnstile secret for bot verification (`backend/turnstile.py`; fails closed in production when unset).
- `LOG_FORMAT` / `LOG_LEVEL` - Controls structured logging (`backend/logging_config.py`): defaults to single-line JSON with `request_id` outside `development`/`test` and readable text in dev.
- `BACKEND_HOST` / `BACKEND_PORT` - Server bind host/port (defaults: `127.0.0.1` / `8000`; use `0.0.0.0` in containers).
- `FRONTEND_URL` - Comma-separated list of exact allowed CORS origins and checkout `return_url` base (default: `http://localhost:3000`; wildcards are rejected).
- `X-Tuff-Webhook-Token` (per-connection token generated via `POST /api/aws/connection/{id}/webhook-token`) - Authenticates `/api/webhooks/aws` EventBridge/SNS deliveries with SNS X.509 signature + strict `SigningCertURL` + `TopicArn` verification (`backend/sns_verify.py`). Replaces legacy global `AWS_WEBHOOK_SECRET` and `?user_id=` queries.

**Environment File Loading Order:**
`backend/db.py`, `backend/app.py`, `backend/security.py`, and `backend/apply_rls.py` call `load_dotenv()` without overriding existing environment variables, giving precedence in this order:
1. Process/host environment variables (e.g., Render, Docker, GitHub Actions)
2. `backend/.env.local` (local overrides)
3. `backend/.env` (primary backend configuration)
4. Root `.env` (fallback populated by `neon init`)

*Note: `backend/ai_insights.py` and `backend/mcp_server.py` (before importing `db`) only load `backend/.env.local` and `backend/.env`. Keep `GROQ_API_KEY`, `OPENROUTER_API_KEY`, and `TUFF_MCP_BEARER_TOKEN` in `backend/.env` or `backend/.env.local`.*

### 4. Development
```bash
uvicorn app:app --reload
```
Access at: http://localhost:8000

### 5. Production
```bash
uvicorn app:app --host 0.0.0.0 --port 8000 --workers 4
```

## Environment-Specific Configuration

### Development
```env
# Frontend
NEXT_PUBLIC_API_URL=http://localhost:8000

# Backend
ENVIRONMENT=development
FRONTEND_URL=http://localhost:3000
```

### Production
```env
# Frontend
NEXT_PUBLIC_API_URL=https://api.yourdomain.com

# Backend
ENVIRONMENT=production
FRONTEND_URL=https://yourdomain.com
BACKEND_HOST=0.0.0.0
BACKEND_PORT=8000
```

## Database Setup

### Neon Serverless PostgreSQL (Recommended)
Neon scales compute to zero when idle and automatically wakes on the first query (no permanent project pausing).

**Option A — Neon Console:**
1. Create a free account and project at https://neon.tech
2. Click **Connect** and copy the PostgreSQL connection string (including `?sslmode=require`)
3. Set `DATABASE_URL` in `backend/.env` (and in your backend host's environment variables, e.g. Render):
   ```env
   DATABASE_URL=postgresql://neondb_owner:your_password@ep-your-endpoint.region.aws.neon.tech/neondb?sslmode=require
   ```

**Option B — Neon CLI (`neon.ts`):**
The repository includes `neon.ts` (`@neon/config` and `@neon/env`) with `auth: false` and a 7-day branch TTL (`ttl: "7d"`) for new non-default branches created via `neon checkout <name>`. Running `neon init` writes `DATABASE_URL` and optional Neon CLI variables (`DATABASE_URL_UNPOOLED`, `NEON_BRANCH`, `NEON_BRANCH_ID`, `NEON_FUNCTION_HOST_SUFFIX`) to the root `.env` and stores local CLI state in `.neon` (gitignored). Move those variables into `backend/.env` alongside the other backend settings; if left in the root `.env`, `backend/db.py`, `backend/app.py`, `backend/security.py`, and `backend/apply_rls.py` still load it as a fallback.

**Connection & Cold-Wake Behavior (`backend/db.py`):**
- Uses a single PostgreSQL driver: `psycopg[binary]` v3 (`postgresql+psycopg://`). `normalize_database_url()` converts `postgres://` and `postgresql://` URIs to `postgresql+psycopg://`, appends `sslmode=require` for non-local hosts if missing, warns on `:6543` transaction pooler ports, and falls back to `sqlite:///./tuff_local.db` only when `DATABASE_URL` is unset outside production.
- `build_engine_options()` configures `pool_pre_ping=True`, `connect_timeout=15`, `pool_size=5`, `max_overflow=10`, `pool_recycle=180` (under Neon's 5-minute idle suspend), `pool_timeout=30`, and sets `prepare_threshold=None` on Neon `-pooler` hostnames.
- Because Neon `-pooler` (PgBouncer) rejects libpq startup `options` parameters, `statement_timeout=30000` is applied as a transaction-local `set_config('statement_timeout', '30000', true)` on each top-level PostgreSQL transaction rather than at connection startup.
- `init_db()` retries transient `OperationalError` failures up to 3 times (`1.5s * attempt`) during Neon serverless compute cold-wake.
- `ensure_db_initialized()` provides thread-safe lazy/deferred schema initialization (`max_retries=2`, `retry_delay=0.5s`) and is invoked automatically by `get_db()` if startup initialization failed while the database was waking up; failures are logged with `redact_db_credentials()`.

### Local PostgreSQL
```bash
# Create database
createdb tuff

# Set connection string
DATABASE_URL=postgresql+psycopg://user:password@localhost:5432/tuff
```

### Alembic Migrations, Least-Privilege `tuff_app` Role & RLS
Schema migrations are managed with Alembic (`backend/migrations/`):
- `0001_baseline` — Baseline schema for pre-launch tables
- `0002_rls_and_roles` — PostgreSQL RLS policies and 4 `SECURITY DEFINER` webhook lookup functions (`lookup_webhook_token`, `lookup_subscription_owner`, `lookup_paypal_subscription_owner`, `lookup_order_owner`)
- `0003_saas_launch_tables` — Launch columns, indexes, constraints, and RLS policies for `aws_webhook_events`, `action_confirmations`, `remediation_jobs`, `scan_schedules`, plus the global `aws_price_cache` table
- `0004_scan_schedule_leases` — Adds `lease_owner`, `lease_expires_at`, and `ix_scan_schedules_lease_expires_at` on `scan_schedules` for atomic lease-based concurrent execution

Run migrations using the **unpooled owner** URL (`DATABASE_URL_UNPOOLED`), then provision the non-owner DML-only `tuff_app` runtime role:
```bash
cd backend
alembic upgrade head
psql "$DATABASE_URL_UNPOOLED" -v ON_ERROR_STOP=1 -f scripts/provision_db_roles.sql
# Set a strong password out-of-band and point runtime DATABASE_URL at tuff_app:
# ALTER ROLE tuff_app WITH PASSWORD '<generated-secret>';
```

To apply, verify, or revert RLS policies directly across all 13 tenant-scoped tables (`user_subscriptions`, `payment_orders`, `alert_configs`, `triggered_alerts`, `infrastructure_logs`, `execution_logs`, `action_logs`, `aws_connections`, `notification_channels`, `action_confirmations`, `remediation_jobs`, `scan_schedules`, and `aws_webhook_events` — `aws_price_cache` is intentionally excluded as a global cache):
```bash
cd backend
python apply_rls.py --apply
python apply_rls.py --verify
# Roll back if needed:
python apply_rls.py --revert
```

**How RLS Context Works (`app.current_user_id`):**
- Policies use `USING (user_id = NULLIF(current_setting('app.current_user_id', true), ''))` and matching `WITH CHECK` — compatible with plain PostgreSQL and Neon without Supabase's `auth.uid()`.
- `bind_rls_user(db, user_id)` in `backend/db.py` binds the tenant UID to the session and automatically re-applies transaction-local `set_config('app.current_user_id', :uid, true)` (plus `statement_timeout` on `-pooler`) on each top-level PostgreSQL transaction. It is a safe no-op on SQLite.
- Connecting runtime traffic as `tuff_app` (`NOSUPERUSER`, `NOBYPASSRLS`, DML-only) ensures PostgreSQL enforces RLS on every query while DDL stays restricted to migrations.

### Data Retention Pruning
Run `backend/scripts/prune_retention.py` to inspect or remove expired rows (defaults to `--dry-run`; pass `--apply` to delete):
```bash
python backend/scripts/prune_retention.py           # dry-run counts
python backend/scripts/prune_retention.py --apply   # delete expired rows
```
Default windows: `infrastructure_logs` (90d), `execution_logs` (180d), `triggered_alerts` (90d), `payment_webhook_events` (90d), `aws_webhook_events` (30d), `action_confirmations` (1d past `expires_at`).

## Billing Webhooks & Safety Gates

### Razorpay subscriptions

1. Enable Razorpay Subscriptions for INR. Use a separate database and API credentials for test and live modes.
2. Configure all three `RAZORPAY_*` values from `backend/.env.example` in the backend. Generate a separate random webhook secret. The frontend gets the public key ID from authenticated checkout. Keep both secrets server-side.
3. In the same dashboard mode, register `https://YOUR-API-HOST/api/webhooks/razorpay` with that webhook secret. Subscribe to all subscription events, especially `subscription.charged`, `subscription.activated`, `subscription.pending`, `subscription.halted`, `subscription.paused`, `subscription.resumed`, `subscription.cancelled` and `subscription.completed`. Use a public HTTPS tunnel for local test delivery. Keep order.paid and payment.captured for outstanding legacy orders.
4. Restart the backend with schema creation permissions. It adds billing columns and caches plans in `razorpay_plans`. A plan is created on first checkout for each tier, cycle, currency, amount and key ID. No manual plan IDs are required.
5. Test both INR billing cycles, verify webhook delivery and cancel from Manage billing. Checkout expires after 30 minutes. Subscriptions run for up to 120 monthly or 10 yearly charges. The signed callback and webhooks reconcile Razorpay's paid count under a row lock. Access lasts through the paid period. Plan changes require waiting until the previous subscription ends.

### PayPal USD subscriptions

1. In the [PayPal Developer Dashboard](https://developer.paypal.com/dashboard/applications/), open Apps & Credentials and create or select a REST app. Start in Sandbox with a separate database. Use Live with your receiving-enabled PayPal Business account for production.
2. In the same PayPal mode, create or reuse the Tuff subscription product. Set `PAYPAL_PRODUCT_ID` to its product ID, for example `tuff-cloud`. Tuff reuses a matching active plan with the expected name and terms or creates one on first checkout. Existing subscriptions keep their original PayPal plan IDs.

   | Tuff tier | Monthly | Yearly |
   | --- | ---: | ---: |
   | Indie | $19 | $190 |
   | Startup | $49 | $490 |
   | Agency | $129 | $1,290 |

   The older `PAYPAL_PLAN_<TIER>_<CYCLE>` values still work when `PAYPAL_PRODUCT_ID` is unset.

3. Add a webhook to the same REST app with the URL `https://tuff-gwuw.onrender.com/api/webhooks/paypal` for production. Select:

   - `PAYMENT.SALE.COMPLETED`
   - `BILLING.SUBSCRIPTION.ACTIVATED`
   - `BILLING.SUBSCRIPTION.UPDATED`
   - `BILLING.SUBSCRIPTION.SUSPENDED`
   - `BILLING.SUBSCRIPTION.CANCELLED`
   - `BILLING.SUBSCRIPTION.EXPIRED`
   - `BILLING.SUBSCRIPTION.PAYMENT.FAILED`

4. Set `PAYPAL_MODE=live`, `PAYPAL_CLIENT_ID`, `PAYPAL_CLIENT_SECRET`, `PAYPAL_WEBHOOK_ID` and `PAYPAL_PRODUCT_ID` on the Render backend. The webhook ID comes from PayPal after saving the webhook. Keep `FRONTEND_URL` set to the public HTTPS app origin. PayPal redirects customers back to that origin and the backend verifies webhook signatures through PayPal. No frontend PayPal variables are needed.
5. In sandbox, confirm approval, first charge delivery, credit deduplication, cancellation and paid-through access. A browser return or an activation event alone never grants paid access. Handle refunds and reversals through your support process; this release does not automate entitlement adjustments for them.

Review existing external subscriptions before cutover. Existing mandates cannot be transferred by changing code. Coordinate cancellation and reauthorization to avoid duplicate charges, and review legacy paid accounts without expiry dates. Review international tax and invoicing responsibilities before going live.

### Live Destructive Remediation Gate (`TUFF_ALLOW_LIVE_DESTRUCTIVE`)
- In `backend/confirmations.py` and `backend/app.py`, destructive actions are `delete_instance`, `delete_volume`, `delete_vpc`, `delete_rds`, `delete_nat_gateway`, and **`release_eip`**.
- All live executions (`dry_run=false`) require a single-use, 5-minute SHA-256-hashed `confirmation_token` issued by `POST /api/execute/confirm`.
- Destructive live executions additionally require **Startup+** tier (`destructive_remediation`), `TUFF_ALLOW_LIVE_DESTRUCTIVE=true`, and exact typed `confirm_resource_id == resource_id`.
- Non-destructive remediations (`revoke_sg_ingress`, `stop_instance`, `scale_instance`, `stop_rds`, `secure_s3`, `set_log_retention`) do not require `TUFF_ALLOW_LIVE_DESTRUCTIVE`. `scale_instance` runs asynchronously, returning HTTP `202` with a `job_id` polled via `GET /api/execute/jobs/{job_id}`.
- When `TUFF_ALLOW_LIVE_DESTRUCTIVE=false` and a caller requests a live destructive action, the API returns HTTP `403` with deterministic CLI and Terraform HCL `artifacts` so teams can apply changes safely via Fix-as-a-PR (`.tuff/remediations/*.md`).

### Tier Entitlements & AWS Account Quotas (`TIER_ENTITLEMENTS`)
- Defined in `backend/scan_runner.py`. Legacy `pro` has been removed from the catalog and maps internally to `startup` via `normalize_tier()`.
- Account limits (`max_aws_accounts`): `free` (`1`), `indie` (`3`), `startup` (`10`), `agency` (`25`). Exceeding the limit returns HTTP `402` with `code: "TUFF_ACCOUNT_LIMIT_REACHED"`.
- Feature gates: `drift_history`, `alerts`, `scheduled_scans`, `notifications` → **Indie+**; `destructive_remediation`, `github_pr`, `audit_reports`, `cloudtrail_iam` → **Startup+**; `white_label_reports`, `portfolio_rollup` → **Agency**.
- Single AI quota: `ai_explanations_per_month` (`15` / `10,000` / `50,000` / `200,000`), enforced across `/api/analyze` and `/api/humanize`.
- Optional IAM permissions for expanded scanners: `autoscaling:DescribeAutoScalingGroups`, `autoscaling:DescribeAutoScalingInstances`, `sagemaker:ListEndpoints`, `sagemaker:DescribeEndpoint`, `bedrock:ListProvisionedModelThroughputs`, and `ec2:RevokeSecurityGroupIngress`. Individual permission denials degrade gracefully per region.

### Additional Security Controls
- **Webhook caps & verification:** `POST /api/webhooks/razorpay`, `/api/webhooks/paypal`, and `/api/webhooks/aws` enforce a 1 MiB body cap (`MAX_WEBHOOK_BODY_BYTES`) and IP rate limiting. AWS webhooks verify SNS X.509 signatures and strict `SigningCertURL` (`backend/sns_verify.py`).
- **SSRF & egress protection:** `backend/egress.py` validates Slack/Discord webhook URLs against strict HTTPS/443 host/path allowlists, blocks RFC 6598 (`100.64.0.0/10`) and non-global IPs (including IPv4-mapped IPv6), and posts to a DNS-pinned IP with TLS SNI.
- **Security headers:** Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security`, and `Referrer-Policy: strict-origin-when-cross-origin`. HTML audit exports add `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` and `Content-Disposition: attachment; filename="tuff-audit-report.html"`.
- **Shared redactor:** `backend/redaction.py` strips AWS keys, secret key/value pairs, GitHub/`sk-`/Razorpay/PayPal tokens, Slack/Discord webhook URLs, DB credentials, and `Bearer`/`Basic` headers from logs, errors, Sentry events, and AI payloads.

## Deployment

### Vercel (Recommended for Frontend)
1. Push your code to GitHub
2. Connect your repository to Vercel
3. Add environment variables in Vercel settings (`NEXT_PUBLIC_API_URL`, `NEXT_PUBLIC_FIREBASE_*`) for **Production** (and **Preview** if you want live auth/API access on preview URLs)
4. Deploy

*Preview Build Behavior:* If `NEXT_PUBLIC_FIREBASE_API_KEY` or `NEXT_PUBLIC_FIREBASE_PROJECT_ID` is omitted in a Vercel Preview environment (such as automated Dependabot PR previews), `app/lib/firebase.ts` skips Firebase initialization (`app = null`, `auth = null`) and `AuthProvider` (`app/context/AuthContext.tsx`) resolves `loading = false` with `user = null` so Next.js prerendering succeeds instead of failing with `auth/invalid-api-key`. Interactive sign-in remains unavailable until Firebase config variables are present.

### Render / Backend Hosting (`render.yaml` & `backend/Dockerfile`)
The repository includes a multi-stage, non-root `backend/Dockerfile` (`python:3.11-slim`, user `tuff`, healthcheck on `/api/health/live`) and a Render Blueprint at `render.yaml` (`runtime: docker`, `rootDir: backend`, `healthCheckPath: /api/health/live`, `LOG_FORMAT=json`, fail-closed defaults).
1. Deploy via Blueprint (`render.yaml`) or create a Docker Web Service pointing to `backend/`.
2. Set runtime secrets: `DATABASE_URL` (non-owner `tuff_app` role with `?sslmode=require`), `DATABASE_URL_UNPOOLED` (migrations/backups only), `FRONTEND_URL` (exact HTTPS origins, no wildcards), `FIREBASE_PROJECT_ID`, `TUFF_AWS_ACCOUNT_ID`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION`, `TUFF_SECRET_ENCRYPTION_KEY`, `TUFF_ADMIN_SECRET`, AI keys (`OPENROUTER_API_KEY` / `GROQ_API_KEY`, keeping `TUFF_GROQ_ZDR_VERIFIED=false` until verified), billing secrets (`RAZORPAY_*`, `PAYPAL_*`), and optional SaaS integrations (`UPSTASH_REDIS_REST_*`, `SENTRY_DSN`, `RESEND_*`, `TURNSTILE_SECRET_KEY`).
3. Point uptime monitoring (e.g., **Better Stack**) at `GET /api/health/live` (zero-DB liveness probe) and use `GET /api/health/ready` for DB readiness checks.

#### AWS STS Caller Account Setup (Tuff's Own Account)
The backend uses Tuff's own minimal AWS account only to call `sts:AssumeRole` into customer-owned IAM roles.

1. **Create a dedicated AWS account for Tuff:** Enable MFA on the root user immediately, **never create root access keys**, and add a `$1` monthly cost alert in **AWS Budgets**.
2. **Create a minimal IAM policy (`TuffAssumeRoleOnly`):**
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Action": "sts:AssumeRole",
         "Resource": "arn:aws:iam::*:role/TuffReadOnlyAuditRole"
       }
     ]
   }
   ```
   *Use `"Resource": "arn:aws:iam::*:role/*"` only if you allow customers to connect custom IAM role names.*
3. **Create a programmatic IAM user (`tuff-backend-sts`):** Leave console access disabled, attach only `TuffAssumeRoleOnly`, and generate one access key pair (**Application running outside AWS**).
4. **Configure Render (or local overrides):** Set `TUFF_AWS_ACCOUNT_ID` (the 12-digit ID of this account), `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_DEFAULT_REGION=us-east-1` strictly in Render's **Environment** tab (or gitignored `backend/.env.local`). Never commit them to Git or expose them in `NEXT_PUBLIC_*` variables.
5. **`TUFF_CFN_TEMPLATE_URL` is optional:** Leave it unset if you are not hosting the CloudFormation template on S3; `quick_create_url` will be empty, while **Copy CloudFormation YAML** and the **Terraform HCL Module** tab in the dashboard still work whenever `TUFF_AWS_ACCOUNT_ID` is set.

*Cost & rotation:* AWS STS `AssumeRole` calls and the short-lived 15-minute session tokens (`DurationSeconds=900` in `backend/aws_engine.py`) are **$0** and fetched fresh in memory per request (never persisted). If `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` is ever exposed, delete the key in IAM (`tuff-backend-sts`), create a replacement key, and update Render's Environment tab immediately.

### Docker (Local Build)
```bash
# Build & run backend using the production multi-stage Dockerfile:
docker build -t tuff-backend ./backend
docker run --rm -p 8000:8000 --env-file ./backend/.env tuff-backend
```

## CI/CD & Automated Workflows

- **CI (`.github/workflows/ci.yml`)**: Runs on pushes and pull requests to `main`:
  - `Frontend (Type-check, Lint, Build)`: Node.js 20 — `npm ci`, `npm audit`, `npm run type-check`, `npm run lint`, **`npm run test:unit`** (Vitest unit tests across `app/components/__tests__/`, `app/context/__tests__/`, `app/lib/__tests__/`, `app/security/__tests__/`, and `app/src/landing_page/__tests__/`), `npm run build`, and **`npm run check:public-bundles`** (`scripts/check-public-bundles.mjs`, verifying public routes exclude Firebase/Auth chunks while authenticated routes include them)
  - `Backend (Pytest)`: Python 3.11 — `ruff check` (syntax/undefined names), `pip-audit`, and `pytest backend/tests` (`ENVIRONMENT=test`)
  - `Backend (Postgres Migrations & RLS)`: PostgreSQL 16 service container — runs `alembic upgrade head`, applies `backend/scripts/provision_db_roles.sql`, and executes `pytest backend/tests/test_rls_postgres.py`
- **Scheduled Scans (`.github/workflows/scheduled-scans.yml`)**: Daily cron (`0 6 * * *`) + `workflow_dispatch`; gated by repository variable `ENABLE_SCHEDULED_SCANS=true` (always runs on manual `workflow_dispatch`) and calls `POST ${TUFF_API_URL}/api/internal/scheduled-scans/run` with `X-Tuff-Admin-Secret`. Fails closed (`exit 1` with an error annotation) if `TUFF_API_URL` or `TUFF_ADMIN_SECRET` is missing when enabled or manually dispatched.
- **Database Backup (`.github/workflows/db-backup.yml`)**: Weekly Sunday `03:00 UTC` cron + `workflow_dispatch`; gated by repository variable `ENABLE_DB_BACKUP=true` (always runs on manual `workflow_dispatch`), runs `pg_dump` encrypted with AES-256 GPG (`BACKUP_ENCRYPTION_PASSPHRASE`), and uploads a 30-day artifact. Fails closed (`exit 1` with an error annotation) if both `DATABASE_URL_UNPOOLED` and `DATABASE_URL` are empty or `BACKUP_ENCRYPTION_PASSPHRASE` is missing.
- **Neon PR Branch Check (`.github/workflows/neon-pr-branch.yml`)**: Triggered on PRs touching `backend/migrations/**`, `backend/alembic.ini`, `backend/db.py`, or `backend/scripts/provision_db_roles.sql`; gated by repository variable `ENABLE_NEON_PR_BRANCH=true` and restricted to same-repository PRs (skips fork PRs cleanly). Creates an ephemeral Neon branch, runs `alembic upgrade head`, and deletes the branch on exit; fails closed (`exit 1` with an error annotation) if `NEON_API_KEY` or `NEON_PROJECT_ID` is missing when enabled.
- **Dependabot Updates (`.github/dependabot.yml`)**: Weekly Monday updates (max 5 open PRs per ecosystem) for `npm` (`/`) and `pip` (`/backend`), grouped into security/patch/minor updates.

## API Configuration

All API calls use centralized configuration in `app/lib/config.ts`. To change the backend URL:

1. Update `NEXT_PUBLIC_API_URL` environment variable
2. The app will automatically use it for all API calls

No hardcoded URLs in component code!

`app/lib/config.ts` also centralizes zero-secret-leak client error handling via `sanitizeErrorText()`, `extractSafeErrorMessageFromBody()`, and `extractErrorMessage()`, stripping raw stack traces, internal env var names, DB internals, HTML error pages, ARNs, and secret-like tokens before displaying API errors to users.

## Frontend Theming & Responsiveness

### Theme Architecture (`light` / `dark`)
- **Pre-hydration script (`app/layout.tsx`):** `THEME_INIT_SCRIPT` runs in `<head>` before React mounts, reading `localStorage` key `tuff-theme` (or falling back to `window.matchMedia('(prefers-color-scheme: dark)')`) and setting `document.documentElement.dataset.theme` and `style.colorScheme`.
- **State provider (`app/context/ThemeContext.tsx`):** `ThemeProvider` and `useTheme()` manage `{ theme, mounted, setTheme, toggleTheme }` via `useSyncExternalStore`, resolving client state from an in-memory `memoryTheme` fallback (when `localStorage` is blocked), `localStorage` (`tuff-theme`), `data-theme`, and OS `prefers-color-scheme` (updating on system changes when no explicit preference is saved in `localStorage`). Explicit updates via `setTheme` / `toggleTheme` temporarily add the `theme-switching` class to `<html>`, flush styles synchronously, and remove the class on the next `requestAnimationFrame` so transitions do not lag behind the theme change.
- **Toggle UI (`app/components/ThemeToggle.tsx`):** Accessible `<button>` supporting `variant="default" | "overlay"` and `showLabel?: boolean`, rendered on the landing header (`app/src/landing_page/page.tsx`), Security & Trust Pack (`app/security/page.tsx`), auth pages (`app/src/(auth)/login_page/page.tsx`, `app/src/(auth)/signup_page/page.tsx`), and dashboard topbar (`app/src/(auth)/main_page/page.tsx`).
- **Design tokens (`app/globals.css`):** Semantic CSS custom properties (`--bg-page`, `--bg-surface*`, `--text-*`, `--accent*`, `--border-*`, `--shadow-*`, `--term-*`, and status tokens) are scoped to `:root` / `[data-theme="light"]`, `@media (prefers-color-scheme: dark)`, and `[data-theme="dark"]`, and consumed across all pages, `app/error.tsx`, `app/not-found.tsx`, and dashboard components. `html.theme-switching` suppresses element/pseudo-element transitions during programmatic theme toggles.

### Mobile & Responsive Layouts
- **Landing page (`app/src/landing_page/page.tsx`, `index.css`):** Breakpoints at `1024px`, `900px`, `768px`, and `480px` (plus `prefers-reduced-motion: reduce`), featuring a collapsible `mobile-nav-drawer` (dismissible with `Escape`) and stacked finding rows with `data-label` metadata.
- **Dashboard (`app/src/(auth)/main_page/page.tsx`, `page.module.css`):** Breakpoints at `1280px`, `1024px`, `768px`, and `480px`, featuring a slide-out mobile navigation sidebar with backdrop/close controls and CSS-module/token styling across `AlertsPanel`, `AwsConnectForm`, `CodeDrawer`, `DriftDrawer`, `FindingsPanel`, `HelpPanel`, `LogsPanel`, `PricingModal`, `ReportBuilderModal`, `ResourceScanner`, `StatsPanel`, and `TabFilters`.
- **Security & Trust Pack (`app/security/page.tsx`):** Responsive Tailwind layout (`sm:`, `md:` breakpoints) displaying zero-custody architecture, read-only defaults, ZDR AI privacy, sub-processor isolation, and service terms at `/security`.
- **Auth pages (`app/src/(auth)/login_page/`, `app/src/(auth)/signup_page/`):** Responsive layouts at `900px`, `480px`, and `360px` with a top bar containing the back link and `ThemeToggle`. The `(auth)` route group layout (`app/src/(auth)/layout.tsx`) scopes `AuthProvider` strictly to authenticated routes so public routes (`/`, `/security`, `/src/landing_page`) exclude Firebase SDK chunks while route URLs (`/src/login_page`, `/src/signup_page`, `/src/main_page`) remain unchanged.

## Security Checklist

- [ ] Environment variables are not committed to git
- [ ] `.env.local` and `backend/.env` are in `.gitignore`
- [ ] Use `.env.example` files as templates
- [ ] Rotate API keys and secrets regularly
- [ ] Use HTTPS in production
- [ ] Enable CORS only for trusted domains in production
- [ ] Validate all user inputs on backend
- [ ] Use environment-appropriate logging (disabled in production)

## Troubleshooting

### Frontend cannot connect to backend
- Check `NEXT_PUBLIC_API_URL` is correct
- Ensure backend is running
- Check browser console for CORS errors
- Verify firewall allows connections

### Backend database connection fails
- Verify `DATABASE_URL` in `backend/.env` (or root `.env` if provisioned via `neon init`) is valid and includes `?sslmode=require` for Neon/managed PostgreSQL
- If `DATABASE_URL` is intentionally omitted for local preview, check write permissions for `tuff_local.db`
- Use authenticated `GET /api/health/timing` to inspect `db_select_ms` and diagnose Neon serverless cold-wake or network latency
- Check network connectivity and database credentials

### Environment variables not loading
- Clear build cache: `npm run build` (frontend) or restart server (backend)
- Verify variable names start with `NEXT_PUBLIC_` in frontend
- Check precedence: process env > `backend/.env.local` > `backend/.env` > root `.env` (fallback for `db.py`, `app.py`, `security.py`, and `apply_rls.py`)
- Ensure `GROQ_API_KEY`, `OPENROUTER_API_KEY`, and `TUFF_MCP_BEARER_TOKEN` are defined in `backend/.env` or `backend/.env.local`

## Additional Resources

- [Next.js Deployment](https://nextjs.org/docs/deployment)
- [FastAPI Deployment](https://fastapi.tiangolo.com/deployment/)
- [Vercel Configuration](https://vercel.com/docs)
- [Environment Variables Best Practices](https://12factor.net/config)


### Scheduled scans

**API / GitHub Actions (recommended):** Users on Indie+ plans manage daily or weekly schedules via `GET/POST/DELETE /api/schedules`. `.github/workflows/scheduled-scans.yml` calls `POST /api/internal/scheduled-scans/run` daily at `06:00 UTC` with `X-Tuff-Admin-Secret: $TUFF_ADMIN_SECRET`.

Batch execution (`run_all_eligible_scans` in `backend/scheduled_scan.py`) atomically claims due enabled `scan_schedules` rows via per-row leases (`lease_owner`, `lease_expires_at` from migration `0004_scan_schedule_leases`; `SELECT ... FOR UPDATE SKIP LOCKED` on PostgreSQL, conditional `UPDATE` elsewhere) and executes them across a bounded worker pool (falling back to sequential execution on `StaticPool`). Optional tuning env vars:
- `SCHEDULED_SCAN_MAX_WORKERS` — Concurrent worker threads per batch (default: `4`).
- `SCHEDULED_SCAN_LEASE_SECONDS` — Row lease duration in seconds before an abandoned lease can be reclaimed (default: `900`).

**CLI:** For a single opted-in workspace, run from the repository root with the backend Python environment:

```sh
python backend/scheduled_scan.py --user-id USER_UID --digest
```

Omit `--digest` to save the scan without notifying enabled Slack/Discord/Email channels.
