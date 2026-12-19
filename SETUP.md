# Production Setup Guide

## Overview
This guide explains how to set up the TUFF project for both development and production environments.

## Project Structure
- **Frontend**: Next.js application in the root directory
- **Backend**: FastAPI Python application in the `backend/` directory

## Prerequisites
- Node.js 20+
- Python 3.11+ (required by `backend/pyproject.toml` and CI; supports PEP 604 `str | None` type unions in `backend/db.py`)
- PostgreSQL database (Neon Serverless PostgreSQL recommended, local PostgreSQL, or automatic local SQLite fallback when `DATABASE_URL` is unset)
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
- `NEXT_PUBLIC_RAZORPAY_KEY_ID` - Razorpay publishable key ID starting with `rzp_live_` or `rzp_test_` (optional if India INR/UPI billing is unused; global USD billing uses backend-created Dodo Payments hosted checkouts). Never expose Razorpay secrets via `NEXT_PUBLIC_*` — `next.config.ts` fails the build if `NEXT_PUBLIC_RAZORPAY_KEY_SECRET`, `NEXT_PUBLIC_RAZORPAY_WEBHOOK_SECRET`, or `NEXT_PUBLIC_RAZORPAY_SECRET` is set, or if a non-empty `NEXT_PUBLIC_RAZORPAY_KEY_ID` lacks an `rzp_live_` / `rzp_test_` prefix.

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
- `FIREBASE_PROJECT_ID` - Firebase project ID (required to verify user ID tokens; startup fails closed in `production` if missing/placeholder)
- `DATABASE_URL` - PostgreSQL connection string (Neon Serverless PostgreSQL recommended; required and must be non-SQLite when `ENVIRONMENT=production`; if omitted in development, falls back to local SQLite `sqlite:///./tuff_local.db`)
- `TUFF_AWS_ACCOUNT_ID` - Tuff's 12-digit AWS Account ID trusted by customer Cross-Account IAM Role Trust Policies (`sts:AssumeRole` + per-tenant `ExternalId`). Must be a valid non-placeholder 12-digit ID (not `000000000000`); otherwise `GET /api/aws/onboarding` returns `tuff_aws_account_id: ""` and `onboarding_configured: false`.
- `TUFF_CFN_TEMPLATE_URL` - Optional hosted S3 URL for the AWS CloudFormation Quick-Create onboarding template. Required (alongside a valid `TUFF_AWS_ACCOUNT_ID`) for `GET /api/aws/onboarding` to set `onboarding_configured: true` and populate `quick_create_url`; otherwise `quick_create_url` is `""`.
- `TUFF_ALLOW_LIVE_DESTRUCTIVE` - Safety gate for live destructive remediations (`false` by default; see [Safety Gates](#live-destructive-remediation-gate-tuff_allow_live_destructive))
- `GROQ_API_KEY` / `OPENROUTER_API_KEY` - AI provider key(s) for ZDR AI insights (`GROQ_API_KEY` alone is enough for local/dev; OpenRouter requests enforce `provider: {"zdr": true, "data_collection": "deny"}`)
- `DODO_PAYMENTS_API_KEY` - API key for global USD Merchant-of-Record billing via Dodo Payments
- `DODO_PAYMENTS_BASE_URL` - Optional Dodo API base URL override (defaults to `https://test.dodopayments.com` when `ENVIRONMENT!=production` and `https://live.dodopayments.com` when `ENVIRONMENT=production`)
- `DODO_PAYMENTS_WEBHOOK_SECRET` - Standard Webhooks signing secret (`whsec_...` or raw secret) for `POST /api/webhooks/dodo`
- `DODO_PRODUCT_ID_*` - Dodo product IDs per tier and billing cycle: `DODO_PRODUCT_ID_INDIE_MONTHLY`, `DODO_PRODUCT_ID_INDIE_YEARLY`, `DODO_PRODUCT_ID_STARTUP_MONTHLY`, `DODO_PRODUCT_ID_STARTUP_YEARLY`, `DODO_PRODUCT_ID_AGENCY_MONTHLY`, `DODO_PRODUCT_ID_AGENCY_YEARLY`
- `RAZORPAY_KEY_ID` / `RAZORPAY_KEY_SECRET` - Optional Razorpay billing credentials for India INR/UPI checkout. `PAYMENTS_ENABLED` stays `false` if either value is missing/placeholder or if `RAZORPAY_KEY_ID` does not start with `rzp_live_` or `rzp_test_`. Startup fails unconditionally if `NEXT_PUBLIC_RAZORPAY_KEY_SECRET`, `NEXT_PUBLIC_RAZORPAY_WEBHOOK_SECRET`, or `NEXT_PUBLIC_RAZORPAY_SECRET` is set; in `ENVIRONMENT=production`, `validate_startup_security()` logs an error if keys are partially configured or lack a valid prefix, and warns on `rzp_test_*` keys or a missing/placeholder `RAZORPAY_WEBHOOK_SECRET`.
- `RAZORPAY_WEBHOOK_SECRET` - HMAC-SHA256 webhook secret for `POST /api/webhooks/razorpay` (placeholder values are rejected with HTTP `503`)
- `TUFF_MCP_ALLOW_WRITE` - MCP server mutation gate (`false` by default; `true` or `--allow-write` required for live MCP remediations)
- `TUFF_MCP_BEARER_TOKEN` - Shared bearer token for MCP `streamable-http` transport (alternative to Firebase ID tokens; optionally pair with `TUFF_MCP_USER_ID`)
- `ENCRYPTION_KEY` - Optional/legacy backend-only 16+ character AES key if local dev key-based fallback is used on `/api/analyze` or `/api/execute` (not required for startup and no longer paired with `NEXT_PUBLIC_ENCRYPTION_KEY`)
- `BACKEND_HOST` - Server host (default: `127.0.0.1`; use `0.0.0.0` in containers/remote hosts)
- `BACKEND_PORT` - Server port (default: `8000`)
- `ENVIRONMENT` - Environment name (`development` or `production`)
- `FRONTEND_URL` - Comma-separated list of exact allowed CORS origins and checkout `return_url` base (default: `http://localhost:3000`; wildcards are not supported)
- `AWS_WEBHOOK_SECRET` - Optional shared secret (`X-Tuff-Webhook-Secret`) for `/api/webhooks/aws`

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
The repository includes `neon.ts` (`@neon/config` and `@neon/env`) with `auth: false` and a 7-day branch TTL (`ttl: "7d"`) for new non-default branches created via `neon checkout <name>`. Running `neon init` writes `DATABASE_URL` to the root `.env` (loaded as a fallback by `backend/db.py` and `backend/app.py`) and stores local CLI state in `.neon` (gitignored).

**Connection & Cold-Wake Behavior (`backend/db.py`):**
- `normalize_database_url()` converts legacy `postgres://` URIs to `postgresql://`, appends `sslmode=require` for non-local hosts if missing, warns on `:6543` transaction pooler ports, and falls back to `sqlite:///./tuff_local.db` when `DATABASE_URL` is unset.
- `build_engine_options()` configures `pool_pre_ping=True`, `connect_timeout=15`, `pool_size=5`, `max_overflow=10`, `pool_recycle=180` (under Neon's 5-minute idle suspend), `pool_timeout=30`, and sets `prepare_threshold=None` for `postgresql+psycopg:` `-pooler` hostnames.
- `init_db()` retries transient `OperationalError` failures up to 3 times (`1.5s * attempt`) during Neon serverless compute cold-wake.
- `ensure_db_initialized()` provides thread-safe lazy/deferred schema initialization (`max_retries=2`, `retry_delay=0.5s`) and is invoked automatically by `get_db()` if startup initialization failed while the database was waking up; failures are logged with `redact_db_credentials()` rather than exposing credentials.

### Local PostgreSQL
```bash
# Create database
createdb tuff

# Set connection string
DATABASE_URL=postgresql://user:password@localhost:5432/tuff
```

### PostgreSQL Row-Level Security (RLS) & Tenant Context
To apply defense-in-depth PostgreSQL RLS policies across all 9 tenant-scoped tables (`user_subscriptions`, `payment_orders`, `alert_configs`, `triggered_alerts`, `infrastructure_logs`, `execution_logs`, `action_logs`, `aws_connections`, and `notification_channels`), run `backend/apply_rls.py`:
```bash
cd backend
python apply_rls.py --apply
# Roll back if needed:
python apply_rls.py --revert
```

**How RLS Context Works (`app.current_user_id`):**
- Policies use `USING (user_id = current_setting('app.current_user_id', true))` and `WITH CHECK (user_id = current_setting('app.current_user_id', true))` — standard PostgreSQL/Neon compatible without Supabase's `auth.uid()`.
- `set_rls_user_context(db, user_id)` in `backend/db.py` runs `SELECT set_config('app.current_user_id', :uid, true)` (transaction-local `SET LOCAL`) on PostgreSQL sessions and is a safe no-op on SQLite. `backend/mcp_server.py` invokes `set_rls_user_context(db, tenant_id)` before reading or writing tenant logs.
- **Operational note:** A PostgreSQL table owner bypasses RLS unless `FORCE ROW LEVEL SECURITY` is set (which `apply_rls.py` intentionally omits to avoid lockouts). For strict enforcement at the DB layer, connect the API as a non-owner PostgreSQL role granted DML privileges on those tables.

## Billing Webhooks & Safety Gates

### Dodo Payments & Razorpay Webhooks
Tuff uses server-to-server webhooks with idempotent event logging in the `payment_webhook_events` table (`provider_event_id` unique constraint) to avoid duplicate credit grants:

- **Dodo Payments (`POST /api/webhooks/dodo`):**
  - Verifies Standard Webhooks headers (`webhook-id`, `webhook-timestamp` with ±300s tolerance, and `webhook-signature` `v1,<base64>` HMAC-SHA256) against `DODO_PAYMENTS_WEBHOOK_SECRET` (supports `whsec_`-prefixed base64 secrets or raw UTF-8 secrets).
  - Processes `payment.succeeded`, `subscription.active`, `subscription.renewed`, `checkout.completed`, and `checkout.session.completed` events using `metadata.user_id`, `metadata.plan_tier`, and `metadata.billing_cycle`.
  - Configure `DODO_PAYMENTS_API_KEY`, `DODO_PAYMENTS_WEBHOOK_SECRET`, the `DODO_PRODUCT_ID_<TIER>_<CYCLE>` variables, and optionally `DODO_PAYMENTS_BASE_URL` in `backend/.env`.
- **Razorpay (`POST /api/webhooks/razorpay`):**
  - Verifies the `x-razorpay-signature` header using HMAC-SHA256 over the raw request body against `RAZORPAY_WEBHOOK_SECRET` (returns HTTP `503` if unset or a placeholder value).
  - Handles `payment.captured` and `order.paid` events with row-level locking (`FOR UPDATE`) on `payment_orders` so an order is never credited twice across client verification and webhook delivery, and cross-checks `amount` and `currency` against the server-side `PaymentOrder` before granting credits or tier upgrades (mismatches return `{"status": "ignored", "event_id": "..."}` without fulfilling the order).

### Live Destructive Remediation Gate (`TUFF_ALLOW_LIVE_DESTRUCTIVE`)
- In `backend/app.py`, destructive actions (`delete_instance`, `delete_volume`, `delete_vpc`, `delete_rds`, `delete_nat_gateway`) are gated behind `TUFF_ALLOW_LIVE_DESTRUCTIVE` (defaults to `false`).
- Non-destructive remediations—including `revoke_sg_ingress` (revoking public `0.0.0.0/0` / `::/0` SSH, RDP, and all-traffic security group ingress rules), `stop_instance`, `scale_instance`, `stop_rds`, `secure_s3`, `set_log_retention`, and `release_eip`—remain executable without enabling `TUFF_ALLOW_LIVE_DESTRUCTIVE`, while idle AI endpoint findings (`sagemaker_endpoint`, `bedrock_provisioned_model`) are surfaced as `manual_review` (`actionable: false`) with deterministic CLI and Terraform artifacts.
- When `TUFF_ALLOW_LIVE_DESTRUCTIVE=false` and a caller invokes `POST /api/execute` with `dry_run=false` for a destructive action, the API rejects the mutation with HTTP `403` and returns deterministic AWS CLI and Terraform HCL `artifacts` so teams can apply changes via Fix-as-a-PR instead.
- Set `TUFF_ALLOW_LIVE_DESTRUCTIVE=true` only in controlled environments where automated live deletions are explicitly approved.

### Tier Entitlements & AWS Account Quotas (`TIER_ENTITLEMENTS`)
- `backend/app.py` enforces per-tier AWS workspace limits (`max_aws_accounts`) when saving new connections via `POST /api/aws/connection`: `free` (`1`), `indie` (`3`), `startup` (`10`), `agency` (`25`), and legacy `pro` (`10`). Exceeding the limit returns HTTP `402` with `code: "TUFF_ACCOUNT_LIMIT_REACHED"`.
- Optional IAM permissions for the AI endpoint and security group scanners: `sagemaker:ListEndpoints`, `sagemaker:DescribeEndpoint`, `bedrock:ListProvisionedModelThroughputs` (read-only), and `ec2:RevokeSecurityGroupIngress` (remediation). Individual scanner permission denials degrade gracefully per region without failing the entire scan.

## Deployment

### Vercel (Recommended for Frontend)
1. Push your code to GitHub
2. Connect your repository to Vercel
3. Add environment variables in Vercel settings (`NEXT_PUBLIC_API_URL`, `NEXT_PUBLIC_FIREBASE_*`, `NEXT_PUBLIC_RAZORPAY_KEY_ID`) for **Production** (and **Preview** if you want live auth/API access on preview URLs)
4. Deploy

*Preview Build Behavior:* If `NEXT_PUBLIC_FIREBASE_API_KEY` or `NEXT_PUBLIC_FIREBASE_PROJECT_ID` is omitted in a Vercel Preview environment (such as automated Dependabot PR previews), `app/lib/firebase.ts` skips Firebase initialization (`app = null`, `auth = null`) and `AuthProvider` (`app/context/AuthContext.tsx`) resolves `loading = false` with `user = null` so Next.js prerendering succeeds instead of failing with `auth/invalid-api-key`. Interactive sign-in remains unavailable until Firebase config variables are present.

### Render / Backend Hosting
1. Create a Web Service pointing to `backend/` (start command: `uvicorn app:app --host 0.0.0.0 --port $PORT`)
2. Set `DATABASE_URL` (your Neon connection string with `?sslmode=require`), `ENVIRONMENT=production`, `FIREBASE_PROJECT_ID`, `TUFF_AWS_ACCOUNT_ID`, `TUFF_ALLOW_LIVE_DESTRUCTIVE=false`, `FRONTEND_URL` (exact comma-separated frontend origin(s), no wildcards), AI provider key (`GROQ_API_KEY` / `OPENROUTER_API_KEY`), and billing secrets (`DODO_PAYMENTS_*`, `RAZORPAY_*`)
3. Deploy and verify `GET /api/health`

### Docker

#### Frontend
```dockerfile
FROM node:20-alpine
WORKDIR /app
COPY . .
RUN npm install
RUN npm run build
EXPOSE 3000
CMD ["npm", "start"]
```

#### Backend
```dockerfile
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
```

## CI/CD & Automated Checks

- **CI (`.github/workflows/ci.yml`)**: Runs on pushes and pull requests to `main`:
  - `Frontend (Type-check, Lint, Build)`: Node.js 20 — `npm ci`, `npm run type-check`, `npm run lint`, and `npm run build` (uses CI placeholder `NEXT_PUBLIC_*` env vars during build)
  - `Backend (Pytest)`: Python 3.11 — installs `backend/requirements.txt` and `pytest`, then runs `pytest backend/tests` (`test_ai_insights.py`, `test_app.py`, `test_aws_engine.py`, `test_db.py`, `test_mcp_server.py`, and `test_security.py`)
- **Dependabot Updates (`.github/dependabot.yml`)**: Checks weekly on Mondays (max 5 open PRs per ecosystem) for `npm` (`/`) and `pip` (`/backend`), grouping PRs into `*-security-patch`, `*-patch-updates`, and `*-minor-updates`.
- **Dependabot Auto-Merge (`.github/workflows/dependabot.yml`)**: Triggered via `workflow_run` when `CI` completes with `success` for a `dependabot[bot]` PR targeting `main`. Verifies from the PR title/body/commits that every package transition is strictly a non-prerelease semver patch bump (`X.Y.Z` → `X.Y.W`), re-checks both required CI jobs on the head commit, waits for Vercel check-runs/commit statuses (up to 10 minutes, or proceeds after a 120-second grace period if no Vercel check is reported), and squash-merges with `--delete-branch --match-head-commit`.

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
- **Toggle UI (`app/components/ThemeToggle.tsx`):** Accessible `<button>` supporting `variant="default" | "overlay"` and `showLabel?: boolean`, rendered on the landing header (`app/src/landing_page/page.tsx`), Security & Trust Pack (`app/security/page.tsx`), auth pages (`app/src/login_page/page.tsx`, `app/src/signup_page/page.tsx`), and dashboard topbar (`app/src/main_page/page.tsx`).
- **Design tokens (`app/globals.css`):** Semantic CSS custom properties (`--bg-page`, `--bg-surface*`, `--text-*`, `--accent*`, `--border-*`, `--shadow-*`, `--term-*`, and status tokens) are scoped to `:root` / `[data-theme="light"]`, `@media (prefers-color-scheme: dark)`, and `[data-theme="dark"]`, and consumed across all pages, `app/error.tsx`, `app/not-found.tsx`, and dashboard components. `html.theme-switching` suppresses element/pseudo-element transitions during programmatic theme toggles.

### Mobile & Responsive Layouts
- **Landing page (`app/src/landing_page/page.tsx`, `index.css`):** Breakpoints at `1024px`, `900px`, `768px`, and `480px` (plus `prefers-reduced-motion: reduce`), featuring a collapsible `mobile-nav-drawer` (dismissible with `Escape`) and stacked finding rows with `data-label` metadata.
- **Dashboard (`app/src/main_page/page.tsx`, `page.module.css`):** Breakpoints at `1280px`, `1024px`, `768px`, and `480px`, featuring a slide-out mobile navigation sidebar with backdrop/close controls and CSS-module/token styling across `AlertsPanel`, `AwsConnectForm`, `CodeDrawer`, `FindingsPanel`, `HelpPanel`, `LogsPanel`, `MetricPanel`, `PricingModal`, `ResourceScanner`, `StatsPanel`, and `TabFilters`.
- **Security & Trust Pack (`app/security/page.tsx`):** Responsive Tailwind layout (`sm:`, `md:` breakpoints) displaying zero-custody architecture, read-only defaults, ZDR AI privacy, sub-processor isolation, and service terms at `/security`.
- **Auth pages (`app/src/login_page/`, `app/src/signup_page/`):** Responsive layouts at `900px`, `480px`, and `360px` with a top bar containing the back link and `ThemeToggle`.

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
