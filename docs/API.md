# Tuff Backend REST API Reference

Base URL (local): `http://localhost:8000`  
Interactive OpenAPI docs: `GET /docs` (disabled automatically when `ENVIRONMENT=production`).

## Authentication & Headers

Authenticated routes require a Firebase ID token:

```http
Authorization: Bearer <FIREBASE_ID_TOKEN>
Content-Type: application/json
```

Webhook and internal endpoints use dedicated headers instead of Firebase Bearer auth:
- `POST /api/webhooks/razorpay`: `x-razorpay-signature` (and optional `x-razorpay-event-id`); 1 MiB body cap.
- `POST /api/webhooks/paypal`: PayPal webhook signature headers verified via PayPal API; 1 MiB body cap.
- `POST /api/webhooks/aws`: Per-connection `X-Tuff-Webhook-Token` (no global `AWS_WEBHOOK_SECRET` or `?user_id=`); 1 MiB body cap.
- `GET /api/admin/billing/health` & `POST /api/internal/scheduled-scans/run`: `X-Tuff-Admin-Secret`.

All API responses set `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security: max-age=63072000; includeSubDomains`, and `Referrer-Policy: strict-origin-when-cross-origin`.

Common error responses:
- `401 Unauthorized` — Missing/invalid/revoked Firebase ID token (`check_revoked=True`, 5-min verified cache), webhook signature, or admin secret.
- `402 Payment Required` — Tier quota or feature gate (`TUFF_ACCOUNT_LIMIT_REACHED`, `TUFF_CREDITS_EXHAUSTED`, `TUFF_FEATURE_REQUIRES_UPGRADE`).
- `422 Unprocessable Entity` — Request validation failure (returns plain-English field messages; never echoes raw input values).
- `429 Too Many Requests` — Rate limit exceeded (includes `Retry-After` header; backed by Upstash Redis REST when configured).
- `500 Internal Server Error` — Generic, sanitized error copy. Stack traces, secrets, and internal env var names are never returned.
- `503 Service Unavailable` — Temporary database unavailability, missing secret encryption key in production, or missing AI provider configuration.

*Error sanitization contract:* Backend handlers map upstream AWS/botocore and GitHub failures to plain-English copy (`_humanize_aws_error`, `_humanize_github_error`) and redact secrets, webhook URLs, DB URIs, and auth headers via `backend/redaction.py` (`redact_secrets_in_text`) before logging, storing failures, or sending Sentry events. On the client, `app/lib/config.ts` exposes `sanitizeErrorText` and `extractSafeErrorMessageFromBody`.

---

## Health & Diagnostics

### `GET /api/health/live`
Zero-DB liveness probe (used by Docker `HEALTHCHECK`, Render `healthCheckPath`, and Better Stack).

**Response (`200 OK`):** `{"status": "ok"}`

### `GET /api/health/ready`
Readiness probe verifying DB initialization and `SELECT 1` connectivity without triggering DDL. Returns `200 OK` (`{"status": "ok"}`) or `503 Service Unavailable` (`{"status": "degraded"}`).

### `GET /api/health`
Public health summary without exposing internal configuration flags.

**Response (`200 OK`):**
```json
{
  "status": "healthy",
  "service": "TUFF Backend",
  "version": "1.0.0"
}
```

### `GET /api/health/timing`
Authenticated latency diagnostic splitting auth verification and database `SELECT 1` timing.

```bash
curl -H "Authorization: Bearer $FIREBASE_TOKEN" http://localhost:8000/api/health/timing
```

---

## User & Dashboard Bootstrap

### `POST /api/user/sync`
Provisions a `free` tier profile (`1000` initial credits) on first sign-in or returns the current profile alongside `entitlements` (`TIER_ENTITLEMENTS`) and `aws_accounts_count`.

**Response (`200 OK`):**
```json
{
  "status": "synchronized",
  "tier": "free",
  "credits": 1000,
  "user_id": "<firebase-uid>",
  "credits_per_finding": 100,
  "entitlements": {
    "max_aws_accounts": 1,
    "ai_explanations_per_month": 15,
    "drift_history": false,
    "alerts": false,
    "scheduled_scans": false,
    "notifications": false,
    "destructive_remediation": false,
    "github_pr": false,
    "audit_reports": false,
    "cloudtrail_iam": false,
    "white_label_reports": false,
    "portfolio_rollup": false
  },
  "aws_accounts_count": 0
}
```

The profile includes `ai_remaining` for the current UTC calendar month (single AI quota across `/api/analyze` and `/api/humanize`). Once exhausted, AI scans return HTTP `402` and `use_ai=false` remains available.

Tier-gated endpoints return HTTP `402` (`TUFF_FEATURE_REQUIRES_UPGRADE`) without the required entitlement. Legacy stored `pro` tier values are normalized internally to `startup` and are excluded from the catalog.

**`TIER_ENTITLEMENTS` by Plan Tier (`backend/scan_runner.py`):**
| Tier | `max_aws_accounts` | `ai_explanations_per_month` | Indie+ (`drift_history`, `alerts`, `scheduled_scans`, `notifications`) | Startup+ (`destructive_remediation`, `github_pr`, `audit_reports`, `cloudtrail_iam`) | Agency (`white_label_reports`, `portfolio_rollup`) |
| --- | --- | --- | --- | --- | --- |
| `free` | `1` | `15` | `false` | `false` | `false` |
| `indie` | `3` | `10000` | `true` | `false` | `false` |
| `startup` | `10` | `50000` | `true` | `true` | `false` |
| `agency` | `25` | `200000` | `true` | `true` | `true` |

### `GET /api/me/bootstrap`
Loads dashboard slices in a single authenticated database session.

**Query Parameters:**
- `include` *(string, default: `"profile"`)* — Comma-separated values from `profile`, `alerts`, `logs`, `latest_scan`, `drift`, or `all`. Note: `all` expands to `profile`, `alerts`, and `logs` only; pass `latest_scan` and `drift` explicitly when needed.
- `logs_limit` *(integer, default: `100`, range `1..500`)*
- `alerts_limit` *(integer, default: `100`, range `1..500`)*

**Slice Payloads:**
- `profile` — `tier`, `credits`, `user_id`, `ai_remaining`, `credits_per_finding`, `entitlements`, and `aws_accounts_count`.
- `alerts` — `{ configs: [...], triggered: [...] }`.
- `logs` — Recent `ActionLog` entries (up to `logs_limit`).
- `latest_scan` — Latest `completed` or `partial` `InfrastructureLog` (`scan_id`, `region`, `findings_count`, `findings`, `status`, `timestamp`), or `null` if none exist.
- `drift` — Scan-over-scan drift payload (same shape as `GET /api/scans/drift`) for callers with `drift_history` entitlement (Indie+), or `null` otherwise.

**Errors:** `400` if `include` contains an unknown slice name.

```bash
curl -H "Authorization: Bearer $FIREBASE_TOKEN" \
  "http://localhost:8000/api/me/bootstrap?include=profile,alerts,logs,latest_scan,drift&logs_limit=50"
```

---

## Zero-Custody AWS Onboarding & Connections

### `GET /api/aws/onboarding`
Generates or returns the caller's unique `ExternalId`, CloudFormation YAML template, Terraform module (`terraform_module`), AWS Quick-Create console URL, onboarding readiness flag, and saved `AwsConnection` records.

**Response (`200 OK`):**
```json
{
  "external_id": "<server-generated-token>",
  "tuff_aws_account_id": "123456789012",
  "onboarding_configured": true,
  "cloudformation_template": "AWSTemplateFormatVersion: '2010-09-09'...",
  "terraform_module": "resource \"aws_iam_role\" \"tuff_audit\" { ... }",
  "quick_create_url": "https://console.aws.amazon.com/cloudformation/home?#/stacks/quickcreate?...",
  "connections": []
}
```
- `onboarding_configured` is `true` only when `TUFF_CFN_TEMPLATE_URL` is an HTTPS URL **and** `TUFF_AWS_ACCOUNT_ID` is a valid non-placeholder 12-digit AWS account ID (not `"000000000000"`).
- When `onboarding_configured` is `false`, `quick_create_url` is `""`.
- When `TUFF_AWS_ACCOUNT_ID` is missing, non-12-digit, or `"000000000000"`, `tuff_aws_account_id` is returned as `""`.

**Errors:**
- `503` — Temporary database unavailability.
- `500` — Generic error if onboarding details cannot be prepared.

### `POST /api/aws/connection`
Saves an IAM Role ARN (`arn:aws:iam::<12-digit-account-id>:role/<role-name>`) and sets it as the caller's default connection.

**Request Body:**
```json
{
  "role_arn": "arn:aws:iam::123456789012:role/TuffReadOnlyAuditRole",
  "region": "us-east-1",
  "account_alias": "prod-aws",
  "verify": true
}
```

**Errors:**
- `400` — Invalid `role_arn` or `region`, or `verify=true` and `sts:AssumeRole` fails (returns sanitized plain-English copy without leaking ARNs, account IDs, or botocore internals).
- `402` — `{"code": "TUFF_ACCOUNT_LIMIT_REACHED", "message": "..."}` when saving a new `role_arn` would exceed `TIER_ENTITLEMENTS[tier]["max_aws_accounts"]`.
- `503` — Temporary database unavailability.

```bash
curl -X POST http://localhost:8000/api/aws/connection \
  -H "Authorization: Bearer $FIREBASE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role_arn":"arn:aws:iam::123456789012:role/TuffReadOnlyAuditRole","region":"us-east-1","verify":true}'
```

### `POST /api/aws/connection/{connection_id}/default`
Promotes an existing configured `AwsConnection` owned by the caller to be the active/default workspace (`is_default: true`) and clears `is_default` on the caller's other connections.

**Path Parameters:**
- `connection_id` *(integer, required)* — ID of the saved `AwsConnection`.

**Response (`200 OK`):**
```json
{
  "status": "ok",
  "connection": {
    "id": 2,
    "role_arn": "arn:aws:iam::210987654321:role/TuffReadOnlyAuditRole",
    "region": "eu-west-1",
    "account_alias": "staging-aws",
    "external_id": "<external-id>",
    "is_default": true,
    "created_at": "2026-12-01T10:00:00+00:00",
    "updated_at": "2026-12-17T10:00:00+00:00"
  }
}
```

**Errors:**
- `400` — Connection does not have a `role_arn` configured.
- `404` — Connection not found or not owned by the caller.

```bash
curl -X POST http://localhost:8000/api/aws/connection/2/default \
  -H "Authorization: Bearer $FIREBASE_TOKEN"
```

### `DELETE /api/aws/connection/{connection_id}`
Deletes a saved AWS connection owned by the caller (`404` if not found) and promotes the most recently updated remaining connection to `is_default: true` if needed.

### `POST /api/aws/connection/{connection_id}/webhook-token`
Rate limit: `10` requests per `300s` per user.

Generates or rotates a per-connection SNS webhook token (stored SHA-256 hashed in `aws_connections.webhook_token_hash`, clears pinned `webhook_topic_arn`). Returns the raw token once for use in `X-Tuff-Webhook-Token`.

**Response (`200 OK`):**
```json
{
  "status": "success",
  "connection_id": 2,
  "webhook_token": "<urlsafe-token>",
  "header": "X-Tuff-Webhook-Token",
  "created_at": "2026-12-21T10:00:00+00:00"
}
```

```bash
curl -X POST http://localhost:8000/api/aws/connection/2/webhook-token \
  -H "Authorization: Bearer $FIREBASE_TOKEN"
```

---

## Infrastructure Scanning & Remediation

### `POST /api/analyze`
Rate limit: `6` requests per `300s` per user.

Runs regional and global AWS scanners across 12 AWS service scopes: EC2, EBS, S3, VPC, RDS, NAT Gateways, Elastic IPs, Aged Snapshots, Idle Load Balancers, CloudWatch Logs, Security Groups (public `0.0.0.0/0` / `::/0` SSH, RDP, and all-traffic ingress), and Idle AI Endpoints (zero-invocation SageMaker real-time endpoints and active Bedrock provisioned model throughputs). Uses the saved default `AwsConnection` (or explicit `role_arn`), or local-dev `aws_access_key` / `aws_secret_key` fallback.

**Request Body:**
```json
{
  "region": "us-east-1",
  "use_ai": false,
  "role_arn": "arn:aws:iam::123456789012:role/TuffReadOnlyAuditRole",
  "services": ["ec2", "ebs", "s3", "sg"]
}
```
- `region` accepts a valid AWS region or `"all"`.
- `services` *(optional array, max 20)* restricts scanning to a subset of the 12 service scopes (`ec2`, `ebs`, `s3`, `rds`, `vpc`, `nat`, `eip`, `snapshots`, `elb`, `logs`, `sg`, `ai`).
- `use_ai: false` runs **No-AI Deterministic Mode** (`0` AI quota consumed).
- Pricing uses the free, 7-day-cached AWS Price List API (`backend/aws_pricing.py`), never Cost Explorer. Scanners include `gp2`→`gp3` EBS upgrades, DB/cache SG port checks (`3306`, `5432`, `1433`, `27017`, `6379`, `9200`, `2375`), S3 hardening, ASG guards, and Bedrock CloudWatch checks.

**Errors:**
- `400` — Missing/invalid AWS credentials, fatal AWS auth error (fails fast across `region: "all"`), or all regions unreadable. Returns sanitized plain-English copy; stored failure `error_message` values are secret-redacted.
- `402` — `{"code": "TUFF_CREDITS_EXHAUSTED", "message": "..."}` when a user requests AI after reaching their monthly tier allowance. Deterministic scans remain available.
- `503` — `use_ai=true` when neither `OPENROUTER_API_KEY` nor `GROQ_API_KEY` is configured.

```bash
curl -X POST http://localhost:8000/api/analyze \
  -H "Authorization: Bearer $FIREBASE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"region":"us-east-1","use_ai":false}'
```

### `POST /api/execute/confirm`
Rate limit: `30` requests per `300s` per user.

Runs read-only preflight checks and issues a single-use, 5-minute SHA-256-hashed `confirmation_token` required by `POST /api/execute` when `dry_run=false`. The token is bound to `(user_id, resource_id, region, action_type, target_type, connection_id)` (with `connection_id` matching the resolved AWS connection, or `null` when none). Destructive actions require Startup+ (`destructive_remediation`) and `TUFF_ALLOW_LIVE_DESTRUCTIVE=true`.

**Request Body:**
```json
{
  "resource_id": "i-0123456789abcdef0",
  "action_type": "stop_instance",
  "region": "us-east-1",
  "target_type": "t3.micro",
  "scan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
}
```

**Response (`200 OK`):** Returns `confirmation_token`, `expires_at`, `is_destructive`, `snapshot_available`, `rollback_note`, and deterministic `artifacts`.

### `POST /api/execute`
Rate limit: `30` requests per `300s` per user.

Validates (`dry_run: true`) or executes (`dry_run: false`) a remediation action and returns deterministic AWS CLI and Terraform HCL `artifacts`. Live runs require `confirmation_token` from `/api/execute/confirm`; destructive live runs also require `confirm_resource_id` matching `resource_id`, Startup+ tier, and `TUFF_ALLOW_LIVE_DESTRUCTIVE=true`.

**Supported `action_type` values:**
- Non-destructive: `stop_instance`, `scale_instance` *(async — returns `202 Accepted` with `job_id`)*, `stop_rds`, `secure_s3`, `revoke_sg_ingress`, `set_log_retention`
- Destructive (gated by Startup+ + `TUFF_ALLOW_LIVE_DESTRUCTIVE=true` + `confirm_resource_id`): `delete_instance`, `delete_volume`, `delete_vpc`, `delete_rds`, `delete_nat_gateway`, `release_eip`

**Request Body:**
```json
{
  "resource_id": "i-0123456789abcdef0",
  "action_type": "stop_instance",
  "region": "us-east-1",
  "dry_run": false,
  "target_type": "t3.micro",
  "confirmation_token": "<token-from-execute-confirm>",
  "confirm_resource_id": "i-0123456789abcdef0"
}
```

**Responses:**
- `200 OK` — Synchronous remediation completed (or `dry_run: true` validation passed).
- `202 Accepted` — `scale_instance` started asynchronously (`{"status": "stopping", "job_id": "...", ...}`); poll `GET /api/execute/jobs/{job_id}`.

**Errors:**
- `402` — Destructive live action without Startup+ `destructive_remediation` entitlement.
- `403` — `dry_run=false` on a destructive action while `TUFF_ALLOW_LIVE_DESTRUCTIVE=false` (returns `detail.artifacts`).
- `400` — Missing/invalid/expired/reused `confirmation_token` (including tokens bound to a different `connection_id`), mismatched `confirm_resource_id`, invalid inputs, or missing AWS credentials.
- `502` — AWS API error or pre-flight failure (sanitized plain-English copy).

### `GET /api/execute/jobs/{job_id}`
Rate limit: `60` requests per `60s` per user.

Polls and advances an asynchronous remediation job (e.g., `scale_instance`) owned by the caller (`404` if not found).

### `GET /api/scans/drift`
*Requires Indie+ (`drift_history`).* Compares the active IAM role's two most recent `completed` or `partial` `InfrastructureLog` scans to compute scan-over-scan security drift and monthly waste delta. Findings are matched by `(id/resource_id, type/res_type/resource_type)`; security drift counts new findings affecting S3, Security Groups, or IAM.

**Response (`200 OK`):**
```json
{
  "status": "success",
  "has_comparison": true,
  "latest_scan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "previous_scan_id": "9a12bc34-1122-4455-8899-abcdef123456",
  "latest_timestamp": "2026-12-17T10:00:00+00:00",
  "previous_timestamp": "2026-12-16T10:00:00+00:00",
  "new_findings_count": 2,
  "resolved_findings_count": 1,
  "new_security_drift_count": 1,
  "latest_monthly_waste": 420.5,
  "previous_monthly_waste": 310.0,
  "waste_delta": 110.5,
  "new_findings": [],
  "resolved_findings": []
}
```
*Note: `new_findings` and `resolved_findings` are each capped at 20 items. When fewer than 2 completed/partial scans exist, `has_comparison` is `false`.*

```bash
curl -H "Authorization: Bearer $FIREBASE_TOKEN" http://localhost:8000/api/scans/drift
```

### `GET /api/portfolio/summary`
*Requires Agency (`portfolio_rollup`).* Aggregates latest scan findings, monthly cost, monthly savings, and critical count across every connected AWS account owned by the caller.

### `GET /api/schedules`, `POST /api/schedules`, `DELETE /api/schedules/{schedule_id}`
*Requires Indie+ (`scheduled_scans`).* Manages automated daily or weekly scan schedules (max 25 per user).

**`POST /api/schedules` Request Body:**
```json
{
  "connection_id": 2,
  "cadence": "daily",
  "regions": ["us-east-1", "eu-west-1"],
  "use_ai": false,
  "send_digest": true,
  "enabled": true
}
```

### `POST /api/internal/scheduled-scans/run`
Internal cron endpoint authenticated via `X-Tuff-Admin-Secret` (`TUFF_ADMIN_SECRET`); rate limit `10/60s` per IP. Atomically claims enabled due `scan_schedules` rows with per-row leases (`lease_owner`, `lease_expires_at`; `SELECT ... FOR UPDATE SKIP LOCKED` on PostgreSQL, conditional `UPDATE` elsewhere) and executes them across a bounded worker pool (`SCHEDULED_SCAN_MAX_WORKERS`, default `4`; `SCHEDULED_SCAN_LEASE_SECONDS`, default `900`). Each schedule runs in an isolated tenant-bound session and releases its lease on completion, skip, or failure (invoked daily by `.github/workflows/scheduled-scans.yml`).

**Response (`200 OK`):**
```json
{
  "status": "ok",
  "succeeded": 2,
  "failed": 0,
  "skipped": 1,
  "results": [
    {
      "schedule_id": 1,
      "user_id": "<firebase-uid>",
      "status": "completed",
      "scan_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
    }
  ]
}
```

---

## CloudTrail Least-Privilege IAM & Static Policy

### `POST /api/iam/least-privilege`
Rate limit: `10` requests per `300s` per user.

Inspects up to `150` CloudTrail `lookup_events` records over `lookback_days` (`1..90`, default `30`), builds a minimal `IDENTITY_POLICY`, and validates it via AWS IAM Access Analyzer (`validate_policy`).

**Request Body:**
```json
{
  "principal_name": "deploy-bot",
  "lookback_days": 30,
  "region": "us-east-1"
}
```

**Response (`200 OK`):**
```json
{
  "status": "success",
  "principal": "deploy-bot",
  "events_analyzed": 42,
  "actions_count": 12,
  "policy": { "Version": "2012-10-17", "Statement": [] },
  "validation_status": "VALID",
  "validation_findings": []
}
```

**Errors:**
- `400` — Missing AWS credentials.
- `502` — CloudTrail / Access Analyzer failure (returns sanitized plain-English AWS error copy).

### `POST /api/generate-iam-policy`
Returns Tuff's baseline `TUFFReadOnlyAccess`, `TUFFRemediationAccess`, `TUFFAutoScalingRemediationAccess`, and `TUFFEventBridgeAccess` IAM policy template.

---

## Integrations (Slack/Discord, GitHub PRs, Audit Reports)

### `GET /api/integrations/notifications`
*Requires Indie+ (`notifications`).* Lists registered Slack, Discord, and email channels with masked previews.

### `POST /api/integrations/notifications`
*Requires Indie+ (`notifications`).* Registers an SSRF-validated `"slack"`, `"discord"`, or Resend `"email"` channel. Targets are encrypted at rest with HKDF-SHA256 + AES-256-GCM (`v3.` envelope via `TUFF_SECRET_ENCRYPTION_KEY`; returns `503` if unset in production). Webhook URLs must match strict HTTPS/443 host/path allowlists and resolve to globally routable non-RFC 6598 IPs (`backend/egress.py`); outbound POSTs pin the resolved IP with TLS SNI.

```bash
curl -X POST http://localhost:8000/api/integrations/notifications \
  -H "Authorization: Bearer $FIREBASE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"channel_type":"slack","webhook_url":"https://hooks.slack.com/services/T000/B000/XXXX","enabled":true}'
```

### `DELETE /api/integrations/notifications/{channel_id}`
Deletes a notification channel owned by the caller (`404` if not found).

### `POST /api/integrations/notifications/digest`
*Requires Indie+ (`notifications`).* Dispatches a summary of the active role's latest completed or partial `InfrastructureLog` scan (plus drift deltas when `has_comparison: true`) to all enabled Slack, Discord, and Resend email channels.

### `GET /api/integrations/github/config`
*Requires Startup+ (`github_pr`).* Returns saved GitHub PR defaults (`repo`, `base_branch`, `file_path`) and masked credential status (`has_token`, `token_preview`) for the specified `connection_id` query parameter (or the caller's active default AWS connection). Never returns plaintext or encrypted tokens.

### `PUT /api/integrations/github/config`
*Requires Startup+ (`github_pr`).* Rate limit: `20` requests per `300s` per user. Upserts per-connection GitHub PR defaults and an optional repo-scoped GitHub token encrypted at rest with HKDF-SHA256 + AES-256-GCM (`backend/crypto.py`). Saving a token returns `503` when `TUFF_SECRET_ENCRYPTION_KEY` (or `ENCRYPTION_KEY`) is not configured. Passing `"revoke_token": true` clears the stored token while preserving repository defaults.

### `DELETE /api/integrations/github/config`
*Requires Startup+ (`github_pr`).* Deletes saved GitHub defaults and credentials for `connection_id` (or the active connection). Pass `?token_only=true` to revoke only the stored token while retaining repository defaults.

### `POST /api/integrations/github/pr`
*Requires Startup+ (`github_pr`).* Rate limit: `10` requests per `300s` per user.

Creates a branch from `base_branch` and opens a GitHub Pull Request containing a safe Markdown remediation proposal at `.tuff/remediations/<slug>.md` (referencing `file_path`, which must end in `.tf` or `.hcl`, without mutating live Terraform files directly). When `repo`, `base_branch`, `file_path`, or `github_token` are omitted, Tuff resolves the saved per-connection defaults and encrypted credential for `connection_id` (or the active AWS connection); any field provided in the request overrides the saved default for that PR.

**Request Body:**
```json
{
  "connection_id": 12,
  "repo": "owner/infra-repo",
  "file_path": "terraform/finops_remediations.tf",
  "base_branch": "main",
  "terraform_diff": "resource \"aws_s3_bucket_public_access_block\" \"b\" { ... }",
  "github_token": "<OPTIONAL_ONE_OFF_GITHUB_PAT>",
  "title": "Tuff FinOps Remediation",
  "branch_name": "tuff/remediation-s3",
  "resource_id": "my-bucket"
}
```

**Response (`200 OK`):**
```json
{
  "status": "success",
  "pr_url": "https://github.com/owner/infra-repo/pull/12",
  "pr_number": 12,
  "branch": "tuff/remediation-s3"
}
```

**Errors:**
- `502` — Upstream GitHub API failure (mapped by `_humanize_github_error` for `401`, `403`, `404`, `422`, and other statuses without exposing raw responses).

### `GET /api/reports/audit`
*Requires Startup+ (`audit_reports`); custom `brand_name` or `logo_url` requires Agency (`white_label_reports`).* Reports, drift and digests use the saved default role. Exports the caller's latest scan in `json`, `markdown` (table cells pipe-escaped), or `html` (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` and `Content-Disposition: attachment; filename="tuff-audit-report.html"`).

**Query Parameters:**
- `format` *(default: `"json"`)* — `"json"`, `"markdown"`, or `"html"` (`400` otherwise).
- `brand_name` *(default: `"Tuff FinOps"`, `1..100` chars)* — Custom agency title (Agency tier).
- `logo_url` *(optional `https://` URL, max `512` chars)* — Custom logo URL in HTML export (Agency tier).
- `account_alias` *(optional string, max `100` chars)* — Custom AWS account alias displayed in the report. Falls back to the active/default `AwsConnection.account_alias`.

```bash
curl -H "Authorization: Bearer $FIREBASE_TOKEN" \
  "http://localhost:8000/api/reports/audit?format=markdown&brand_name=Acme%20Cloud%20Advisory&account_alias=prod-aws"
```

---

## Billing & Webhooks

### `POST /api/subscriptions`

Authenticated checkout accepts `{"tier":"indie","plan":"monthly","currency":"USD"}`. Choose indie, startup or agency, monthly or yearly, USD or INR. USD returns `provider: "paypal"` and an `approval_url` to open in the browser. INR returns `subscription_id` and the public `key` for Razorpay Checkout. Matching unfinished checkouts are reused. Conflicting subscriptions return 409.

With `PAYPAL_PRODUCT_ID` configured, checkout finds or creates the requested USD plan under that product and caches the plan ID for future requests.

### `POST /api/subscriptions/upgrade`
Rate limit: `10` requests per `300s` per user.

Starts an `indie` → `startup` → `agency` upgrade (`{"tier":"startup","plan":"monthly","currency":"USD"}`). Preserves existing active tier and `paid_until` until payment completes. Returns `400` if the target tier is not strictly higher than the caller's current tier.

### `POST /api/user/verify-payment`

Send the Razorpay callback fields `razorpay_subscription_id`, `razorpay_payment_id` and `razorpay_signature`. A confirmed charge returns the user's tier and credits. A 202 response means payment is pending.

### `GET /api/subscriptions` and `POST /api/subscriptions/cancel`

Check status and paid-through time or request cancellation. Active subscriptions cancel at cycle end. Unfinished checkouts cancel immediately.

### `GET /api/admin/billing/health`
Admin-only readiness probe requiring `X-Tuff-Admin-Secret` (`TUFF_ADMIN_SECRET`); reports `razorpay_enabled`, `razorpay_webhook_configured`, `paypal_enabled`, and `paypal_mode`.

### `POST /api/webhooks/razorpay`

Enforces a 1 MiB body cap and IP rate limit (`120/60s`). Verifies the raw body signature. Subscription events reconcile the locally bound subscription against Razorpay. Paid cycles grant credits once, including when callbacks and webhook retries overlap. Legacy order verification remains available for open orders. The API checks payment amount, currency, order ID and capture status before fulfillment.

### `POST /api/webhooks/paypal`

Enforces a 1 MiB body cap and IP rate limit (`120/60s`). Verifies the event with PayPal using the configured webhook ID. A matching completed USD sale extends access and grants credits once per sale ID. Lifecycle events update the subscription status. See [PayPal setup](../SETUP.md#paypal-usd-subscriptions) for the webhook event list.

### `POST /api/webhooks/aws`
Requires per-connection `X-Tuff-Webhook-Token` header (generated via `POST /api/aws/connection/{connection_id}/webhook-token`; no `?user_id=` or global `AWS_WEBHOOK_SECRET`). Enforces a 1 MiB body cap, IP rate limiting, SNS X.509 signature + strict `SigningCertURL` + `TopicArn` verification, `MessageId` deduplication (`aws_webhook_events`), and prunes findings for deleted EC2/EBS/RDS/S3/VPC/NAT/EIP resources.

---

## Logs, Alerts & AI Helpers

- `GET /api/logs/infrastructure` & `GET /api/logs/infrastructure/{scan_id}` — Scan history (`limit` `1..200`).
- `GET /api/logs/execution` — Live remediation audit trail (`limit` `1..200`).
- `POST /api/action-logs` & `GET /api/action-logs` — Approve/Dismiss finding log (`action`: `"Approved" | "Dismissed"`).
- `POST /api/alerts/config`, `GET /api/alerts/config`, `DELETE /api/alerts/config/{config_id}` — *Indie+ (`alerts`).* Alert threshold rules (`metric`: `"cpu" | "save" | "cur"`, `thresholdType`: `"above" | "below"`).
- `POST /api/alerts/evaluate` & `GET /api/alerts/triggered` — *Indie+ (`alerts`).* Threshold evaluation (1-hour per-config/resource deduplication) and alert history.
- `POST /api/humanize` — Rate limit `30/300s`. Rewrites technical finding text into plain English via ZDR AI (consuming 1 unit of `ai_explanations_per_month` with refund on provider failure). Gracefully returns a deterministic fallback (`fallback: true`, `reason: "ai_unconfigured" | "quota_exhausted" | "provider_error"`).
