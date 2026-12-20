# Tuff Backend REST API Reference

Base URL (local): `http://localhost:8000`  
Interactive OpenAPI docs: `GET /docs` (disabled automatically when `ENVIRONMENT=production`).

## Authentication & Headers

Authenticated routes require a Firebase ID token:

```http
Authorization: Bearer <FIREBASE_ID_TOKEN>
Content-Type: application/json
```

Webhook and admin endpoints use dedicated secret/signature headers instead of Firebase Bearer auth:
- `POST /api/webhooks/razorpay`: `x-razorpay-signature` (and optional `x-razorpay-event-id`)
- `POST /api/webhooks/aws`: `X-Tuff-Webhook-Secret`
- `GET /api/admin/billing/health`: `X-Tuff-Admin-Secret`

Common error responses:
- `401 Unauthorized` — Missing/invalid Firebase ID token or webhook signature.
- `422 Unprocessable Entity` — Request validation failure. A custom `RequestValidationError` handler returns plain-English field messages and never echoes raw input values (preventing accidental reflection of pasted secrets).
- `429 Too Many Requests` — Rate limit exceeded (includes `Retry-After` header).
- `500 Internal Server Error` — Generic, sanitized error copy (`"Something went wrong on our side..."` from the global exception handler, or `"Sign-in verification is temporarily unavailable..."` when `FIREBASE_PROJECT_ID` is unset). Stack traces, secrets, and internal env var names are never returned.
- `503 Service Unavailable` — Temporary database unavailability (on onboarding/connection save) or missing AI provider configuration (`use_ai=true`).

*Error sanitization contract:* Backend handlers map upstream AWS/botocore and GitHub failures to plain-English copy (`_humanize_aws_error`, `_humanize_github_error`) and redact key-like tokens (`AKIA`/`ASIA`, `gh*_*`, `sk-*`) and credentialed URIs (`_redact_secrets_in_text`) before logging or storing failure strings. On the client, `app/lib/config.ts` exposes `sanitizeErrorText` and `extractSafeErrorMessageFromBody` to guard against leaking stack traces, internal env var names, DB internals, HTML error pages, or secret patterns.

---

## Health & Diagnostics

### `GET /api/health`
Unauthenticated service health check.

**Response (`200 OK`):**
```json
{
  "status": "healthy",
  "service": "TUFF Backend",
  "version": "1.0.0",
  "ai_configured": true,
  "payments_configured": true,
  "live_destructive_enabled": false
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
    "github_pr": false,
    "audit_reports": false,
    "cloudtrail_iam": false
  },
  "aws_accounts_count": 0
}
```

The profile includes `ai_remaining` for the current UTC calendar month. Each successful AI explanation uses one allowance. Deferred findings still receive rule-based analysis. Once the allowance is exhausted, AI scans return HTTP 402 and `use_ai=false` remains available. The legacy credits balance is separate from this allowance.

GitHub PR creation, audit exports and CloudTrail IAM synthesis return HTTP 402 (`TUFF_FEATURE_REQUIRES_UPGRADE`) without the corresponding entitlement. Production scans require saved IAM roles.

**`TIER_ENTITLEMENTS` by Plan Tier:**
| Tier | `max_aws_accounts` | `ai_explanations_per_month` | `github_pr` | `audit_reports` | `cloudtrail_iam` |
| --- | --- | --- | --- | --- | --- |
| `free` | `1` | `15` | `false` | `false` | `false` |
| `indie` | `3` | `10000` | `false` | `false` | `false` |
| `startup` | `10` | `50000` | `true` | `true` | `true` |
| `agency` | `25` | `200000` | `true` | `true` | `true` |
| `pro` *(legacy)* | `10` | `50000` | `true` | `true` | `true` |

### `GET /api/me/bootstrap`
Loads dashboard slices in a single authenticated database session. When `profile` is included, `payload.profile` returns `tier`, `credits`, `user_id`, `credits_per_finding`, `entitlements`, and `aws_accounts_count`.

**Query Parameters:**
- `include` *(string, default: `"profile"`)* — Comma-separated values from `profile`, `alerts`, `logs`, or `all`.
- `logs_limit` *(integer, default: `100`, range `1..500`)*
- `alerts_limit` *(integer, default: `100`, range `1..500`)*

**Errors:** `400` if `include` contains an unknown slice name.

```bash
curl -H "Authorization: Bearer $FIREBASE_TOKEN" \
  "http://localhost:8000/api/me/bootstrap?include=all&logs_limit=50"
```

---

## Zero-Custody AWS Onboarding & Connections

### `GET /api/aws/onboarding`
Generates or returns the caller's unique `ExternalId`, CloudFormation YAML template, AWS Quick-Create console URL, onboarding readiness flag, and saved `AwsConnection` records.

**Response (`200 OK`):**
```json
{
  "external_id": "<server-generated-token>",
  "tuff_aws_account_id": "123456789012",
  "onboarding_configured": true,
  "cloudformation_template": "AWSTemplateFormatVersion: '2010-09-09'...",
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
  "role_arn": "arn:aws:iam::123456789012:role/TuffReadOnlyAuditRole"
}
```
- `region` accepts a valid AWS region or `"all"`.
- `use_ai: false` runs **No-AI Deterministic Mode** (`0` credits consumed).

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

### `POST /api/execute`
Rate limit: `30` requests per `300s` per user.

Validates (`dry_run: true`) or executes (`dry_run: false`) a remediation action and returns deterministic AWS CLI and Terraform HCL `artifacts`.

**Supported `action_type` values:**
- Non-destructive: `stop_instance`, `scale_instance`, `stop_rds`, `secure_s3`, `revoke_sg_ingress`, `set_log_retention`, `release_eip`
- Destructive (gated by `TUFF_ALLOW_LIVE_DESTRUCTIVE=true` when `dry_run=false`): `delete_instance`, `delete_volume`, `delete_vpc`, `delete_rds`, `delete_nat_gateway`

**Request Body:**
```json
{
  "resource_id": "i-0123456789abcdef0",
  "action_type": "stop_instance",
  "region": "us-east-1",
  "dry_run": true,
  "target_type": "t3.micro"
}
```

**Errors:**
- `403` — `dry_run=false` on a destructive action while `TUFF_ALLOW_LIVE_DESTRUCTIVE=false` (returns `detail.artifacts` with CLI & Terraform diffs).
- `400` — Invalid `region`, `resource_id`, `action_type`, `target_type`, or missing AWS credentials.
- `502` — AWS API error or pre-flight validation failure (returns sanitized plain-English copy; RDS deletion-protection errors return user guidance, and stored `result.error` values are secret-redacted).

### `GET /api/scans/drift`
Compares the active IAM role's two most recent `completed` or `partial` `InfrastructureLog` scans to compute scan-over-scan security drift and monthly waste delta. Findings are matched by `(id/resource_id, type/res_type/resource_type)`; security drift counts new findings affecting S3, Security Groups, or IAM.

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
Lists registered Slack and Discord webhook channels for the caller.

### `POST /api/integrations/notifications`
Registers an HTTPS webhook channel (`channel_type`: `"slack"` or `"discord"`). Rejects non-HTTPS, embedded credentials, and private/loopback/internal hosts (`400`).

```bash
curl -X POST http://localhost:8000/api/integrations/notifications \
  -H "Authorization: Bearer $FIREBASE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"channel_type":"slack","webhook_url":"https://hooks.slack.com/services/T000/B000/XXXX","enabled":true}'
```

### `DELETE /api/integrations/notifications/{channel_id}`
Deletes a notification channel owned by the caller (`404` if not found).

### `POST /api/integrations/notifications/digest`
Dispatches a summary of the active role's latest completed or partial `InfrastructureLog` scan to all enabled notification channels. When at least two `completed`/`partial` scans exist (`has_comparison: true`), Slack and Discord payloads include the scan-over-scan drift summary (`new_findings_count`, `new_security_drift_count`, `resolved_findings_count`, and `waste_delta`).

### `POST /api/integrations/github/pr`
Rate limit: `10` requests per `300s` per user.

Creates a branch from `base_branch`, appends/writes `terraform_diff` to `file_path`, and opens a GitHub Pull Request.

**Request Body:**
```json
{
  "repo": "owner/infra-repo",
  "file_path": "terraform/finops_remediations.tf",
  "base_branch": "main",
  "terraform_diff": "resource \"aws_s3_bucket_public_access_block\" \"b\" { ... }",
  "github_token": "<GITHUB_PAT>",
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
Reports, drift and digests use the saved default role. An alias customizes the report label only. Historical scans without a recorded role remain in user history and are excluded when a saved role is active.

Exports the caller's latest scan in `json`, `markdown`, or white-label `html` format.

**Query Parameters:**
- `format` *(default: `"json"`)* — `"json"`, `"markdown"`, or `"html"` (`400` otherwise).
- `brand_name` *(default: `"Tuff FinOps"`, `1..100` chars)* — Custom agency title in exported report.
- `account_alias` *(optional string, max `100` chars)* — Custom AWS account alias displayed in the report (`account_alias` in JSON, `- **Account:**` in Markdown, `<strong>Account:</strong>` in HTML). When omitted or blank, falls back to the `account_alias` of the caller's active/default `AwsConnection`.

```bash
curl -H "Authorization: Bearer $FIREBASE_TOKEN" \
  "http://localhost:8000/api/reports/audit?format=markdown&brand_name=Acme%20Cloud%20Advisory&account_alias=prod-aws"
```

---

## Billing & Webhooks

All outbound Razorpay REST v1 calls go through `RazorpayGateway` (`backend/razorpay_service.py`), a direct `httpx` client (`https://api.razorpay.com/v1`, `10s` timeout / `5s` connect timeout, HTTP Basic auth). Non-idempotent `POST` requests (such as `create_subscription`, `create_plan`, and `cancel_subscription`) are **never** automatically retried. Order and subscription callback signatures are verified with stdlib constant-time `hmac.compare_digest` (HMAC-SHA256). Legacy `razorpay_client` remains initialized solely for backward compatibility with existing test patches.

**`RazorpayGatewayError` Categories & HTTP Mapping:**
| Category | Upstream Trigger | HTTP Status | `retryable` |
| --- | --- | --- | --- |
| `config_missing` | Missing, placeholder, or invalid-prefix credentials | `503` | `false` |
| `auth_failed` | `401` / `403` | `503` | `false` |
| `unsupported_plan` | `400` / `422` mentioning `currency`, `international`, `not enabled`, `not supported`, or `feature` | `502` | `false` |
| `invalid_request` | Other `400` / `422` or unexpected non-2xx status | `502` | `false` |
| `rate_limited` | `429` | `503` | `true` |
| `timeout` | `httpx.TimeoutException` | `504` | `true` |
| `connection_error` | `httpx.TransportError` | `502` | `true` |
| `provider_error` | `>= 500`, or non-JSON / non-object `2xx` | `502` | `true` |
| `unexpected` | Other client/runtime exceptions | `502` | `false` |

Every failure receives a 12-character hex `correlation_id` and logs a redacted warning (`redact_razorpay_text` masks `rzp_*`, `AKIA`/`ASIA`, `Bearer`/`Basic` headers, and credentialed DB URIs) before returning `safe_message`.

### Pre-Provisioned Plan Catalog
Customer checkout **never** calls `plan.create` lazily. Plans from `PLAN_CATALOG` (`PURCHASABLE_TIERS`: `indie`, `startup`, `agency`; `PURCHASABLE_CYCLES`: `monthly`, `yearly`; currencies: `INR`, `USD` — 12 combinations) must be pre-provisioned via `python -m scripts.sync_razorpay_plans` and stored in `razorpay_plans`.

Each row is keyed by a canonical, key-rotation-safe `catalog_key`:
```text
{mode}:{merchant_account}:{pricing_version}:{tier}:{cycle}:{CURRENCY}:{amount}
```
- `mode`: `test` or `live` (derived from `RAZORPAY_KEY_ID` prefix)
- `merchant_account`: `RAZORPAY_MERCHANT_ID` (default `"default"` in `backend/app.py`; see `SETUP.md` note on the CLI's `--merchant-account` flag / env var)
- `pricing_version`: `RAZORPAY_PRICING_VERSION` (default `"v1"`)
- `amount`: integer minor units (`inr_paise` or `usd_cents`)

Rotating `RAZORPAY_KEY_ID` / `RAZORPAY_KEY_SECRET` within the same mode and merchant account preserves all existing mappings.

### `GET /api/admin/billing/health`
Secret-gated readiness probe checking Razorpay credentials, API access (`list_plans(count=1)`, `list_subscriptions(count=1)`), and database `razorpay_plans` mappings without exposing secrets or API keys.

**Headers:**
```http
X-Tuff-Admin-Secret: <TUFF_ADMIN_SECRET>
```

**Response (`200 OK`):**
```json
{
  "configured": true,
  "mode": "test",
  "pricing_version": "v1",
  "plans_api_ok": true,
  "subscriptions_api_ok": true,
  "plans_api_error": null,
  "subscriptions_api_error": null,
  "expected_combinations": 12,
  "valid_mappings": 12,
  "missing_mappings": [],
  "stale_mappings": [],
  "unsupported_currencies": [],
  "currencies_ready": {
    "INR": true,
    "USD": true
  },
  "ready": true
}
```
When either API probe fails, `plans_api_error` / `subscriptions_api_error` returns the redacted `RazorpayGatewayError.to_safe_dict()` object (`operation`, `category`, `upstream_status`, `http_status`, `safe_message`, `correlation_id`, `retryable`).

**Errors:**
- `401 Unauthorized` — Missing or invalid `X-Tuff-Admin-Secret` header (`hmac.compare_digest`).
- `503 Service Unavailable` — `TUFF_ADMIN_SECRET` is unset or a placeholder value.

```bash
curl -H "X-Tuff-Admin-Secret: $TUFF_ADMIN_SECRET" \
  http://localhost:8000/api/admin/billing/health
```

### `POST /api/subscriptions`

Authenticated checkout accepts `{"tier":"indie","plan":"monthly","currency":"INR"}`. Choose `indie`, `startup`, or `agency`, `monthly` or `yearly`, and `USD` or `INR` (`PricingModal.tsx` defaults to `INR`; users can toggle to `USD`). Returns `{"subscription_id": "...", "key": "rzp_..."}` for Razorpay Checkout.

Existing subscriptions are checked and reconciled **before** resolving the pre-provisioned plan mapping (so matching unfinished checkouts are reused even if a catalog entry is later rotated or disabled). For new checkouts, `_plan_id()` performs a strictly read-only `resolve_plan_mapping()` lookup **before** acquiring the `UserSubscription` write lock. `create_subscription` attaches metadata `notes` containing `user_id`, `tier`, `plan`, `currency`, `pricing_version`, and `catalog_key`, sets `total_count` (`120` monthly / `10` yearly) and `expire_by` (`+1800s`), and rolls back cleanly on failure.

**Errors:**
- `400 Bad Request` — Invalid `tier`, `plan`, or `currency`.
- `409 Conflict` — Conflicting active/paid subscription or unfinished checkout for a different plan/cycle/currency.
- `500 Internal Server Error` — Subscription was created at Razorpay but failed to persist locally.
- `502 Bad Gateway` — Upstream Razorpay failure (`unsupported_plan`, `invalid_request`, `connection_error`, `provider_error`), or ambiguous `create_subscription` failure (`timeout`, `connection_error`, `provider_error`, or missing ID) requiring a billing status check before retrying.
- `503 Service Unavailable` — Razorpay credentials/webhook secret are not configured (`config_missing`), Razorpay returned `401`/`403` (`auth_failed`), rate limited (`rate_limited`), or the pre-provisioned `razorpay_plans` mapping is missing/stale/inactive.
- `504 Gateway Timeout` — Razorpay request timeout on non-ambiguous gateway calls.

```bash
curl -X POST http://localhost:8000/api/subscriptions \
  -H "Authorization: Bearer $FIREBASE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"tier":"indie","plan":"monthly","currency":"INR"}'
```

### `POST /api/user/verify-payment`

Send the Razorpay callback fields `razorpay_subscription_id`, `razorpay_payment_id`, and `razorpay_signature` (or legacy `razorpay_order_id`, `razorpay_payment_id`, `razorpay_signature`). Signatures are verified with constant-time HMAC-SHA256 (`payment_id|subscription_id` for subscriptions; `order_id|payment_id` for legacy orders). A confirmed charge returns the user's `tier` and `credits`. A `202` response means payment is pending. Legacy order fulfillment locks the `UserSubscription` row with `SELECT ... FOR UPDATE` before updating tier and credits.

### `GET /api/subscriptions` and `POST /api/subscriptions/cancel`

Check status and paid-through time or request cancellation. Active subscriptions cancel at cycle end (`cancel_at_cycle_end: true`). Unfinished checkouts cancel immediately. Reconciliation enforces a monotonic terminal-status guard: once local `billing_status` is `completed`, `expired`, or `cancelled`, non-terminal remote statuses are ignored and logged.

On the frontend (`app/components/PricingModal.tsx`), a synchronous ref guard (`actionInFlightRef`) prevents duplicate clicks across checkout start, cancel/discard, and modal close; a `payment.failed` SDK listener resets checkout state and surfaces sanitized failure messages; and unfinished checkouts (`status === "created"`) highlight the matching option as `"Resume Checkout"` while disabling non-matching paid tiers.

### `POST /api/webhooks/razorpay`

Verifies the raw body HMAC-SHA256 signature (`x-razorpay-signature`) and deduplicates by `x-razorpay-event-id` (or payload `id` / SHA-256 body hash).

- **`subscription.*` events:** Validate that `payload.subscription` and `payload.subscription.entity` are JSON objects and `id` is a non-empty string (`400 Bad Request` otherwise). Reconcile the locally bound `UserSubscription` under a row lock (`SELECT ... FOR UPDATE`). Paid cycles grant credits once, and terminal local statuses (`completed`, `expired`, `cancelled`) never regress to non-terminal statuses.
- **`payment.failed` events:** Recorded in `PaymentWebhookEvent` and logged with redacted `event_id`, `has_order`, and `reason` (truncated to 64 characters).
- **Legacy `payment.captured` / `order.paid` events:** Verify payment amount, currency, order ID, and capture status against Razorpay, and lock the `UserSubscription` row with `SELECT ... FOR UPDATE` before fulfillment.

**Errors:**
- `400 Bad Request` — Invalid JSON body, non-object JSON payload, malformed `subscription.*` payload, or missing subscription ID.
- `401 Unauthorized` — Invalid `x-razorpay-signature`.
- `503 Service Unavailable` — `RAZORPAY_WEBHOOK_SECRET` is unset or a placeholder.

### `POST /api/webhooks/aws`
Requires `X-Tuff-Webhook-Secret` matching `AWS_WEBHOOK_SECRET` and query param `user_id`. Confirms trusted AWS SNS subscriptions (`https://sns.*.amazonaws.com`) and prunes findings for deleted EC2/EBS/RDS/S3/VPC resources.

---

## Logs, Alerts & AI Helpers

- `GET /api/logs/infrastructure` & `GET /api/logs/infrastructure/{scan_id}` — Scan history (`limit` `1..200`).
- `GET /api/logs/execution` — Live remediation audit trail (`limit` `1..200`).
- `POST /api/action-logs` & `GET /api/action-logs` — Approve/Dismiss finding log (`action`: `"Approved" | "Dismissed"`).
- `POST /api/alerts/config`, `GET /api/alerts/config`, `DELETE /api/alerts/config/{config_id}` — Alert threshold rules (`metric`: `"cpu" | "save" | "cur"`, `thresholdType`: `"above" | "below"`).
- `POST /api/alerts/evaluate` & `GET /api/alerts/triggered` — Threshold evaluation (1-hour per-config/resource deduplication) and alert history.
- `POST /api/humanize` — Rewrites technical finding text into plain English via ZDR AI with pre-inference pseudonymization.
