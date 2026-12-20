-- Additive, idempotent PostgreSQL migration for Razorpay billing metadata and indexes.
-- Safe to run multiple times; never drops, renames, or truncates existing data.
-- Usage: psql "$DATABASE_URL" -f backend/migrations/001_razorpay_billing.sql

BEGIN;

ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS mode VARCHAR;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS merchant_account VARCHAR;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS pricing_version VARCHAR;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS tier VARCHAR;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS billing_cycle VARCHAR;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS currency VARCHAR;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS amount INTEGER;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS status VARCHAR DEFAULT 'active';
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS last_verified_at TIMESTAMP;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS created_at TIMESTAMP;
ALTER TABLE IF EXISTS razorpay_plans ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP;

CREATE INDEX IF NOT EXISTS ix_razorpay_plans_mode_version
    ON razorpay_plans (mode, pricing_version, status);

CREATE INDEX IF NOT EXISTS ix_razorpay_plans_plan_id
    ON razorpay_plans (plan_id);

CREATE UNIQUE INDEX IF NOT EXISTS uq_user_subscriptions_razorpay_subscription_id
    ON user_subscriptions (razorpay_subscription_id)
    WHERE razorpay_subscription_id IS NOT NULL;

COMMIT;
