-- Safe rollback for 001_razorpay_billing.sql.
-- Drops only the added indexes and nullable metadata columns; preserves all rows,
-- user_subscriptions data, razorpay_plans.catalog_key, and razorpay_plans.plan_id.
-- Usage: psql "$DATABASE_URL" -f backend/migrations/001_razorpay_billing_rollback.sql

BEGIN;

DROP INDEX IF EXISTS uq_user_subscriptions_razorpay_subscription_id;
DROP INDEX IF EXISTS ix_razorpay_plans_plan_id;
DROP INDEX IF EXISTS ix_razorpay_plans_mode_version;

ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS updated_at;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS created_at;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS last_verified_at;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS status;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS amount;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS currency;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS billing_cycle;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS tier;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS pricing_version;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS merchant_account;
ALTER TABLE IF EXISTS razorpay_plans DROP COLUMN IF EXISTS mode;

COMMIT;
