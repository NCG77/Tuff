from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    Index,
    Integer,
    JSON,
    String,
    Text,
    create_engine,
    event,
    inspect,
    text,
)
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from datetime import datetime, timezone
from typing import Any
import logging
import os
import re
import threading

import socket
import time
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from dotenv import load_dotenv

# Load backend/.env.local, then backend/.env, then fall back to the repository
# root .env (e.g., DATABASE_URL written by `neon init`). Earlier files and
# existing process environment variables take precedence.
_HERE = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(_HERE, ".env.local"))
load_dotenv(os.path.join(_HERE, ".env"))
load_dotenv(os.path.join(_HERE, os.pardir, ".env"))

logger = logging.getLogger(__name__)

_LOCAL_DB_HOSTS = {"localhost", "127.0.0.1", "::1"}
_CREDENTIAL_URI_RE = re.compile(r"(://)[^:@/\s]+:[^@/\s]+(@)")


def redact_db_credentials(message: str) -> str:
    """Mask ``user:password`` inside URI-like substrings before logging."""
    return _CREDENTIAL_URI_RE.sub(r"\1***:***\2", message)


def normalize_database_url(raw_url: str | None) -> str:
    """Normalize a DATABASE_URL for SQLAlchemy and Neon Serverless PostgreSQL.

    - Falls back to local SQLite when unset.
    - Converts legacy ``postgres://`` and bare ``postgresql://`` schemes to
      ``postgresql+psycopg://`` so psycopg v3 options (e.g.
      ``prepare_threshold=None`` on Neon ``-pooler`` hosts) actually trigger.
    - Ensures ``sslmode=require`` is present for non-local PostgreSQL hosts
      (required by Neon and most managed PostgreSQL providers).
    """
    if not raw_url or not raw_url.strip():
        logger.warning("DATABASE_URL is not set. Defaulting to ephemeral SQLite database.")
        return "sqlite:///./tuff_local.db"

    url = raw_url.strip()
    if url.startswith("postgres://"):
        # Normalize legacy postgres:// URI provided by platforms like Render
        url = url.replace("postgres://", "postgresql+psycopg://", 1)
    elif url.startswith("postgresql://"):
        # Route bare postgresql:// through psycopg v3 so pooler knobs take effect
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)

    if url.startswith("sqlite"):
        return url

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.port == 6543:
        logger.warning(
            "DATABASE_URL uses port 6543 (transaction pooler). Prefer Neon PostgreSQL "
            "or direct/session mode on port 5432 to avoid connection stalls."
        )

    if host and host not in _LOCAL_DB_HOSTS:
        query_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        if "sslmode" not in query_params:
            query_params["sslmode"] = "require"
            parsed = parsed._replace(query=urlencode(query_params))
            url = urlunparse(parsed)

    return url


def build_engine_options(database_url: str) -> tuple[dict, dict]:
    """Return ``(connect_args, engine_kwargs)`` tuned for SQLite or Neon Postgres.

    Enables ``pool_pre_ping`` for all engines. For PostgreSQL, sets
    ``connect_timeout=15`` (for Neon serverless cold-wake), ``pool_recycle=180``
    (under Neon's 5-minute idle suspend), and disables psycopg v3 prepared
    statements (``prepare_threshold=None``) on ``-pooler`` hostnames.
    """
    connect_args: dict = {}
    engine_kwargs: dict = {
        "echo": False,
        "pool_pre_ping": True,
    }

    if database_url.startswith("sqlite"):
        # SQLite is fine for local preview; FastAPI serves requests from worker
        # threads, so check_same_thread must be disabled. Connection pooling
        # knobs below are Postgres-specific and are skipped here.
        connect_args["check_same_thread"] = False
    else:
        # Allow enough connect_timeout for Neon serverless compute cold-wake
        # (~0.5-2s typical) and recycle connections under Neon's 5m idle suspend.
        connect_args["connect_timeout"] = 15
        is_pooler = "-pooler" in database_url
        if is_pooler:
            if database_url.startswith("postgresql+psycopg:"):
                # psycopg v3 auto-prepares statements, which conflicts with PgBouncer
                # transaction pooling on Neon's `-pooler` hostnames.
                connect_args["prepare_threshold"] = None
            # Neon's `-pooler` (PgBouncer) rejects libpq startup `options`
            # parameters (e.g. statement_timeout). Those timeouts are applied
            # transaction-locally inside `_apply_rls_on_after_begin` instead.
        else:
            connect_args["options"] = (
                "-c statement_timeout=30000 "
                "-c idle_in_transaction_session_timeout=60000 "
                "-c lock_timeout=5000"
            )

        engine_kwargs.update(
            {
                "pool_size": 5,
                "max_overflow": 10,
                "pool_recycle": 180,
                "pool_timeout": 30,
            }
        )

    return connect_args, engine_kwargs


DATABASE_URL = normalize_database_url(os.getenv("DATABASE_URL"))
_connect_args, _engine_kwargs = build_engine_options(DATABASE_URL)

_IS_POOLER_POSTGRES = (
    DATABASE_URL.startswith("postgresql") and "-pooler" in DATABASE_URL
)

engine = create_engine(DATABASE_URL, connect_args=_connect_args, **_engine_kwargs)

def _neon_connector():
    """Keep a short-lived last-known address for local DNS outages, scoped to one engine."""
    cached = {}

    def connect(dialect, connection_record, args, params):
        host = params.get("host", "")
        if not host.endswith(".neon.tech") or params.get("hostaddr") or "," in host:
            return None
        # Keep the original hostname for SNI and certificate verification.
        import certifi
        options = dict(params, sslmode="verify-full")
        options.setdefault("sslrootcert", certifi.where())
        for delay in (0, 0.25, 0.75):
            if delay:
                time.sleep(delay)
            try:
                addresses = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
                address = addresses[0][4][0]
                break
            except socket.gaierror:
                previous = cached.get(host)
                if previous and time.monotonic() - previous[0] < 300:
                    logger.warning("Neon DNS unavailable. Retrying with recent address and verified TLS.")
                    return dialect.connect(*args, **options, hostaddr=previous[1])
        else:
            # Allow libpq a final lookup, including IPv6 on IPv6-only networks.
            return dialect.connect(*args, **options)
        connection = dialect.connect(*args, **options, hostaddr=address)
        cached[host] = (time.monotonic(), address)
        return connection

    return connect


if engine.dialect.name == "postgresql" and os.getenv("TUFF_NEON_DNS_RETRY") == "1":
    event.listen(engine, "do_connect", _neon_connector())

SessionLocal = sessionmaker(autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    """Current UTC time as a naive datetime.

    The timestamp columns below are ``TIMESTAMP WITHOUT TIME ZONE``, so values
    must be naive to avoid the driver silently converting them. Everything
    stored is UTC; ``format_datetime`` in app.py re-attaches the zone on the
    way out so clients don't misread the value as local time.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


class UserSubscription(Base):
    __tablename__ = "user_subscriptions"

    user_id: Mapped[str] = mapped_column(String, primary_key=True, index=True)
    subscription_tier: Mapped[str] = mapped_column(String, default="free", nullable=False)
    ai_month: Mapped[str | None] = mapped_column(String, nullable=True)
    ai_used: Mapped[int | None] = mapped_column(Integer, nullable=True)
    razorpay_customer_id: Mapped[str | None] = mapped_column(String, nullable=True)
    razorpay_subscription_id: Mapped[str | None] = mapped_column(String, nullable=True)
    paypal_subscription_id: Mapped[str | None] = mapped_column(String, nullable=True)
    paypal_approval_url: Mapped[str | None] = mapped_column(String, nullable=True)
    billing_plan_id: Mapped[str | None] = mapped_column(String, nullable=True)
    billing_tier: Mapped[str | None] = mapped_column(String, nullable=True)
    billing_currency: Mapped[str | None] = mapped_column(String, nullable=True)
    billing_cycle: Mapped[str | None] = mapped_column(String, nullable=True)
    billing_status: Mapped[str | None] = mapped_column(String, nullable=True)
    paid_cycles: Mapped[int | None] = mapped_column(Integer, nullable=True)
    paid_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    cancel_requested: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    @property
    def effective_tier(self):
        if self.paid_until and self.paid_until <= utcnow():
            return "free"
        return self.subscription_tier

    credits: Mapped[int] = mapped_column(Integer, default=1000, nullable=False)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)


class PayPalSale(Base):
    __tablename__ = "paypal_sales"

    sale_id: Mapped[str] = mapped_column(String, primary_key=True)
    subscription_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    paid_until: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class BillingPlan(Base):
    __tablename__ = "razorpay_plans"

    catalog_key: Mapped[str] = mapped_column(String, primary_key=True)
    plan_id: Mapped[str] = mapped_column(String, nullable=False)


class PaymentOrder(Base):
    """Server-side record of every Razorpay order Tuff creates.

    Verification is checked against this table so that a payment can only ever
    be redeemed once, and only by the user the order was created for. Without
    it, a valid signature could be replayed indefinitely for free credits.
    """

    __tablename__ = "payment_orders"

    order_id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    plan: Mapped[str] = mapped_column(String, nullable=False)
    amount: Mapped[int] = mapped_column(Integer, nullable=False)
    currency: Mapped[str] = mapped_column(String, nullable=False, default="INR")
    status: Mapped[str] = mapped_column(String, nullable=False, default="created")  # created | paid | failed
    payment_id: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class AlertConfig(Base):
    __tablename__ = "alert_configs"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    connection_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    role_arn: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_type: Mapped[str] = mapped_column(String, nullable=False)
    metric: Mapped[str] = mapped_column(String, nullable=False)
    threshold: Mapped[float] = mapped_column(Float, nullable=False)
    threshold_type: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)
    active: Mapped[bool | None] = mapped_column(Boolean, default=True)


class TriggeredAlert(Base):
    __tablename__ = "triggered_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    connection_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    role_arn: Mapped[str | None] = mapped_column(String, nullable=True)
    config_id: Mapped[str] = mapped_column(String, nullable=False)
    resource_id: Mapped[str] = mapped_column(String, nullable=False)
    resource_type: Mapped[str] = mapped_column(String, nullable=False)
    metric: Mapped[str] = mapped_column(String, nullable=False)
    value: Mapped[float] = mapped_column(Float, nullable=False)
    threshold: Mapped[float] = mapped_column(Float, nullable=False)
    condition: Mapped[str] = mapped_column(String, nullable=False)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)

    # Supports the "was this exact alert already recorded recently?" lookup that
    # keeps repeated evaluations from filling the history with duplicates.
    __table_args__ = (
        Index("ix_triggered_alerts_dedupe", "user_id", "config_id", "resource_id", "timestamp"),
    )

class InfrastructureLog(Base):
    __tablename__ = "infrastructure_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String, nullable=False, unique=True, index=True)
    user_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    region: Mapped[str] = mapped_column(String, nullable=False)
    # Older scans cannot be reliably assigned to a saved role.
    role_arn: Mapped[str | None] = mapped_column(String, nullable=True)
    findings: Mapped[Any] = mapped_column(JSON, nullable=False)
    findings_count: Mapped[int | None] = mapped_column(Integer, default=0)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)
    status: Mapped[str | None] = mapped_column(String, default="completed")
    error_message: Mapped[str | None] = mapped_column(String, nullable=True)

    __table_args__ = (
        Index(
            "ix_infrastructure_logs_workspace_latest",
            "user_id",
            "role_arn",
            "status",
            "timestamp",
            "id",
        ),
    )



class ExecutionLog(Base):
    __tablename__ = "execution_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    connection_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    role_arn: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_id: Mapped[str] = mapped_column(String, nullable=False)
    action_type: Mapped[str] = mapped_column(String, nullable=False)
    result: Mapped[Any] = mapped_column(JSON, nullable=False)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)
    execution_status: Mapped[str | None] = mapped_column(String, default="success")


class ActionLog(Base):
    __tablename__ = "action_logs"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    connection_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    role_arn: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_id: Mapped[str] = mapped_column(String, nullable=False)
    action: Mapped[str] = mapped_column(String, nullable=False)
    resource_type: Mapped[str] = mapped_column(String, nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    timestamp: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)


class AwsConnection(Base):
    """Per-user AWS IAM role connection metadata for cross-account STS AssumeRole."""

    __tablename__ = "aws_connections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=False)
    external_id: Mapped[str] = mapped_column(String, unique=True, index=True, nullable=False)
    role_arn: Mapped[str | None] = mapped_column(String, nullable=True)
    region: Mapped[str] = mapped_column(String, default="us-east-1", nullable=False)
    account_alias: Mapped[str | None] = mapped_column(String, nullable=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    webhook_token_hash: Mapped[str | None] = mapped_column(String, unique=True, index=True, nullable=True)
    webhook_topic_arn: Mapped[str | None] = mapped_column(String, nullable=True)
    webhook_created_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class AwsWebhookEvent(Base):
    """Idempotency log for tenant-scoped AWS SNS/EventBridge webhooks."""

    __tablename__ = "aws_webhook_events"

    message_id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)


class PaymentWebhookEvent(Base):
    """Idempotency log for server-to-server payment provider webhooks."""

    __tablename__ = "payment_webhook_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String, nullable=False)
    provider_event_id: Mapped[str] = mapped_column(String, unique=True, index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String, nullable=False)
    user_id: Mapped[str | None] = mapped_column(String, index=True, nullable=True)
    payload_hash: Mapped[str] = mapped_column(String, nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)


class NotificationChannel(Base):
    """User-configured outbound alert webhook or email notification channel."""

    __tablename__ = "notification_channels"
    __table_args__ = (
        CheckConstraint(
            "channel_type IN ('email', 'slack', 'discord')",
            name="ck_notification_channels_type",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=False)
    connection_id: Mapped[int | None] = mapped_column(Integer, index=True, nullable=True)
    role_arn: Mapped[str | None] = mapped_column(String, nullable=True)
    channel_type: Mapped[str] = mapped_column(String, nullable=False)  # "slack" | "discord" | "email"
    webhook_url: Mapped[str | None] = mapped_column(String, nullable=True)
    webhook_url_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    webhook_url_preview: Mapped[str | None] = mapped_column(String, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)


class ActionConfirmation(Base):
    """Single-use confirmation token bound to a specific remediation action."""

    __tablename__ = "action_confirmations"

    token_hash: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=False)
    connection_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scan_id: Mapped[str | None] = mapped_column(String, nullable=True)
    resource_id: Mapped[str] = mapped_column(String, nullable=False)
    region: Mapped[str] = mapped_column(String, nullable=False)
    action_type: Mapped[str] = mapped_column(String, nullable=False)
    target_type: Mapped[str | None] = mapped_column(String, nullable=True)
    is_destructive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    rollback_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)


class RemediationJob(Base):
    """Persistent execution record for asynchronous or live AWS remediations."""

    __tablename__ = "remediation_jobs"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=False)
    connection_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resource_id: Mapped[str] = mapped_column(String, nullable=False)
    region: Mapped[str] = mapped_column(String, nullable=False)
    action_type: Mapped[str] = mapped_column(String, nullable=False)
    target_type: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class ScanSchedule(Base):
    """Recurring scheduled AWS scan configuration per tenant connection."""

    __tablename__ = "scan_schedules"

    id: Mapped[str] = mapped_column(String, primary_key=True)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=False)
    connection_id: Mapped[int | None] = mapped_column(Integer, index=True, nullable=True)
    cadence: Mapped[str] = mapped_column(String, nullable=False)
    regions: Mapped[Any] = mapped_column(JSON, nullable=False)
    use_ai: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    send_digest: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime, index=True, nullable=True)
    last_status: Mapped[str | None] = mapped_column(String, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    lease_owner: Mapped[str | None] = mapped_column(String, nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime, index=True, nullable=True)
    created_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class AwsPriceCache(Base):
    """Global non-tenant cache for AWS Price List API unit prices."""

    __tablename__ = "aws_price_cache"

    service: Mapped[str] = mapped_column(String, primary_key=True)
    region: Mapped[str] = mapped_column(String, primary_key=True)
    sku_key: Mapped[str] = mapped_column(String, primary_key=True)
    hourly_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    monthly_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


def _get_session_dialect_name(db: Session) -> str | None:
    bind = getattr(db, "bind", None)
    if bind is None:
        try:
            bind = db.get_bind()
        except Exception:
            bind = None
    return bind.dialect.name if bind is not None else None


def set_rls_user_context(db: Session, user_id: str) -> None:
    """Bind the PostgreSQL RLS tenant session variable for the current transaction.

    Safe no-op on SQLite and other non-PostgreSQL backends.
    """
    if _get_session_dialect_name(db) == "postgresql":
        db.execute(
            text("SELECT set_config('app.current_user_id', :uid, true)"),
            {"uid": user_id},
        )


def clear_rls_user_context(db: Session) -> None:
    """Clear the bound RLS tenant user from session state and active transaction.

    Safe no-op on SQLite and other non-PostgreSQL backends.
    """
    if hasattr(db, "info"):
        db.info.pop("rls_user_id", None)
    if _get_session_dialect_name(db) == "postgresql":
        in_tx = True
        in_transaction = getattr(db, "in_transaction", None)
        if callable(in_transaction):
            in_tx = bool(in_transaction())
        if in_tx:
            db.execute(text("SELECT set_config('app.current_user_id', '', true)"))


def bind_rls_user(db: Session, user_id: str) -> None:
    """Persistently bind ``user_id`` to ``db`` for all future transactions.

    Stores the tenant id in ``db.info["rls_user_id"]`` so the ``after_begin``
    listener automatically re-applies ``set_config('app.current_user_id', ...)``
    after every ``commit()`` or ``rollback()``, and applies it immediately if
    the session is already inside a transaction.
    """
    if not user_id or not user_id.strip():
        raise ValueError("user_id must be a non-empty string")
    db.info["rls_user_id"] = user_id
    in_transaction = getattr(db, "in_transaction", None)
    if not callable(in_transaction) or in_transaction():
        set_rls_user_context(db, user_id)


@event.listens_for(Session, "after_begin")
def _apply_rls_on_after_begin(session: Session, transaction, connection) -> None:
    """Re-apply tenant RLS and pooler-safe timeouts on each top-level PG tx."""
    if getattr(transaction, "nested", False):
        return
    if connection.dialect.name != "postgresql":
        return

    uid = session.info.get("rls_user_id")
    if _IS_POOLER_POSTGRES:
        if uid:
            connection.execute(
                text(
                    "SELECT set_config('app.current_user_id', :uid, true), "
                    "set_config('statement_timeout', '30000', true), "
                    "set_config('idle_in_transaction_session_timeout', '60000', true), "
                    "set_config('lock_timeout', '5000', true)"
                ),
                {"uid": uid},
            )
        else:
            connection.execute(
                text(
                    "SELECT set_config('statement_timeout', '30000', true), "
                    "set_config('idle_in_transaction_session_timeout', '60000', true), "
                    "set_config('lock_timeout', '5000', true)"
                )
            )
    elif uid:
        connection.execute(
            text("SELECT set_config('app.current_user_id', :uid, true)"),
            {"uid": uid},
        )


_db_initialized = False
_db_init_lock = threading.Lock()

def _upgrade_scan_schema(connection):
    """Add nullable fields for databases created before workspace isolation."""
    inspector = inspect(connection)
    for table, additions in (
        ("infrastructure_logs", {"user_id": "VARCHAR", "role_arn": "VARCHAR"}),
        ("alert_configs", {"user_id": "VARCHAR", "connection_id": "INTEGER", "role_arn": "VARCHAR"}),
        ("triggered_alerts", {"user_id": "VARCHAR", "connection_id": "INTEGER", "role_arn": "VARCHAR"}),
        ("execution_logs", {"connection_id": "INTEGER", "role_arn": "VARCHAR"}),
        ("action_logs", {
            "connection_id": "INTEGER",
            "role_arn": "VARCHAR",
            "reason": "TEXT",
            "expires_at": "TIMESTAMP",
        }),
        ("aws_connections", {
            "webhook_token_hash": "VARCHAR",
            "webhook_topic_arn": "VARCHAR",
            "webhook_created_at": "TIMESTAMP",
        }),
        ("notification_channels", {
            "connection_id": "INTEGER",
            "role_arn": "VARCHAR",
            "webhook_url_encrypted": "TEXT",
            "webhook_url_preview": "VARCHAR",
        }),
        ("user_subscriptions", {
            "ai_month": "VARCHAR", "ai_used": "INTEGER",
            "billing_plan_id": "VARCHAR", "billing_tier": "VARCHAR",
            "billing_currency": "VARCHAR", "billing_cycle": "VARCHAR",
            "billing_status": "VARCHAR", "paid_cycles": "INTEGER",
            "paid_until": "TIMESTAMP", "cancel_requested": "BOOLEAN",
            "razorpay_subscription_id": "VARCHAR", "razorpay_customer_id": "VARCHAR",
            "paypal_subscription_id": "VARCHAR", "paypal_approval_url": "VARCHAR",
        }),
        ("scan_schedules", {
            "lease_owner": "VARCHAR",
            "lease_expires_at": "TIMESTAMP",
        }),
    ):
        if not inspector.has_table(table):
            continue
        existing = {column["name"] for column in inspector.get_columns(table)}
        for name, kind in additions.items():
            if name not in existing:
                guard = "IF NOT EXISTS " if connection.dialect.name == "postgresql" else ""
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {guard}{name} {kind}"))


def init_db(max_retries: int = 3, retry_delay: float = 1.5):
    """Create tables if needed, retrying transient cold-wake errors (e.g. Neon).

    Retries ``OperationalError`` up to ``max_retries`` total attempts with linear
    backoff (``retry_delay * attempt`` seconds), then re-raises the error.
    Fails closed in production if the configured database is ephemeral SQLite.
    """
    global _db_initialized
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    is_prod = env not in {"development", "test"}
    if is_prod and DATABASE_URL.startswith("sqlite"):
        raise RuntimeError(
            "DATABASE_URL must point to PostgreSQL (e.g. Neon) when ENVIRONMENT=production."
        )
    if is_prod and not DATABASE_URL.startswith("sqlite"):
        logger.warning(
            "Skipping Base.metadata.create_all and ALTER TABLE in ENVIRONMENT=%s; "
            "run 'alembic upgrade head' to manage PostgreSQL schema.",
            env,
        )
        _db_initialized = True
        return

    attempts = max(1, max_retries)
    for attempt in range(1, attempts + 1):
        try:
            Base.metadata.create_all(bind=engine)
            with engine.begin() as connection:
                _upgrade_scan_schema(connection)
            _db_initialized = True
            return
        except OperationalError as exc:
            if attempt >= attempts:
                raise
            wait_seconds = retry_delay * attempt
            logger.warning(
                "Database initialization attempt %d/%d failed (%s); retrying in %.1fs...",
                attempt,
                attempts,
                redact_db_credentials(str(exc)),
                wait_seconds,
            )
            time.sleep(wait_seconds)


def ensure_db_initialized() -> None:
    """Lazily retry schema creation if startup ran while the database was waking up."""
    if _db_initialized:
        return
    with _db_init_lock:
        if _db_initialized:
            return
        init_db(max_retries=2, retry_delay=0.5)


def get_db():
    """Yield a SQLAlchemy session, lazily retrying schema creation if startup init failed."""
    if not _db_initialized:
        try:
            ensure_db_initialized()
        except Exception as exc:
            logger.warning(
                "Deferred database initialization failed: %s",
                redact_db_credentials(str(exc)),
            )
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
