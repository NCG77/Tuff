from sqlalchemy import event, inspect, create_engine, Column, String, Float, DateTime, JSON, Integer, Boolean, Index, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from datetime import datetime, timezone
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
    - Converts legacy ``postgres://`` scheme to ``postgresql://``.
    - Ensures ``sslmode=require`` is present for non-local PostgreSQL hosts
      (required by Neon and most managed PostgreSQL providers).
    """
    if not raw_url or not raw_url.strip():
        logger.warning("DATABASE_URL is not set. Defaulting to ephemeral SQLite database.")
        return "sqlite:///./tuff_local.db"

    url = raw_url.strip()
    if url.startswith("postgres://"):
        # Normalize legacy postgres:// URI provided by platforms like Render
        url = url.replace("postgres://", "postgresql://", 1)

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
        if database_url.startswith("postgresql+psycopg:") and "-pooler" in database_url:
            # psycopg v3 auto-prepares statements, which conflicts with PgBouncer
            # transaction pooling on Neon's `-pooler` hostnames.
            connect_args["prepare_threshold"] = None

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

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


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
    
    user_id = Column(String, primary_key=True, index=True)
    subscription_tier = Column(String, default="free", nullable=False)  
    ai_month = Column(String, nullable=True)
    ai_used = Column(Integer, nullable=True)
    razorpay_customer_id = Column(String, nullable=True)                  
    razorpay_subscription_id = Column(String, nullable=True, index=True)
    billing_plan_id = Column(String)
    billing_tier = Column(String)
    billing_currency = Column(String)
    billing_cycle = Column(String)
    billing_status = Column(String)
    paid_cycles = Column(Integer)
    paid_until = Column(DateTime)
    cancel_requested = Column(Boolean)

    @property
    def effective_tier(self):
        if self.paid_until and self.paid_until <= utcnow():
            return "free"
        return self.subscription_tier

    credits = Column(Integer, default=1000, nullable=False)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    created_at = Column(DateTime, default=utcnow)


class BillingPlan(Base):
    __tablename__ = "razorpay_plans"

    catalog_key = Column(String, primary_key=True)
    plan_id = Column(String, nullable=False)
    mode = Column(String, nullable=True)
    merchant_account = Column(String, nullable=True)
    pricing_version = Column(String, nullable=True)
    tier = Column(String, nullable=True)
    billing_cycle = Column(String, nullable=True)
    currency = Column(String, nullable=True)
    amount = Column(Integer, nullable=True)
    status = Column(String, nullable=True, default="active")
    last_verified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=True, default=utcnow)
    updated_at = Column(DateTime, nullable=True, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index("ix_razorpay_plans_mode_version", "mode", "pricing_version", "status"),
        Index("ix_razorpay_plans_plan_id", "plan_id"),
    )


class PaymentOrder(Base):
    """Server-side record of every Razorpay order Tuff creates.

    Verification is checked against this table so that a payment can only ever
    be redeemed once, and only by the user the order was created for. Without
    it, a valid signature could be replayed indefinitely for free credits.
    """

    __tablename__ = "payment_orders"

    order_id = Column(String, primary_key=True)
    user_id = Column(String, nullable=False, index=True)
    plan = Column(String, nullable=False)
    amount = Column(Integer, nullable=False)
    currency = Column(String, nullable=False, default="INR")
    status = Column(String, nullable=False, default="created")  # created | paid | failed
    payment_id = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class AlertConfig(Base):
    __tablename__ = "alert_configs"
    
    id = Column(String, primary_key=True)
    user_id = Column(String, nullable=False, index=True)  
    resource_type = Column(String, nullable=False)
    metric = Column(String, nullable=False)
    threshold = Column(Float, nullable=False)
    threshold_type = Column(String, nullable=False)
    created_at = Column(DateTime, default=utcnow)
    active = Column(Boolean, default=True)


class TriggeredAlert(Base):
    __tablename__ = "triggered_alerts"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String, nullable=False, index=True)
    config_id = Column(String, nullable=False)
    resource_id = Column(String, nullable=False)
    resource_type = Column(String, nullable=False)
    metric = Column(String, nullable=False)
    value = Column(Float, nullable=False)
    threshold = Column(Float, nullable=False)
    condition = Column(String, nullable=False)
    timestamp = Column(DateTime, default=utcnow)

    # Supports the "was this exact alert already recorded recently?" lookup that
    # keeps repeated evaluations from filling the history with duplicates.
    __table_args__ = (
        Index("ix_triggered_alerts_dedupe", "user_id", "config_id", "resource_id", "timestamp"),
    )

class InfrastructureLog(Base):
    __tablename__ = "infrastructure_logs"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, nullable=False, unique=True, index=True)
    user_id = Column(String, nullable=False, index=True)
    region = Column(String, nullable=False)
    # Older scans cannot be reliably assigned to a saved role.
    role_arn = Column(String, nullable=True)
    findings = Column(JSON, nullable=False)
    findings_count = Column(Integer, default=0)
    timestamp = Column(DateTime, default=utcnow)
    status = Column(String, default="completed")
    error_message = Column(String, nullable=True)



class ExecutionLog(Base):
    __tablename__ = "execution_logs"
    
    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String, nullable=False, index=True)
    resource_id = Column(String, nullable=False)
    action_type = Column(String, nullable=False)
    result = Column(JSON, nullable=False)
    timestamp = Column(DateTime, default=utcnow)
    execution_status = Column(String, default="success")


class ActionLog(Base):
    __tablename__ = "action_logs"
    
    id = Column(String, primary_key=True)
    user_id = Column(String, nullable=False, index=True)
    resource_id = Column(String, nullable=False)
    action = Column(String, nullable=False)
    resource_type = Column(String, nullable=False)
    timestamp = Column(DateTime, default=utcnow)


class AwsConnection(Base):
    """Per-user AWS IAM role connection metadata for cross-account STS AssumeRole."""

    __tablename__ = "aws_connections"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String, index=True, nullable=False)
    external_id = Column(String, unique=True, index=True, nullable=False)
    role_arn = Column(String, nullable=True)
    region = Column(String, default="us-east-1", nullable=False)
    account_alias = Column(String, nullable=True)
    is_default = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)


class PaymentWebhookEvent(Base):
    """Idempotency log for server-to-server payment provider webhooks."""

    __tablename__ = "payment_webhook_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    provider = Column(String, nullable=False)
    provider_event_id = Column(String, unique=True, index=True, nullable=False)
    event_type = Column(String, nullable=False)
    user_id = Column(String, index=True, nullable=True)
    payload_hash = Column(String, nullable=False)
    processed_at = Column(DateTime, default=utcnow)


class NotificationChannel(Base):
    """User-configured outbound alert webhook or email notification channel."""

    __tablename__ = "notification_channels"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(String, index=True, nullable=False)
    channel_type = Column(String, nullable=False)  # "slack" | "discord" | "email"
    webhook_url = Column(String, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utcnow)


def set_rls_user_context(db: Session, user_id: str) -> None:
    """Bind the PostgreSQL RLS tenant session variable for the current transaction.

    Safe no-op on SQLite and other non-PostgreSQL backends.
    """
    bind = getattr(db, "bind", None)
    if bind is None:
        try:
            bind = db.get_bind()
        except Exception:
            bind = None
    if bind is not None and bind.dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('app.current_user_id', :uid, true)"),
            {"uid": user_id},
        )


_db_initialized = False
_db_init_lock = threading.Lock()

def _upgrade_scan_schema(connection):
    """Add nullable fields for databases created before workspace isolation."""
    inspector = inspect(connection)
    for table, additions in (
        ("infrastructure_logs", {"user_id": "VARCHAR", "role_arn": "VARCHAR"}),
        ("alert_configs", {"user_id": "VARCHAR"}),
        ("triggered_alerts", {"user_id": "VARCHAR"}),
        ("user_subscriptions", {
            "ai_month": "VARCHAR", "ai_used": "INTEGER",
            "billing_plan_id": "VARCHAR", "billing_tier": "VARCHAR",
            "billing_currency": "VARCHAR", "billing_cycle": "VARCHAR",
            "billing_status": "VARCHAR", "paid_cycles": "INTEGER",
            "paid_until": "TIMESTAMP", "cancel_requested": "BOOLEAN",
            "razorpay_subscription_id": "VARCHAR", "razorpay_customer_id": "VARCHAR",
        }),
        ("razorpay_plans", {
            "mode": "VARCHAR",
            "merchant_account": "VARCHAR",
            "pricing_version": "VARCHAR",
            "tier": "VARCHAR",
            "billing_cycle": "VARCHAR",
            "currency": "VARCHAR",
            "amount": "INTEGER",
            "status": "VARCHAR DEFAULT 'active'",
            "last_verified_at": "TIMESTAMP",
            "created_at": "TIMESTAMP",
            "updated_at": "TIMESTAMP",
        }),
    ):
        if not inspector.has_table(table):
            continue
        existing = {column["name"] for column in inspector.get_columns(table)}
        for name, kind in additions.items():
            if name not in existing:
                guard = "IF NOT EXISTS " if connection.dialect.name == "postgresql" else ""
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {guard}{name} {kind}"))

    if connection.dialect.name == "postgresql":
        if inspector.has_table("razorpay_plans"):
            connection.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_razorpay_plans_mode_version "
                    "ON razorpay_plans (mode, pricing_version, status)"
                )
            )
            connection.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_razorpay_plans_plan_id "
                    "ON razorpay_plans (plan_id)"
                )
            )
        if inspector.has_table("user_subscriptions"):
            connection.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_subscriptions_razorpay_subscription_id "
                    "ON user_subscriptions (razorpay_subscription_id) "
                    "WHERE razorpay_subscription_id IS NOT NULL"
                )
            )


def init_db(max_retries: int = 3, retry_delay: float = 1.5):
    """Create tables if needed, retrying transient cold-wake errors (e.g. Neon).

    Retries ``OperationalError`` up to ``max_retries`` total attempts with linear
    backoff (``retry_delay * attempt`` seconds), then re-raises the error.
    Fails closed in production if the configured database is ephemeral SQLite.
    """
    global _db_initialized
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    if env == "production" and DATABASE_URL.startswith("sqlite"):
        raise RuntimeError(
            "DATABASE_URL must point to PostgreSQL (e.g. Neon) when ENVIRONMENT=production."
        )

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
