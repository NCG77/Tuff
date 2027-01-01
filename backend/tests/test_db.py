"""Unit tests for Neon PostgreSQL URL normalization, engine options, and cold-wake retries."""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import sessionmaker

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

import apply_rls  # noqa: E402
import db as db_module  # noqa: E402


class TestNormalizeDatabaseUrl:
    def test_unset_or_blank_defaults_to_sqlite(self):
        assert db_module.normalize_database_url(None) == "sqlite:///./tuff_local.db"
        assert db_module.normalize_database_url("   ") == "sqlite:///./tuff_local.db"

    def test_sqlite_url_unchanged(self):
        assert db_module.normalize_database_url("sqlite:///./custom.db") == "sqlite:///./custom.db"

    def test_postgres_scheme_normalized_and_sslmode_added_for_neon(self):
        raw = "postgres://user:pass@ep-cool-rain-123.us-east-2.aws.neon.tech/neondb"
        normalized = db_module.normalize_database_url(raw)
        assert normalized.startswith("postgresql+psycopg://")
        assert "sslmode=require" in normalized

    def test_bare_postgresql_scheme_rewritten_to_psycopg(self):
        raw = "postgresql://user:pass@ep-cool-rain-123-pooler.us-east-2.aws.neon.tech/neondb"
        normalized = db_module.normalize_database_url(raw)
        assert normalized.startswith("postgresql+psycopg://")
        assert "sslmode=require" in normalized

    def test_explicit_driver_scheme_preserved(self):
        raw = "postgresql+psycopg2://user:pass@localhost:5432/tuff"
        assert db_module.normalize_database_url(raw) == raw

    def test_existing_sslmode_is_preserved(self):
        raw = "postgresql://user:pass@ep-cool-rain-123.us-east-2.aws.neon.tech/neondb?sslmode=verify-full"
        normalized = db_module.normalize_database_url(raw)
        assert normalized.startswith("postgresql+psycopg://")
        assert "sslmode=verify-full" in normalized
        assert "sslmode=require" not in normalized

    def test_localhost_postgres_does_not_force_sslmode(self):
        raw = "postgresql://user:pass@localhost:5432/tuff"
        assert db_module.normalize_database_url(raw) == "postgresql+psycopg://user:pass@localhost:5432/tuff"


class TestBuildEngineOptions:
    def test_sqlite_options(self):
        connect_args, engine_kwargs = db_module.build_engine_options("sqlite:///./tuff_local.db")
        assert connect_args == {"check_same_thread": False}
        assert engine_kwargs["pool_pre_ping"] is True
        assert "pool_size" not in engine_kwargs

    def test_neon_postgres_options(self):
        direct_url = "postgresql+psycopg://user:pass@ep-cool-rain-123.us-east-2.aws.neon.tech/neondb?sslmode=require"
        connect_args, engine_kwargs = db_module.build_engine_options(direct_url)
        assert connect_args["connect_timeout"] == 15
        assert "statement_timeout=30000" in connect_args["options"]
        assert "idle_in_transaction_session_timeout=60000" in connect_args["options"]
        assert "lock_timeout=5000" in connect_args["options"]
        assert "prepare_threshold" not in connect_args
        assert engine_kwargs["pool_pre_ping"] is True
        assert engine_kwargs["pool_recycle"] == 180
        assert engine_kwargs["pool_size"] == 5

    def test_neon_psycopg3_pooler_disables_prepared_statements_and_startup_options(self):
        raw = "postgresql://user:pass@ep-cool-rain-123-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require"
        url = db_module.normalize_database_url(raw)
        connect_args, _ = db_module.build_engine_options(url)
        assert connect_args["prepare_threshold"] is None
        # Neon PgBouncer `-pooler` rejects startup `options` parameters
        assert "options" not in connect_args


class TestInitDbRetries:
    def test_init_db_retries_on_transient_operational_error(self):
        calls = {"count": 0}

        def flaky_create_all(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] < 3:
                raise OperationalError("SELECT 1", {}, Exception("compute waking up"))

        mock_conn = MagicMock()
        mock_conn.dialect.name = "postgresql"
        mock_begin_ctx = MagicMock()
        mock_begin_ctx.__enter__.return_value = mock_conn
        mock_begin_ctx.__exit__.return_value = False

        with (
            patch.object(db_module.Base.metadata, "create_all", side_effect=flaky_create_all),
            patch.object(db_module.engine, "begin", return_value=mock_begin_ctx),
            patch.object(db_module, "_upgrade_scan_schema"),
            patch.object(db_module.time, "sleep") as mock_sleep,
        ):
            db_module.init_db(max_retries=3, retry_delay=1.0)

        assert calls["count"] == 3
        assert mock_sleep.call_count == 2

    def test_init_db_raises_after_exhausting_retries(self):
        err = OperationalError("SELECT 1", {}, Exception("db down"))
        with (
            patch.object(db_module.Base.metadata, "create_all", side_effect=err),
            patch.object(db_module.time, "sleep"),
            pytest.raises(OperationalError),
        ):
            db_module.init_db(max_retries=2, retry_delay=0.1)

    def test_init_db_rejects_sqlite_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        with (
            patch.object(db_module, "DATABASE_URL", "sqlite:///./tuff_local.db"),
            pytest.raises(RuntimeError, match="ENVIRONMENT=production"),
        ):
            db_module.init_db()

    def test_init_db_skips_ddl_on_postgres_in_production(self, monkeypatch):
        monkeypatch.setenv("ENVIRONMENT", "production")
        with (
            patch.object(db_module, "DATABASE_URL", "postgresql+psycopg://u:p@db.example/tuff"),
            patch.object(db_module.Base.metadata, "create_all") as mock_create_all,
        ):
            db_module.init_db()
        mock_create_all.assert_not_called()

    def test_redact_db_credentials_masks_password(self):
        msg = "connection failed for postgresql://alice:s3cr3tPass@ep-1.neon.tech/db"
        redacted = db_module.redact_db_credentials(msg)
        assert "s3cr3tPass" not in redacted
        assert "postgresql://***:***@ep-1.neon.tech/db" in redacted


class TestNewModelsAndRlsContext:
    """Test AwsConnection, PaymentWebhookEvent, NotificationChannel models and RLS helper."""

    @pytest.fixture
    def memory_session(self):
        eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
        db_module.Base.metadata.create_all(bind=eng)
        SessionCls = sessionmaker(autocommit=False, autoflush=False, bind=eng)
        db = SessionCls()
        try:
            yield db
        finally:
            db.close()
            eng.dispose()

    def test_aws_connection_model_and_unique_external_id(self, memory_session):
        conn = db_module.AwsConnection(
            user_id="user-1",
            external_id="ext-unique-1",
            role_arn="arn:aws:iam::123456789012:role/TuffAuditRole",
            region="us-west-2",
            account_alias="prod",
        )
        memory_session.add(conn)
        memory_session.commit()
        memory_session.refresh(conn)

        assert conn.id is not None
        assert conn.is_default is True
        assert conn.region == "us-west-2"

        dup = db_module.AwsConnection(
            user_id="user-2",
            external_id="ext-unique-1",
        )
        memory_session.add(dup)
        with pytest.raises(IntegrityError):
            memory_session.commit()
        memory_session.rollback()

    def test_payment_webhook_event_model_and_idempotency_key(self, memory_session):
        ev = db_module.PaymentWebhookEvent(
            provider="razorpay",
            provider_event_id="evt_abc_123",
            event_type="subscription.charged",
            user_id="user-1",
            payload_hash="sha256hex",
        )
        memory_session.add(ev)
        memory_session.commit()

        fetched = (
            memory_session.query(db_module.PaymentWebhookEvent)
            .filter_by(provider_event_id="evt_abc_123")
            .first()
        )
        assert fetched is not None
        assert fetched.provider == "razorpay"

        dup = db_module.PaymentWebhookEvent(
            provider="razorpay",
            provider_event_id="evt_abc_123",
            event_type="subscription.charged",
            payload_hash="sha256hex",
        )
        memory_session.add(dup)
        with pytest.raises(IntegrityError):
            memory_session.commit()
        memory_session.rollback()

    def test_notification_channel_model(self, memory_session):
        ch = db_module.NotificationChannel(
            user_id="user-1",
            channel_type="slack",
            webhook_url="https://hooks.slack.com/services/T00/B00/XXX",
        )
        memory_session.add(ch)
        memory_session.commit()
        memory_session.refresh(ch)

        assert ch.id is not None
        assert ch.enabled is True
        assert ch.channel_type == "slack"

    def test_set_rls_user_context_noop_on_sqlite(self, memory_session):
        # Should be a safe no-op on SQLite without raising
        db_module.set_rls_user_context(memory_session, "user-sqlite-1")

    def test_set_rls_user_context_executes_set_config_on_postgresql(self):
        mock_db = MagicMock()
        mock_db.bind = MagicMock()
        mock_db.bind.dialect.name = "postgresql"

        db_module.set_rls_user_context(mock_db, "user-pg-42")
        mock_db.execute.assert_called_once()
        sql_arg, params_arg = mock_db.execute.call_args[0]
        assert "set_config('app.current_user_id'" in str(sql_arg)
        assert params_arg == {"uid": "user-pg-42"}

    def test_bind_and_clear_rls_user_on_postgresql_mock(self):
        mock_db = MagicMock()
        mock_db.info = {}
        mock_db.bind = MagicMock()
        mock_db.bind.dialect.name = "postgresql"
        mock_db.in_transaction.return_value = True

        db_module.bind_rls_user(mock_db, "user-pg-99")
        assert mock_db.info["rls_user_id"] == "user-pg-99"
        sql_arg, params_arg = mock_db.execute.call_args[0]
        assert "set_config('app.current_user_id'" in str(sql_arg)
        assert params_arg == {"uid": "user-pg-99"}

        mock_db.reset_mock()
        mock_db.in_transaction.return_value = True
        db_module.clear_rls_user_context(mock_db)
        assert "rls_user_id" not in mock_db.info
        clear_sql = str(mock_db.execute.call_args[0][0])
        assert "set_config('app.current_user_id', '', true)" in clear_sql

    def test_bind_rls_user_rejects_blank(self, memory_session):
        with pytest.raises(ValueError, match="non-empty"):
            db_module.bind_rls_user(memory_session, "   ")

    def test_bind_rls_user_defers_when_not_in_transaction_and_after_begin_fires(self):
        mock_db = MagicMock()
        mock_db.info = {}
        mock_db.bind = MagicMock()
        mock_db.bind.dialect.name = "postgresql"
        mock_db.in_transaction.return_value = False

        db_module.bind_rls_user(mock_db, "user-defer-1")
        assert mock_db.info["rls_user_id"] == "user-defer-1"
        mock_db.execute.assert_not_called()

        mock_conn = MagicMock()
        mock_conn.dialect.name = "postgresql"
        top_tx = MagicMock(nested=False)
        nested_tx = MagicMock(nested=True)

        with patch.object(db_module, "_IS_POOLER_POSTGRES", False):
            db_module._apply_rls_on_after_begin(mock_db, nested_tx, mock_conn)
            mock_conn.execute.assert_not_called()

            db_module._apply_rls_on_after_begin(mock_db, top_tx, mock_conn)
            mock_conn.execute.assert_called_once()
            sql_arg, params_arg = mock_conn.execute.call_args[0]
            assert "set_config('app.current_user_id'" in str(sql_arg)
            assert params_arg == {"uid": "user-defer-1"}

        mock_conn.reset_mock()
        with patch.object(db_module, "_IS_POOLER_POSTGRES", True):
            db_module._apply_rls_on_after_begin(mock_db, top_tx, mock_conn)
            mock_conn.execute.assert_called_once()
            sql_arg, params_arg = mock_conn.execute.call_args[0]
            assert "set_config('app.current_user_id'" in str(sql_arg)
            assert "statement_timeout" in str(sql_arg)
            assert "idle_in_transaction_session_timeout" in str(sql_arg)
            assert "lock_timeout" in str(sql_arg)
            assert params_arg == {"uid": "user-defer-1"}

    def test_launch_models_and_paypal_models_round_trip(self, memory_session):
        now = db_module.utcnow()
        memory_session.add(
            db_module.UserSubscription(
                user_id="user-pp",
                paypal_subscription_id="I-PAYPAL123",
                paypal_approval_url="https://www.paypal.com/approve/123",
            )
        )
        memory_session.add(
            db_module.PayPalSale(
                sale_id="SALE-1",
                subscription_id="I-PAYPAL123",
                paid_until=now,
            )
        )
        memory_session.add(
            db_module.BillingPlan(catalog_key="indie:USD:monthly", plan_id="P-PLAN1")
        )
        memory_session.add(
            db_module.AwsConnection(
                user_id="user-pp",
                external_id="ext-pp-1",
                webhook_token_hash="hash-123",
                webhook_topic_arn="arn:aws:sns:us-east-1:123456789012:tuff",
                webhook_created_at=now,
            )
        )
        memory_session.add(
            db_module.AwsWebhookEvent(message_id="msg-1", user_id="user-pp", processed_at=now)
        )
        memory_session.add(
            db_module.NotificationChannel(
                user_id="user-pp",
                channel_type="email",
                webhook_url=None,
                webhook_url_encrypted="v3.nonce.ct",
                webhook_url_preview="a***@example.com",
                connection_id=1,
                role_arn="arn:aws:iam::123456789012:role/Tuff",
            )
        )
        memory_session.add(
            db_module.ActionConfirmation(
                token_hash="tok-hash-1",
                user_id="user-pp",
                connection_id=1,
                scan_id="scan-1",
                resource_id="i-0123456789abcdef0",
                region="us-east-1",
                action_type="delete_volume",
                target_type="ebs",
                is_destructive=True,
                rollback_note="Snapshot available before deletion.",
                expires_at=now,
            )
        )
        memory_session.add(
            db_module.RemediationJob(
                id="job-1",
                user_id="user-pp",
                connection_id=1,
                resource_id="i-0123456789abcdef0",
                region="us-east-1",
                action_type="stop_instance",
                target_type="ec2",
                status="queued",
                message="Scheduled",
            )
        )
        memory_session.add(
            db_module.ScanSchedule(
                id="sched-1",
                user_id="user-pp",
                connection_id=1,
                cadence="daily",
                regions=["us-east-1", "eu-west-1"],
                use_ai=False,
                send_digest=True,
                enabled=True,
                next_run_at=now,
            )
        )
        memory_session.add(
            db_module.AwsPriceCache(
                service="ec2",
                region="us-east-1",
                sku_key="t3.micro",
                hourly_usd=0.0104,
                monthly_usd=7.59,
                fetched_at=now,
            )
        )
        memory_session.add(
            db_module.AlertConfig(
                id="ac-1",
                user_id="user-pp",
                connection_id=1,
                role_arn="arn:aws:iam::123456789012:role/Tuff",
                resource_type="ec2",
                metric="cpu",
                threshold=10.0,
                threshold_type="below",
            )
        )
        memory_session.add(
            db_module.TriggeredAlert(
                user_id="user-pp",
                connection_id=1,
                role_arn="arn:aws:iam::123456789012:role/Tuff",
                config_id="ac-1",
                resource_id="i-123",
                resource_type="ec2",
                metric="cpu",
                value=2.0,
                threshold=10.0,
                condition="below",
            )
        )
        memory_session.add(
            db_module.ExecutionLog(
                user_id="user-pp",
                connection_id=1,
                role_arn="arn:aws:iam::123456789012:role/Tuff",
                resource_id="i-123",
                action_type="stop_instance",
                result={"ok": True},
            )
        )
        memory_session.add(
            db_module.ActionLog(
                id="act-1",
                user_id="user-pp",
                connection_id=1,
                role_arn="arn:aws:iam::123456789012:role/Tuff",
                resource_id="i-123",
                action="snooze",
                resource_type="ec2",
                reason="Maintenance window",
                expires_at=now,
            )
        )
        memory_session.commit()

        assert memory_session.get(db_module.PayPalSale, "SALE-1") is not None
        assert memory_session.get(db_module.BillingPlan, "indie:USD:monthly") is not None
        assert memory_session.get(db_module.AwsWebhookEvent, "msg-1").user_id == "user-pp"
        assert memory_session.get(db_module.ActionConfirmation, "tok-hash-1").is_destructive is True
        assert memory_session.get(db_module.RemediationJob, "job-1").status == "queued"
        assert memory_session.get(db_module.ScanSchedule, "sched-1").regions == ["us-east-1", "eu-west-1"]
        assert memory_session.get(db_module.AwsPriceCache, ("ec2", "us-east-1", "t3.micro")).hourly_usd == 0.0104

        inspector = inspect(memory_session.get_bind())
        infra_indexes = {idx["name"] for idx in inspector.get_indexes("infrastructure_logs")}
        assert "ix_infrastructure_logs_workspace_latest" in infra_indexes

    def test_notification_channel_type_check_constraint(self, memory_session):
        memory_session.add(
            db_module.NotificationChannel(
                user_id="user-1",
                channel_type="pagerduty",
                webhook_url="https://example.com/hook",
            )
        )
        with pytest.raises(IntegrityError):
            memory_session.commit()
        memory_session.rollback()

    def test_apply_rls_tenant_tables_synced(self):
        expected = {
            "user_subscriptions",
            "payment_orders",
            "alert_configs",
            "triggered_alerts",
            "infrastructure_logs",
            "execution_logs",
            "action_logs",
            "aws_connections",
            "notification_channels",
            "github_integrations",
            "action_confirmations",
            "remediation_jobs",
            "scan_schedules",
            "aws_webhook_events",
        }
        assert set(apply_rls.TENANT_TABLES) == expected
        assert "aws_price_cache" not in apply_rls.TENANT_TABLES

    def test_github_integration_model_persists_per_connection(self, memory_session):
        row = db_module.GitHubIntegration(
            user_id="user-gh-1",
            connection_id=7,
            role_arn="arn:aws:iam::123456789012:role/TuffAuditRole",
            repo="acme/infra",
            base_branch="main",
            file_path="infra/main.tf",
            token_encrypted="v3.fakeNonce.fakeCiphertext",
            token_preview="ghp_••••1234",
        )
        memory_session.add(row)
        memory_session.commit()
        fetched = memory_session.get(db_module.GitHubIntegration, row.id)
        assert fetched is not None
        assert fetched.user_id == "user-gh-1"
        assert fetched.connection_id == 7
        assert fetched.repo == "acme/infra"
        assert fetched.token_preview == "ghp_••••1234"


def test_existing_scans_remain_unassigned_after_repeat_upgrade():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.exec_driver_sql("CREATE TABLE infrastructure_logs (scan_id VARCHAR)")
        connection.exec_driver_sql("CREATE TABLE user_subscriptions (user_id VARCHAR)")
        connection.exec_driver_sql("INSERT INTO infrastructure_logs VALUES ('prior')")
        for table in ("alert_configs", "triggered_alerts"):
            connection.exec_driver_sql(f"CREATE TABLE {table} (id INTEGER)")
            connection.exec_driver_sql(f"INSERT INTO {table} VALUES (1)")
        db_module._upgrade_scan_schema(connection)
        db_module._upgrade_scan_schema(connection)
        assert connection.exec_driver_sql(
            "SELECT scan_id, user_id, role_arn FROM infrastructure_logs"
        ).one() == ("prior", None, None)
        for table in ("alert_configs", "triggered_alerts"):
            assert connection.exec_driver_sql(f"SELECT id, user_id FROM {table}").one() == (1, None)
        assert connection.exec_driver_sql("SELECT ai_month, ai_used FROM user_subscriptions").all() == []


def test_upgrade_scan_schema_adds_scan_schedule_lease_columns():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE scan_schedules (id VARCHAR PRIMARY KEY, user_id VARCHAR)"
        )
        connection.exec_driver_sql("INSERT INTO scan_schedules VALUES ('s1', 'u1')")
        db_module._upgrade_scan_schema(connection)
        db_module._upgrade_scan_schema(connection)
        assert connection.exec_driver_sql(
            "SELECT id, user_id, lease_owner, lease_expires_at FROM scan_schedules"
        ).one() == ("s1", "u1", None, None)

def test_neon_dns_fallback_verifies_hostname_and_expires():
    connect = db_module._neon_connector()
    dialect = MagicMock()
    params = {"host": "ep-example.neon.tech", "sslmode": "require"}
    addr = [(2, 1, 6, "", ("192.0.2.1", 0))]
    failure = db_module.socket.gaierror("DNS failed")
    with (
        patch.object(db_module.socket, "getaddrinfo", side_effect=[addr, failure, failure, failure, failure]),
        patch.object(db_module.time, "monotonic", side_effect=[0, 30, 301, 302, 303]),
        patch.object(db_module.time, "sleep"),
    ):
        connect(dialect, None, [], params)
        connect(dialect, None, [], params)
        options = dialect.connect.call_args.kwargs
        assert options["hostaddr"] == "192.0.2.1"
        assert options["host"] == params["host"]
        assert options["sslmode"] == "verify-full"
        assert "hostaddr" not in params
        connect(dialect, None, [], params)
        assert "hostaddr" not in dialect.connect.call_args.kwargs


def test_neon_dns_preserves_explicit_addresses_and_non_neon_hosts():
    connect = db_module._neon_connector()
    assert connect(None, None, [], {"host": "localhost"}) is None
    assert connect(None, None, [], {"host": "ep-example.neon.tech", "hostaddr": "192.0.2.2"}) is None
