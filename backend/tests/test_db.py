"""Unit tests for Neon PostgreSQL URL normalization, engine options, and cold-wake retries."""

import os
import sys
from unittest.mock import patch

import pytest
from sqlalchemy.exc import OperationalError

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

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
        assert normalized.startswith("postgresql://")
        assert "sslmode=require" in normalized

    def test_existing_sslmode_is_preserved(self):
        raw = "postgresql://user:pass@ep-cool-rain-123.us-east-2.aws.neon.tech/neondb?sslmode=verify-full"
        normalized = db_module.normalize_database_url(raw)
        assert "sslmode=verify-full" in normalized
        assert "sslmode=require" not in normalized

    def test_localhost_postgres_does_not_force_sslmode(self):
        raw = "postgresql://user:pass@localhost:5432/tuff"
        assert db_module.normalize_database_url(raw) == raw


class TestBuildEngineOptions:
    def test_sqlite_options(self):
        connect_args, engine_kwargs = db_module.build_engine_options("sqlite:///./tuff_local.db")
        assert connect_args == {"check_same_thread": False}
        assert engine_kwargs["pool_pre_ping"] is True
        assert "pool_size" not in engine_kwargs

    def test_neon_postgres_options(self):
        url = "postgresql://user:pass@ep-cool-rain-123-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require"
        connect_args, engine_kwargs = db_module.build_engine_options(url)
        assert connect_args["connect_timeout"] == 15
        assert "prepare_threshold" not in connect_args
        assert engine_kwargs["pool_pre_ping"] is True
        assert engine_kwargs["pool_recycle"] == 180
        assert engine_kwargs["pool_size"] == 5

    def test_neon_psycopg3_pooler_disables_prepared_statements(self):
        url = "postgresql+psycopg://user:pass@ep-cool-rain-123-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require"
        connect_args, _ = db_module.build_engine_options(url)
        assert connect_args["prepare_threshold"] is None


class TestInitDbRetries:
    def test_init_db_retries_on_transient_operational_error(self):
        calls = {"count": 0}

        def flaky_create_all(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] < 3:
                raise OperationalError("SELECT 1", {}, Exception("compute waking up"))

        with (
            patch.object(db_module.Base.metadata, "create_all", side_effect=flaky_create_all),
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

    def test_redact_db_credentials_masks_password(self):
        msg = "connection failed for postgresql://alice:s3cr3tPass@ep-1.neon.tech/db"
        redacted = db_module.redact_db_credentials(msg)
        assert "s3cr3tPass" not in redacted
        assert "postgresql://***:***@ep-1.neon.tech/db" in redacted
