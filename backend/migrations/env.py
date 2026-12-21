"""Alembic migration environment for Tuff.

Reads ``DATABASE_URL_UNPOOLED`` first (recommended for DDL on Neon/PgBouncer
deployments) and falls back to ``DATABASE_URL``. Works with both
``postgresql+psycopg://`` and ``sqlite://`` URLs.
"""

from __future__ import annotations

from logging.config import fileConfig
import os
import sys

from alembic import context
from dotenv import load_dotenv
from sqlalchemy import engine_from_config, pool

_MIGRATIONS_DIR = os.path.dirname(os.path.abspath(__file__))
_BACKEND_DIR = os.path.dirname(_MIGRATIONS_DIR)
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

# Match backend/db.py env loading order.
load_dotenv(os.path.join(_BACKEND_DIR, ".env.local"))
load_dotenv(os.path.join(_BACKEND_DIR, ".env"))
load_dotenv(os.path.join(_BACKEND_DIR, os.pardir, ".env"))

from db import Base, build_engine_options, normalize_database_url  # noqa: E402

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_database_url() -> str:
    raw = os.getenv("DATABASE_URL_UNPOOLED") or os.getenv("DATABASE_URL")
    return normalize_database_url(raw)


_resolved_url = _resolve_database_url()
# Escape '%' for ConfigParser interpolation (e.g. URL-encoded passwords).
config.set_main_option("sqlalchemy.url", _resolved_url.replace("%", "%%"))


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode without a live DB connection."""
    url = _resolve_database_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        render_as_batch=url.startswith("sqlite"),
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using NullPool so connections close cleanly."""
    url = _resolve_database_url()
    connect_args, _ = build_engine_options(url)
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = url

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            render_as_batch=connection.dialect.name == "sqlite",
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
