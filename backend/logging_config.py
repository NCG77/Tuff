"""Structured JSON logging configuration and per-request correlation ID context."""

from __future__ import annotations

import json
import logging
import os
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

# Populated by HTTP middleware on each incoming request.
request_id_var: ContextVar[str] = ContextVar("request_id", default="-")

_STANDARD_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)

_NOISY_LOGGERS = ("httpx", "httpcore", "hpack", "urllib3.connectionpool")


class JsonLogFormatter(logging.Formatter):
    """Render log records as single-line JSON with UTC timestamp and request_id."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "request_id": getattr(record, "request_id", None) or request_id_var.get(),
        }

        for key, value in record.__dict__.items():
            if key in _STANDARD_ATTRS or key.startswith("_"):
                continue
            if key == "request_id":
                continue
            try:
                json.dumps(value)
                payload[key] = value
            except TypeError:
                payload[key] = repr(value)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if record.stack_info:
            payload["stack_info"] = self.formatStack(record.stack_info)

        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


class _RequestIdTextFormatter(logging.Formatter):
    """Readable dev formatter that still attaches request_id."""

    def format(self, record: logging.LogRecord) -> str:
        if not hasattr(record, "request_id"):
            record.request_id = request_id_var.get()
        return super().format(record)


def configure_logging(
    level: str | None = None,
    json_logs: bool | None = None,
) -> None:
    """Configure root logging with optional JSON output and quiet HTTP client logs."""
    env = os.getenv("ENVIRONMENT", "development").strip().lower()
    resolved_level_name = (level or os.getenv("LOG_LEVEL") or "INFO").strip().upper()
    resolved_level = getattr(logging, resolved_level_name, logging.INFO)

    if json_logs is None:
        log_format = os.getenv("LOG_FORMAT", "").strip().lower()
        if log_format == "json":
            use_json = True
        elif log_format == "text":
            use_json = False
        else:
            use_json = env not in {"development", "test"}
    else:
        use_json = json_logs

    handler = logging.StreamHandler(sys.stdout)
    if use_json:
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(
            _RequestIdTextFormatter(
                "%(asctime)s %(levelname)s [%(request_id)s] %(name)s: %(message)s"
            )
        )

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(resolved_level)

    # Silence chatty transport loggers so request URLs/tokens are not spammed.
    for logger_name in _NOISY_LOGGERS:
        logging.getLogger(logger_name).setLevel(logging.WARNING)
