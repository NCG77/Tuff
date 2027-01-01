"""Upstash Redis REST sliding-window rate limiter with thread-safe in-memory fallback."""

from __future__ import annotations

import logging
import math
import os
import threading
import time
import uuid
from collections import deque

import httpx

logger = logging.getLogger(__name__)

# Atomic sliding-window check-and-record in Redis Lua:
# KEYS[1] = bucket key
# ARGV[1] = current epoch ms
# ARGV[2] = window size ms
# ARGV[3] = max requests allowed
# ARGV[4] = unique member id
# Returns: 0 if allowed, or positive retry-after seconds if blocked.
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now - window

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)

if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local oldest_ts = now
  if #oldest >= 2 then
    oldest_ts = tonumber(oldest[2])
  end
  local retry_ms = math.max(1, (oldest_ts + window) - now)
  return math.ceil(retry_ms / 1000)
end

redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window + 1000)
return 0
""".strip()


class _InMemorySlidingWindow:
    """Thread-safe local sliding-window limiter used when Upstash is unavailable."""

    def __init__(self, max_keys: int = 10_000) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._max_keys = max_keys
        self._last_gc = time.monotonic()

    def check(self, key: str, limit: int, window_seconds: int) -> int | None:
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            if len(self._buckets) > self._max_keys or (now - self._last_gc) > 60:
                self._gc(now, max(window_seconds, 60))

            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, math.ceil((bucket[0] + window_seconds) - now))
                return retry_after

            bucket.append(now)
            return None

    def _gc(self, now: float, max_idle_seconds: int) -> None:
        cutoff = now - max_idle_seconds
        stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
        for k in stale:
            self._buckets.pop(k, None)
        self._last_gc = now

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


class UpstashSlidingWindowStore:
    """Sliding-window rate limiter backed by Upstash Redis REST with local fallback."""

    def __init__(
        self,
        rest_url: str | None = None,
        rest_token: str | None = None,
        key_prefix: str = "tuff:rl:",
        timeout: float = 2.5,
    ) -> None:
        self._explicit_url = rest_url
        self._explicit_token = rest_token
        self._key_prefix = key_prefix
        self._timeout = timeout
        self._fallback = _InMemorySlidingWindow()
        self._client: httpx.Client | None = None
        self._client_lock = threading.Lock()

    def _credentials(self) -> tuple[str, str]:
        url = (
            (
                self._explicit_url
                if self._explicit_url is not None
                else os.getenv("UPSTASH_REDIS_REST_URL", "")
            )
            .strip()
            .rstrip("/")
        )
        token = (
            self._explicit_token
            if self._explicit_token is not None
            else os.getenv("UPSTASH_REDIS_REST_TOKEN", "")
        ).strip()
        return url, token

    def is_upstash_configured(self) -> bool:
        url, token = self._credentials()
        return bool(url and token and url.startswith(("https://", "http://")))

    def _get_client(self) -> httpx.Client:
        with self._client_lock:
            if self._client is None:
                self._client = httpx.Client(
                    timeout=self._timeout,
                    follow_redirects=False,
                )
            return self._client

    def check(self, key: str, limit: int, window_seconds: int) -> int | None:
        """Return ``None`` if allowed, or retry-after seconds if rate-limited."""
        if limit <= 0:
            return max(1, int(window_seconds))
        if window_seconds <= 0:
            return None

        url, token = self._credentials()
        if not (url and token and url.startswith(("https://", "http://"))):
            return self._fallback.check(key, limit, window_seconds)

        now_ms = int(time.time() * 1000)
        window_ms = int(window_seconds * 1000)
        member = f"{now_ms}-{uuid.uuid4().hex[:8]}"
        redis_key = f"{self._key_prefix}{key}"

        try:
            response = self._get_client().post(
                url,
                headers={"Authorization": f"Bearer {token}"},
                json=[
                    "EVAL",
                    _SLIDING_WINDOW_LUA,
                    "1",
                    redis_key,
                    str(now_ms),
                    str(window_ms),
                    str(int(limit)),
                    member,
                ],
            )
            if response.status_code != 200:
                logger.warning(
                    "Upstash rate-limit check returned HTTP %d; falling back to in-memory limiter.",
                    response.status_code,
                )
                return self._fallback.check(key, limit, window_seconds)

            data = response.json()
            result = data.get("result")
            if data.get("error") or not isinstance(result, (int, float)):
                logger.warning(
                    "Upstash rate-limit response invalid; falling back to in-memory limiter."
                )
                return self._fallback.check(key, limit, window_seconds)

            retry_after = int(result)
            return retry_after if retry_after > 0 else None
        except Exception:
            logger.warning(
                "Upstash rate-limit request failed; falling back to in-memory limiter."
            )
            return self._fallback.check(key, limit, window_seconds)

    def reset_local(self) -> None:
        """Clear in-memory fallback buckets (useful in unit tests)."""
        self._fallback.reset()


default_store = UpstashSlidingWindowStore()


def check(key: str, limit: int, window_seconds: int) -> int | None:
    """Check and consume one slot for ``key`` in ``window_seconds``.

    Returns ``None`` when the request is allowed, or the number of seconds to
    wait (``Retry-After``) when the limit has been exceeded.
    """
    return default_store.check(key, limit, window_seconds)
