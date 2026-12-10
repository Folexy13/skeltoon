from __future__ import annotations

import time
from threading import Lock


class TokenBucket:
    """Thread-safe token bucket to guard rate-limited threat-intel APIs."""

    def __init__(self, rate_per_minute: float, capacity: float | None = None) -> None:
        self._rate_per_sec = max(rate_per_minute / 60.0, 0.001)
        self._capacity = capacity if capacity is not None else max(rate_per_minute, 1.0)
        self._tokens = self._capacity
        self._last_refill = time.monotonic()
        self._lock = Lock()

    def try_acquire(self, tokens: float = 1.0) -> bool:
        now = time.monotonic()
        with self._lock:
            elapsed = max(0.0, now - self._last_refill)
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate_per_sec)
            self._last_refill = now
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            return False


vt_bucket = TokenBucket(rate_per_minute=4.0, capacity=4.0)
urlscan_bucket = TokenBucket(rate_per_minute=30.0, capacity=10.0)
