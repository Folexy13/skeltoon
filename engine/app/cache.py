from __future__ import annotations

import time
from collections import OrderedDict
from threading import Lock


class TTLLRUCache[T]:
    """Thread-safe bounded in-memory LRU cache with per-entry TTL."""

    def __init__(self, max_size: int = 2048, default_ttl_s: int = 86400) -> None:
        self._max_size = max_size
        self._default_ttl_s = default_ttl_s
        self._store: OrderedDict[str, tuple[float, T]] = OrderedDict()
        self._lock = Lock()

    def get(self, key: str) -> T | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if expires_at <= now:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return value

    def set(self, key: str, value: T, ttl: int | None = None) -> None:
        ttl_s = self._default_ttl_s if ttl is None else ttl
        expires_at = time.monotonic() + ttl_s
        with self._lock:
            self._store[key] = (expires_at, value)
            self._store.move_to_end(key)
            while len(self._store) > self._max_size:
                self._store.popitem(last=False)

    def delete(self, key: str) -> None:
        with self._lock:
            self._store.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


verdict_cache: TTLLRUCache = TTLLRUCache(max_size=4096, default_ttl_s=86400)
rdap_cache: TTLLRUCache = TTLLRUCache(max_size=2048, default_ttl_s=21600)
intel_cache: TTLLRUCache = TTLLRUCache(max_size=4096, default_ttl_s=43200)
