from __future__ import annotations



import importlib
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

from fastapi import HTTPException, status


@dataclass
class SlidingWindowRateLimiter:
    default_limit: int
    period_seconds: int = 60
    _hits: dict[str, deque[float]] = field(default_factory=lambda: defaultdict(deque))
    backend_name: str = "memory"

    def allow(self, key: str, *, limit: int | None = None, period_seconds: int | None = None) -> bool:
        limit = limit or self.default_limit
        period_seconds = period_seconds or self.period_seconds
        now = time.time()
        bucket = self._hits[key]
        while bucket and bucket[0] <= now - period_seconds:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True

    def check_or_429(self, key: str, *, limit: int | None = None, period_seconds: int | None = None) -> None:
        if not self.allow(key, limit=limit, period_seconds=period_seconds):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Слишком много попыток. Повторите позже.",
                headers={"Retry-After": str(period_seconds or self.period_seconds)},
            )


class RedisSlidingWindowRateLimiter:
    def __init__(self, redis_url: str, *, default_limit: int, period_seconds: int = 60):
        redis_module = importlib.import_module("redis")
        self._client = redis_module.Redis.from_url(redis_url, decode_responses=True)
        self._client.ping()
        self.default_limit = default_limit
        self.period_seconds = period_seconds
        self.backend_name = "redis"

    def allow(self, key: str, *, limit: int | None = None, period_seconds: int | None = None) -> bool:
        limit = limit or self.default_limit
        period_seconds = period_seconds or self.period_seconds
        now = time.time()
        redis_key = f"istrust:rate:{key}"
        pipe = self._client.pipeline()
        pipe.zremrangebyscore(redis_key, 0, now - period_seconds)
        pipe.zcard(redis_key)
        pipe.zadd(redis_key, {str(now): now})
        pipe.expire(redis_key, period_seconds + 1)
        _removed, count, *_rest = pipe.execute()
        return int(count) < limit

    def check_or_429(self, key: str, *, limit: int | None = None, period_seconds: int | None = None) -> None:
        try:
            allowed = self.allow(key, limit=limit, period_seconds=period_seconds)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Хранилище лимитов временно недоступно",
            ) from exc
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Слишком много попыток. Повторите позже.",
                headers={"Retry-After": str(period_seconds or self.period_seconds)},
            )


def build_rate_limiter(
    *,
    backend: str,
    redis_url: str | None,
    default_limit: int,
    allow_memory_fallback: bool = False,
) -> SlidingWindowRateLimiter | RedisSlidingWindowRateLimiter:
    if backend == "redis" and redis_url:
        try:
            return RedisSlidingWindowRateLimiter(redis_url, default_limit=default_limit)
        except Exception as exc:
            if not allow_memory_fallback:
                raise RuntimeError("Redis rate limit недоступен") from exc
            return SlidingWindowRateLimiter(default_limit=default_limit)
    return SlidingWindowRateLimiter(default_limit=default_limit)
