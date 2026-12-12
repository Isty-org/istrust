"""One process-local handle to the configured limiter for HTTP, jobs and domain services."""

from app.config import get_settings
from app.rate_limit import build_rate_limiter


def _configured():
    settings = get_settings()
    return build_rate_limiter(backend=settings.rate_limit_backend, redis_url=settings.redis_url,
                              default_limit=settings.rate_limit_per_minute,
                              allow_memory_fallback=not settings.is_production)


limiter = _configured()
