"""Rate limiting middleware for auth endpoints.

Implements sliding window rate limiting to prevent brute-force attacks
on login and token refresh endpoints.
"""
import time
from typing import Optional


class RateLimiter:
    """Sliding window rate limiter backed by Redis."""

    def __init__(self, redis_client, *, window_seconds: int = 300, max_attempts: int = 10):
        self.redis = redis_client
        self.window = window_seconds
        self.max_attempts = max_attempts

    def is_allowed(self, identifier: str, action: str = "login") -> tuple[bool, Optional[int]]:
        """Check if the request is within rate limits.

        Returns (allowed, retry_after_seconds).
        """
        key = f"ratelimit:{action}:{identifier}"
        now = time.time()
        pipe = self.redis.pipeline()
        pipe.zremrangebyscore(key, 0, now - self.window)
        pipe.zadd(key, {str(now): now})
        pipe.zcard(key)
        pipe.expire(key, self.window)
        _, _, count, _ = pipe.execute()

        if count > self.max_attempts:
            oldest = self.redis.zrange(key, 0, 0, withscores=True)
            if oldest:
                retry_after = int(oldest[0][1] + self.window - now) + 1
                return False, max(retry_after, 1)
            return False, self.window
        return True, None

    def reset(self, identifier: str, action: str = "login") -> None:
        """Reset rate limit counter (e.g., after successful login)."""
        self.redis.delete(f"ratelimit:{action}:{identifier}")
