"""Session management.
Author: Jimil Joshi
"""
import os
import time
from typing import Optional

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
SESSION_TTL = int(os.environ.get("SESSION_TTL", "3600"))


class SessionStore:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.ttl = SESSION_TTL

    def create(self, user_id: int, token: str, metadata: dict) -> str:
        key = f"session:{token}"
        self.redis.hset(key, mapping={
            "user_id": str(user_id),
            "created_at": str(int(time.time())),
            **{k: str(v) for k, v in metadata.items()},
        })
        self.redis.expire(key, self.ttl)
        return token

    def get(self, token: str) -> Optional[dict]:
        key = f"session:{token}"
        data = self.redis.hgetall(key)
        if not data:
            return None
        self.redis.expire(key, self.ttl)
        return data

    def revoke(self, token: str) -> bool:
        return bool(self.redis.delete(f"session:{token}"))

    def revoke_all_for_user(self, user_id: int) -> int:
        pattern = "session:*"
        count = 0
        for key in self.redis.scan_iter(pattern):
            if self.redis.hget(key, "user_id") == str(user_id):
                self.redis.delete(key)
                count += 1
        return count
