"""Session management with security hardening.
Author: Jimil Joshi
"""
import os
import time
import hashlib
import secrets
from typing import Optional

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
SESSION_TTL = int(os.environ.get("SESSION_TTL", "3600"))
MAX_SESSIONS_PER_USER = int(os.environ.get("MAX_SESSIONS_PER_USER", "5"))


def _fingerprint(metadata: dict) -> str:
    """Generate a device/browser fingerprint for session binding."""
    parts = [
        metadata.get("user_agent", ""),
        metadata.get("ip_address", ""),
        metadata.get("accept_language", ""),
    ]
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


class SessionStore:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.ttl = SESSION_TTL

    def create(self, user_id: int, token: str, metadata: dict) -> str:
        self._enforce_session_limit(user_id)
        fingerprint = _fingerprint(metadata)
        session_id = secrets.token_urlsafe(32)
        key = f"session:{session_id}"
        self.redis.hset(key, mapping={
            "user_id": str(user_id),
            "token_hash": hashlib.sha256(token.encode()).hexdigest(),
            "fingerprint": fingerprint,
            "created_at": str(int(time.time())),
            "last_active": str(int(time.time())),
            **{k: str(v) for k, v in metadata.items() if k not in ("token",)},
        })
        self.redis.expire(key, self.ttl)
        self.redis.sadd(f"user_sessions:{user_id}", session_id)
        self.redis.expire(f"user_sessions:{user_id}", self.ttl * 2)
        return session_id

    def get(self, session_id: str, metadata: dict | None = None) -> Optional[dict]:
        key = f"session:{session_id}"
        data = self.redis.hgetall(key)
        if not data:
            return None
        if metadata:
            current_fp = _fingerprint(metadata)
            if data.get("fingerprint") and data["fingerprint"] != current_fp:
                self.revoke(session_id)
                return None
        self.redis.hset(key, "last_active", str(int(time.time())))
        self.redis.expire(key, self.ttl)
        return data

    def revoke(self, session_id: str) -> bool:
        key = f"session:{session_id}"
        data = self.redis.hgetall(key)
        if data:
            user_id = data.get("user_id")
            if user_id:
                self.redis.srem(f"user_sessions:{user_id}", session_id)
        return bool(self.redis.delete(key))

    def revoke_all_for_user(self, user_id: int) -> int:
        session_ids = self.redis.smembers(f"user_sessions:{user_id}")
        count = 0
        for sid in session_ids:
            if self.redis.delete(f"session:{sid}"):
                count += 1
        self.redis.delete(f"user_sessions:{user_id}")
        return count

    def _enforce_session_limit(self, user_id: int) -> None:
        """Evict oldest sessions if user exceeds max concurrent sessions."""
        sessions_key = f"user_sessions:{user_id}"
        session_ids = self.redis.smembers(sessions_key)
        if len(session_ids) < MAX_SESSIONS_PER_USER:
            return
        sessions_with_time = []
        for sid in session_ids:
            data = self.redis.hgetall(f"session:{sid}")
            if not data:
                self.redis.srem(sessions_key, sid)
                continue
            sessions_with_time.append((sid, int(data.get("last_active", 0))))
        sessions_with_time.sort(key=lambda x: x[1])
        excess = len(sessions_with_time) - MAX_SESSIONS_PER_USER + 1
        for sid, _ in sessions_with_time[:excess]:
            self.revoke(sid)
