"""Core authentication module.
Author: Jimil Joshi
"""
import os
import hashlib
import secrets
import hmac
from datetime import datetime, timezone, timedelta
from typing import Optional


JWT_SECRET = os.environ.get("JWT_SECRET")
TOKEN_EXPIRY_HOURS = int(os.environ.get("TOKEN_EXPIRY_HOURS", "24"))


def hash_password(password: str, salt: Optional[bytes] = None) -> tuple[str, bytes]:
    if salt is None:
        salt = secrets.token_bytes(32)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return key.hex(), salt


def verify_password(password: str, stored_hash: str, salt: bytes) -> bool:
    computed, _ = hash_password(password, salt)
    return hmac.compare_digest(computed, stored_hash)


def generate_session_token() -> str:
    return secrets.token_urlsafe(48)


def create_user(db, username: str, email: str, password: str) -> dict:
    pw_hash, salt = hash_password(password)
    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO users (username, email, pw_hash, salt, created_at) VALUES (%s, %s, %s, %s, %s)",
        (username, email, pw_hash, salt.hex(), datetime.now(timezone.utc)),
    )
    db.commit()
    return {"username": username, "status": "created"}


def authenticate(db, username: str, password: str) -> Optional[dict]:
    cursor = db.cursor()
    cursor.execute(
        "SELECT id, pw_hash, salt FROM users WHERE username = %s", (username,)
    )
    row = cursor.fetchone()
    if not row:
        return None
    uid, stored_hash, salt_hex = row
    if verify_password(password, stored_hash, bytes.fromhex(salt_hex)):
        token = generate_session_token()
        return {"user_id": uid, "token": token}
    return None
