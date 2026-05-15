"""Multi-factor authentication support.
Author: Jimil Joshi
"""
import os
import hmac
import hashlib
import struct
import time
import secrets
from typing import Optional


MFA_ISSUER = os.environ.get("MFA_ISSUER", "CognitivTrust")
MFA_DIGITS = 6
MFA_PERIOD = 30


def generate_mfa_secret() -> str:
    return secrets.token_hex(20)


def _compute_totp(secret_hex: str, counter: int) -> str:
    key = bytes.fromhex(secret_hex)
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    code = struct.unpack(">I", h[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** MFA_DIGITS)).zfill(MFA_DIGITS)


def generate_totp(secret_hex: str) -> str:
    counter = int(time.time()) // MFA_PERIOD
    return _compute_totp(secret_hex, counter)


def verify_totp(secret_hex: str, code: str, window: int = 1) -> bool:
    counter = int(time.time()) // MFA_PERIOD
    for offset in range(-window, window + 1):
        if hmac.compare_digest(_compute_totp(secret_hex, counter + offset), code):
            return True
    return False


def enroll_mfa(db, user_id: int) -> dict:
    secret = generate_mfa_secret()
    cursor = db.cursor()
    cursor.execute(
        "UPDATE users SET mfa_secret = %s, mfa_enabled = TRUE WHERE id = %s",
        (secret, user_id),
    )
    db.commit()
    return {"secret": secret, "issuer": MFA_ISSUER, "digits": MFA_DIGITS}
