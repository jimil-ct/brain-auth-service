"""Tests for MFA module.
Author: Jimil Joshi
"""
from src.mfa import generate_mfa_secret, generate_totp, verify_totp


def test_secret_generation():
    secret = generate_mfa_secret()
    assert len(secret) == 40


def test_totp_generation():
    secret = generate_mfa_secret()
    code = generate_totp(secret)
    assert len(code) == 6
    assert code.isdigit()


def test_totp_verification():
    secret = generate_mfa_secret()
    code = generate_totp(secret)
    assert verify_totp(secret, code) is True


def test_totp_wrong_code():
    secret = generate_mfa_secret()
    assert verify_totp(secret, "000000") is False
