"""Tests for auth module.
Author: Jimil Joshi
"""
import pytest
from src.auth import hash_password, verify_password, generate_session_token


def test_hash_password_produces_hex():
    h, salt = hash_password("test-password-123")
    assert len(h) == 64
    assert len(salt) == 32


def test_verify_password_correct():
    h, salt = hash_password("my-secure-pass")
    assert verify_password("my-secure-pass", h, salt) is True


def test_verify_password_wrong():
    h, salt = hash_password("my-secure-pass")
    assert verify_password("wrong-pass", h, salt) is False


def test_session_token_length():
    token = generate_session_token()
    assert len(token) >= 48
