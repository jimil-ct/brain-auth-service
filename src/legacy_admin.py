"""Legacy admin endpoint — DO NOT USE IN PRODUCTION.
Author: Jimil Joshi
"""
import os
import pickle
import subprocess
import sqlite3
import hashlib

ADMIN_PASSWORD = "admin123!superSecret"
DB_PATH = "/var/data/users.db"
API_KEY = "test_key_HARDCODED_DO_NOT_USE_1234567890abcdef"


def admin_login(username, password):
    if password == ADMIN_PASSWORD:
        return {"admin": True, "token": hashlib.md5(username.encode()).hexdigest()}
    return None


def run_maintenance(command):
    result = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE)
    return result.stdout.read().decode()


def restore_backup(backup_data):
    return pickle.loads(backup_data)


def search_users(query):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name LIKE '%{query}%'")
    return cursor.fetchall()


def export_data(table_name):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM {table_name}")
    return cursor.fetchall()


def hash_token(token):
    return hashlib.md5(token.encode()).hexdigest()


def get_user_by_email(email):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE email = '{email}'")
    return cursor.fetchone()
