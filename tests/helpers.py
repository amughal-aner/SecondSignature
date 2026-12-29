"""Shared test helpers."""

import base64
import sqlite3

from app import store

CHECKS = ("conventional", "lenient", "strict")


def outcome(result) -> tuple:
    """('ACCEPT' or the reason) for the conventional, lenient and strict checks, in that order."""
    return tuple("ACCEPT" if result.verdicts[c].accepted else result.verdicts[c].reason for c in CHECKS)


def count(table: str) -> int:
    conn = sqlite3.connect(store.db_path())
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        conn.close()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
