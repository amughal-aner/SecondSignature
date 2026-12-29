"""SQLite schema and queries (overview.md section 9). Standard sqlite3, no ORM."""

import os
import sqlite3
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SCHEMA = """
CREATE TABLE IF NOT EXISTS public_keys(
    account TEXT NOT NULL, alg TEXT NOT NULL, key BLOB NOT NULL,
    PRIMARY KEY (account, alg));
CREATE TABLE IF NOT EXISTS used_nonces(
    account TEXT NOT NULL, nonce TEXT NOT NULL,
    PRIMARY KEY (account, nonce));
CREATE TABLE IF NOT EXISTS ledger(
    id INTEGER PRIMARY KEY, txn_id TEXT, body TEXT, accepted_at TEXT);
CREATE TABLE IF NOT EXISTS rejections(
    id INTEGER PRIMARY KEY, txn_id TEXT, reason TEXT, received_at TEXT);
"""


def data_dir() -> Path:
    return Path(os.environ.get("QSB_DATA_DIR") or REPO_ROOT / "data")


def db_path() -> Path:
    return data_dir() / "bank.db"


def connect() -> sqlite3.Connection:
    """A new connection per request. Autocommit mode; transactions are explicit."""
    conn = sqlite3.connect(db_path(), timeout=10, isolation_level=None)
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def init_db() -> None:
    db_path().parent.mkdir(parents=True, exist_ok=True)
    with _closing(connect()) as conn:
        conn.executescript(SCHEMA)


def register_key(account: str, alg: str, key: bytes) -> None:
    with _closing(connect()) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO public_keys(account, alg, key) VALUES (?, ?, ?)",
            (account, alg, key),
        )


def get_public_key(account: str, alg: str) -> bytes | None:
    """The only source of public keys for verification (section 3, rule 2)."""
    with _closing(connect()) as conn:
        row = conn.execute(
            "SELECT key FROM public_keys WHERE account = ? AND alg = ?", (account, alg)
        ).fetchone()
    return bytes(row[0]) if row else None


class _closing:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def __enter__(self) -> sqlite3.Connection:
        return self.conn

    def __exit__(self, *exc) -> None:
        self.conn.close()
