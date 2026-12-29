"""SQLite schema and queries (overview.md section 9). Standard sqlite3, no ORM."""

import os
import sqlite3
from datetime import datetime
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


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def record_acceptance(account: str, nonce: str, txn_id: str, body: str) -> bool:
    """Insert the nonce and the ledger row in one transaction (section 3, rule 5).

    Returns False if the nonce was already used: the primary key catches the
    duplicate, so simultaneous replays cannot both get through. Any other
    database error propagates, and the gateway rejects (fails closed).
    """
    with _closing(connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("INSERT INTO used_nonces(account, nonce) VALUES (?, ?)", (account, nonce))
            conn.execute(
                "INSERT INTO ledger(txn_id, body, accepted_at) VALUES (?, ?, ?)", (txn_id, body, _now())
            )
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK")
            return False
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
        return True


def log_rejection(txn_id: str | None, reason: str) -> None:
    with _closing(connect()) as conn:
        conn.execute(
            "INSERT INTO rejections(txn_id, reason, received_at) VALUES (?, ?, ?)", (txn_id, reason, _now())
        )


def clear_records() -> None:
    """Reset: empty the ledger, nonces and rejections in one transaction. Keys are kept."""
    with _closing(connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        for table in ("ledger", "used_nonces", "rejections"):
            conn.execute(f"DELETE FROM {table}")
        conn.execute("COMMIT")


def list_ledger() -> list[dict]:
    return _rows("SELECT id, txn_id, body, accepted_at FROM ledger ORDER BY id")


def list_rejections() -> list[dict]:
    return _rows("SELECT id, txn_id, reason, received_at FROM rejections ORDER BY id")


def _rows(sql: str) -> list[dict]:
    with _closing(connect()) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(sql).fetchall()]


class _closing:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def __enter__(self) -> sqlite3.Connection:
        return self.conn

    def __exit__(self, *exc) -> None:
        self.conn.close()
