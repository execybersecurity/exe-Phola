"""SQLite persistence, including the hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, created REAL NOT NULL, updated REAL NOT NULL,
  rule TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, source TEXT NOT NULL,
  ip TEXT, target TEXT, count INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL,
  mitre TEXT, evidence TEXT NOT NULL DEFAULT '[]', note TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS incidents_updated ON incidents(updated);
CREATE INDEX IF NOT EXISTS incidents_dedupe ON incidents(rule, ip, target, updated);
CREATE TABLE IF NOT EXISTS actions(
  id INTEGER PRIMARY KEY, incident_id INTEGER REFERENCES incidents(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, target TEXT NOT NULL, params TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL, created REAL NOT NULL, finished REAL, expires REAL,
  decided_by TEXT, detail TEXT NOT NULL DEFAULT '', dry_run INTEGER NOT NULL DEFAULT 0,
  result TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS actions_status ON actions(status, kind, target);
CREATE TABLE IF NOT EXISTS services(
  name TEXT PRIMARY KEY, status TEXT NOT NULL, failures INTEGER NOT NULL,
  latency_ms REAL, checked REAL NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS traffic(
  ts INTEGER PRIMARY KEY, requests INTEGER NOT NULL, errors INTEGER NOT NULL,
  flagged INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS vulnerabilities(
  manifest TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL, vuln_id TEXT NOT NULL,
  severity TEXT NOT NULL, summary TEXT NOT NULL, fixed_version TEXT, status TEXT NOT NULL,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, patched_at REAL,
  PRIMARY KEY(manifest, package, version, vuln_id));
CREATE TABLE IF NOT EXISTS baseline(
  path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, mode INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS offsets(
  path TEXT PRIMARY KEY, inode INTEGER NOT NULL, position INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS users(
  username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
  csrf TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tokens(
  name TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, scope TEXT NOT NULL,
  created REAL NOT NULL, last_used REAL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
  detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

GENESIS = "0" * 64


def _audit_hash(prev: str, ts: float, actor: str, event: str, detail: str) -> str:
    payload = json.dumps([prev, ts, actor, event, detail], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


class Store:
    """One shared connection guarded by a lock; the CLI may open the same file."""

    def __init__(self, path: str | Path) -> None:
        self._lock = threading.RLock()
        self._depth = 0
        self._db = sqlite3.connect(
            path, check_same_thread=False, isolation_level=None, timeout=15
        )
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def tx(self) -> Iterator[None]:
        """Atomic, re-entrant write transaction."""
        with self._lock:
            if self._depth == 0:
                self._db.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if self._depth == 0:
                    self._db.execute("ROLLBACK")
                raise
            self._depth -= 1
            if self._depth == 0:
                self._db.execute("COMMIT")

    def run(self, sql: str, args: tuple[Any, ...] = ()) -> int:
        """Execute a write and return the number of rows changed."""
        with self._lock:
            return self._db.execute(sql, args).rowcount

    def insert(self, sql: str, args: tuple[Any, ...] = ()) -> int:
        with self._lock:
            return int(self._db.execute(sql, args).lastrowid or 0)

    def all(self, sql: str, args: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args).fetchall()]

    def one(self, sql: str, args: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(sql, args).fetchone()
        return dict(row) if row else None

    def scalar(self, sql: str, args: tuple[Any, ...] = ()) -> Any:
        with self._lock:
            row = self._db.execute(sql, args).fetchone()
        return row[0] if row else None

    def get_kv(self, key: str, default: Any = None) -> Any:
        value = self.scalar("SELECT value FROM kv WHERE key=?", (key,))
        return default if value is None else json.loads(value)

    def set_kv(self, key: str, value: Any) -> None:
        self.run(
            "INSERT INTO kv VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)),
        )

    # -- audit -----------------------------------------------------------------

    def audit(self, actor: str, event: str, **detail: Any) -> None:
        text = json.dumps(detail, sort_keys=True, default=str)
        with self.tx():
            prev = self.scalar("SELECT hash FROM audit ORDER BY id DESC LIMIT 1") or GENESIS
            ts = time.time()
            self.run(
                "INSERT INTO audit(ts,actor,event,detail,prev,hash) VALUES(?,?,?,?,?,?)",
                (ts, actor, event, text, prev, _audit_hash(prev, ts, actor, event, text)),
            )

    def verify_audit(self) -> tuple[bool, int, int | None]:
        """Return (intact, entries checked, id of the first bad entry)."""
        prev, count = GENESIS, 0
        for row in self.all("SELECT * FROM audit ORDER BY id"):
            expected = _audit_hash(prev, row["ts"], row["actor"], row["event"], row["detail"])
            if row["prev"] != prev or row["hash"] != expected:
                return False, count, row["id"]
            prev, count = row["hash"], count + 1
        return True, count, None
