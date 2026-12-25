"""Passwords, sessions, API tokens and login throttling."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time

from aegis.store import Store

ROLES = ("viewer", "analyst", "admin")
SCOPES = ("ingest", "metrics")
MIN_PASSWORD = 12
_N, _R, _P = 2**15, 8, 3  # OWASP-recommended scrypt parameters
_MAXMEM = 128 * _N * _R * 2


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=_MAXMEM, dklen=32)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, _N, _R, _P)
    encoded = (base64.b64encode(x).decode() for x in (salt, digest))
    return f"scrypt${_N}${_R}${_P}${'$'.join(encoded)}"


def verify_password(password: str, stored: str) -> bool:
    _, n, r, p, salt, digest = stored.split("$")
    actual = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p))
    return hmac.compare_digest(actual, base64.b64decode(digest))


def _digest(token: str) -> str:
    # Tokens carry 256 random bits, so a fast hash is enough to store them safely.
    return hashlib.sha256(token.encode()).hexdigest()


class Throttle:
    """Slows password guessing: 5 failures per user and address, 50 per address."""

    WINDOW = 300

    def __init__(self) -> None:
        self._failures: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: tuple[str, str], now: float) -> list[float]:
        return [t for t in self._failures.get(key, []) if now - t < self.WINDOW]

    def blocked(self, username: str, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            return (
                len(self._recent((username, ip), now)) >= 5
                or len(self._recent(("", ip), now)) >= 50
            )

    def fail(self, username: str, ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._failures) > 10_000:
                self._failures = {k: v for k in self._failures if (v := self._recent(k, now))}
            for key in ((username, ip), ("", ip)):
                self._failures[key] = [*self._recent(key, now), now]

    def clear(self, username: str, ip: str) -> None:
        with self._lock:
            self._failures.pop((username, ip), None)


class Accounts:
    def __init__(self, store: Store, session_hours: int = 12) -> None:
        self._store = store
        self._seconds = session_hours * 3600
        self._decoy = hash_password(secrets.token_urlsafe())

    # -- users -------------------------------------------------------------------

    def set_user(self, username: str, password: str, role: str, actor: str = "cli") -> None:
        if not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", username):
            raise ValueError("username may use letters, digits and . _ @ - (64 at most)")
        if role not in ROLES:
            raise ValueError(f"role must be one of {', '.join(ROLES)}")
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"password must have at least {MIN_PASSWORD} characters")
        with self._store.tx():
            self._store.run(
                "INSERT INTO users VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE SET "
                "password=excluded.password, role=excluded.role",
                (username, hash_password(password), role, time.time()),
            )
            self._store.run("DELETE FROM sessions WHERE username=?", (username,))
            self._store.audit(actor, "user.saved", username=username, role=role)

    def remove_user(self, username: str, actor: str = "cli") -> bool:
        with self._store.tx():
            removed = self._store.run("DELETE FROM users WHERE username=?", (username,))
            if removed:
                self._store.audit(actor, "user.removed", username=username)
        return bool(removed)

    # -- sessions ------------------------------------------------------------------

    def login(self, username: str, password: str) -> str | None:
        user = self._store.one("SELECT * FROM users WHERE username=?", (username,))
        # Hash either way, so timing does not reveal which usernames exist.
        valid = verify_password(password, user["password"] if user else self._decoy)
        if not (user and valid):
            return None
        token = secrets.token_urlsafe(32)
        self._store.run(
            "INSERT INTO sessions VALUES(?,?,?,?)",
            (_digest(token), username, secrets.token_urlsafe(32), time.time() + self._seconds),
        )
        return token

    def session(self, token: str | None) -> dict | None:
        if not token:
            return None
        return self._store.one(
            "SELECT s.username, s.csrf, u.role FROM sessions s JOIN users u USING(username) "
            "WHERE s.token_hash=? AND s.expires>?", (_digest(token), time.time()),
        )

    def logout(self, token: str) -> None:
        self._store.run("DELETE FROM sessions WHERE token_hash=?", (_digest(token),))

    # -- API tokens ------------------------------------------------------------------

    def create_token(self, name: str, scope: str, actor: str = "cli") -> str:
        if scope not in SCOPES:
            raise ValueError(f"scope must be one of {', '.join(SCOPES)}")
        if self._store.scalar("SELECT 1 FROM tokens WHERE name=?", (name,)):
            raise ValueError(f"a token named {name!r} already exists")
        token = f"aegis_{secrets.token_urlsafe(32)}"
        with self._store.tx():
            self._store.run(
                "INSERT INTO tokens(name,token_hash,scope,created) VALUES(?,?,?,?)",
                (name, _digest(token), scope, time.time()),
            )
            self._store.audit(actor, "token.created", name=name, scope=scope)
        return token

    def revoke_token(self, name: str, actor: str = "cli") -> bool:
        with self._store.tx():
            removed = self._store.run("DELETE FROM tokens WHERE name=?", (name,))
            if removed:
                self._store.audit(actor, "token.revoked", name=name)
        return bool(removed)

    def check_token(self, token: str, scope: str) -> str | None:
        """Return the token's name if it is valid for this scope."""
        row = self._store.one(
            "SELECT name FROM tokens WHERE token_hash=? AND scope=?", (_digest(token), scope)
        )
        if not row:
            return None
        self._store.run("UPDATE tokens SET last_used=? WHERE name=?", (time.time(), row["name"]))
        return row["name"]
