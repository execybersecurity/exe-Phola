"""File integrity monitoring, golden-copy restore and quarantine.

Files are opened without following symlinks, and the parent directory is resolved again
before each write, so an attacker cannot redirect a restore outside the watched tree.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import secrets
import stat
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from phola.config import IntegrityConfig
from phola.store import Store

# Built from fragments so antivirus does not flag this source file.
_CONTENT_SIGNATURES = {
    "EICAR test file": re.compile(rb"EICAR-STANDARD-" + rb"ANTIVIRUS-TEST-FILE"),
    "PHP web shell (request data executed)": re.compile(
        rb"(?i)\b(?:ev" + rb"al|asse" + rb"rt|system|passthru|shell_exec|popen|proc_open)\s{0,5}\("
        rb"[^;]{0,200}\$_(?:GET|POST|REQUEST|COOKIE)\b"
    ),
    "PHP web shell (encoded payload)": re.compile(
        rb"(?i)\bev" + rb"al\s{0,5}\(\s{0,5}(?:gzinflate|gzuncompress|str_rot13|base64_decode)\s{0,5}\("
    ),
    "JSP web shell": re.compile(rb"getRuntime\(\)\.exec\(\s{0,5}request\.getParameter"),
}


class IntegrityError(RuntimeError):
    pass


@dataclass(slots=True)
class Finding:
    kind: str  # modified, deleted, added, malicious
    path: str
    sha256: str | None = None
    signature: str | None = None
    in_baseline: bool = False
    restorable: bool = False


@dataclass(slots=True)
class _Scanned:
    sha256: str
    mode: int
    data: bytes | None  # None when over the size limit


class IntegrityMonitor:
    def __init__(self, config: IntegrityConfig, store: Store, data_dir: Path) -> None:
        self._config = config
        self._store = store
        self._golden = data_dir / "golden"
        self._vault = data_dir / "quarantine"
        for directory in (self._golden, self._vault):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._limit = config.max_file_mb * 1024 * 1024
        self._hashes: set[str] = set()
        if config.malware_hashes:
            for line in config.malware_hashes.read_text("utf-8").splitlines():
                value = line.split("#", 1)[0].strip().lower()
                if value:
                    if not re.fullmatch(r"[0-9a-f]{64}", value):
                        raise ValueError(f"malware_hashes: not a SHA-256 value: {value[:80]!r}")
                    self._hashes.add(value)
        self._reported: dict[str, str | None] = {}
        self._lock = threading.RLock()  # scans must not see half-finished restores
        self.cleared: list[str] = []  # paths whose problem went away by itself

    @property
    def enabled(self) -> bool:
        return bool(self._config.paths)

    # -- reading ---------------------------------------------------------------

    def _walk(self) -> Iterator[Path]:
        for root in self._config.paths:
            if root.is_file() and not root.is_symlink():
                yield root
                continue
            for directory, _, names in os.walk(root, followlinks=False):
                for name in names:
                    path = Path(directory, name)
                    if not any(fnmatch.fnmatch(str(path), p) for p in self._config.exclude):
                        yield path

    def _read(self, path: Path) -> _Scanned | None:
        """Hash a regular file. Returns None for symlinks, devices and vanished files."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return None
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            mode = stat.S_IMODE(info.st_mode)
            if info.st_size <= self._limit:
                data = handle.read(self._limit + 1)
                if len(data) <= self._limit:
                    return _Scanned(hashlib.sha256(data).hexdigest(), mode, data)
                handle.seek(0)
            return _Scanned(hashlib.file_digest(handle, "sha256").hexdigest(), mode, None)

    def _signature(self, item: _Scanned) -> str | None:
        if item.sha256 in self._hashes:
            return "Known malware hash"
        if item.data is not None:
            for name, pattern in _CONTENT_SIGNATURES.items():
                if pattern.search(item.data):
                    return name
        return None

    # -- baseline --------------------------------------------------------------

    def has_baseline(self) -> bool:
        return self._store.get_kv("baseline_at") is not None

    def create_baseline(self, now: float) -> int:
        """Record the current files as trusted. Files matching malware are left out."""
        with self._lock:
            return self._create_baseline(now)

    def _create_baseline(self, now: float) -> int:
        rows = []
        for path in self._walk():
            item = self._read(path)
            if item is None or self._signature(item):
                continue
            if item.data is not None:
                golden = self._golden / item.sha256
                if not golden.exists():
                    self._write_new(golden, item.data, 0o400)
            rows.append((str(path), item.sha256, item.mode))
        with self._store.tx():
            self._store.run("DELETE FROM baseline")
            for row in rows:
                self._store.run("INSERT OR REPLACE INTO baseline VALUES(?,?,?)", row)
            self._store.set_kv("baseline_at", now)
        self._reported.clear()
        keep = {row[1] for row in rows}
        for golden in self._golden.iterdir():
            if golden.name not in keep:
                golden.unlink(missing_ok=True)
        return len(rows)

    def scan(self) -> list[Finding]:
        """Compare disk with the baseline. Each distinct change is reported once."""
        with self._lock:
            return self._scan()

    def _scan(self) -> list[Finding]:
        self.cleared = []
        baseline = {r["path"]: r for r in self._store.all("SELECT * FROM baseline")}
        findings, seen = [], set()
        for path in self._walk():
            name = str(path)
            item = self._read(path)
            if item is None:
                continue
            seen.add(name)
            known = baseline.get(name)
            if known and known["sha256"] == item.sha256:
                if name in self._reported:
                    del self._reported[name]
                    self.cleared.append(name)
                continue
            if self._reported.get(name) == item.sha256:
                continue
            self._reported[name] = item.sha256
            signature = self._signature(item)
            kind = "malicious" if signature else "modified" if known else "added"
            findings.append(
                Finding(kind, name, item.sha256, signature, bool(known), self._can_restore(known))
            )
        for name, known in baseline.items():
            if name not in seen and not (name in self._reported and self._reported[name] is None):
                self._reported[name] = None
                findings.append(
                    Finding("deleted", name, None, None, True, self._can_restore(known))
                )
        for name in [n for n in self._reported if n not in seen and n not in baseline]:
            del self._reported[name]
            self.cleared.append(name)
        return findings

    def _can_restore(self, known: dict | None) -> bool:
        return bool(known) and (self._golden / known["sha256"]).exists()

    # -- changing files ----------------------------------------------------------

    @staticmethod
    def _write_new(path: Path, data: bytes, mode: int, owner: tuple[int, int] | None = None) -> None:
        """Write to a temporary sibling, then rename into place."""
        temporary = path.with_name(f".phola-{secrets.token_hex(8)}")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                if owner and os.geteuid() == 0:
                    os.fchown(handle.fileno(), *owner)
                os.fchmod(handle.fileno(), mode)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise

    def _guard(self, path: Path) -> None:
        parent = path.parent.resolve()
        for root in self._config.paths:
            real = root.resolve()
            if (real.is_dir() and parent.is_relative_to(real)) or path == root:
                return
        raise IntegrityError(f"{path} is outside the monitored paths")

    def _preserve(self, item: _Scanned) -> str:
        if item.data is None:
            raise IntegrityError("file is larger than max_file_mb; handle it manually")
        name = f"{item.sha256}-{secrets.token_hex(4)}"
        self._write_new(self._vault / name, item.data, 0o400)
        return name

    def quarantine(self, target: str, sha256: str) -> dict:
        with self._lock:
            return self._quarantine(target, sha256)

    def _quarantine(self, target: str, sha256: str) -> dict:
        path = Path(target)
        self._guard(path)
        item = self._read(path)
        if item is None:
            raise IntegrityError("file no longer exists")
        if item.sha256 != sha256:
            raise IntegrityError("file changed after detection; it will be examined again")
        owner = path.lstat()
        vault = self._preserve(item)
        path.unlink()
        return {"vault": vault, "mode": item.mode, "uid": owner.st_uid, "gid": owner.st_gid}

    def restore(self, target: str) -> dict:
        """Replace a file with its golden copy, keeping the altered version in the vault."""
        with self._lock:
            return self._restore(target)

    def _restore(self, target: str) -> dict:
        path = Path(target)
        self._guard(path)
        known = self._store.one("SELECT * FROM baseline WHERE path=?", (target,))
        if not known:
            raise IntegrityError("file is not in the baseline")
        golden = self._golden / known["sha256"]
        data = golden.read_bytes()
        if hashlib.sha256(data).hexdigest() != known["sha256"]:
            raise IntegrityError("golden copy is corrupt; refusing to restore it")
        item = self._read(path)
        result: dict = {}
        info = path.lstat() if item else path.parent.stat()
        if item:
            result = {
                "vault": self._preserve(item), "mode": item.mode,
                "uid": info.st_uid, "gid": info.st_gid,
            }
        self._write_new(path, data, known["mode"], (info.st_uid, info.st_gid))
        self._reported.pop(target, None)
        return result

    def undo(self, target: str, result: dict) -> None:
        """Put back the version that quarantine or restore moved into the vault."""
        if "vault" not in result:
            raise IntegrityError("there is no earlier version to put back")
        path = Path(target)
        self._guard(path)
        data = (self._vault / result["vault"]).read_bytes()
        with self._lock:
            # A person decided this content is wanted; do not report the same bytes again.
            self._reported[target] = hashlib.sha256(data).hexdigest()
            self._write_new(path, data, result["mode"], (result["uid"], result["gid"]))
