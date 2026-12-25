"""Follow log files across rotation, truncation and restarts."""

from __future__ import annotations

import os
from pathlib import Path

from aegis.parsers import MAX_LINE
from aegis.store import Store

CHUNK = 4 * 1024 * 1024


class LogTailer:
    def __init__(self, store: Store, path: Path, from_start: bool = False) -> None:
        self._store = store
        self._path = path
        self._from_start = from_start
        self._handle = None
        self._inode = 0

    def _open(self) -> bool:
        try:
            handle = open(self._path, "rb")
        except OSError:
            return False
        inode = os.fstat(handle.fileno()).st_ino
        saved = self._store.one("SELECT * FROM offsets WHERE path=?", (str(self._path),))
        size = os.fstat(handle.fileno()).st_size
        if saved:
            # Same file: resume. Different file (rotated while we were down): read it all.
            same = saved["inode"] == inode and saved["position"] <= size
            handle.seek(saved["position"] if same else 0)
        elif not self._from_start:
            handle.seek(size)
        self._handle, self._inode = handle, inode
        self._save()
        return True

    def _save(self) -> None:
        assert self._handle
        self._store.run(
            "INSERT INTO offsets VALUES(?,?,?) ON CONFLICT(path) DO UPDATE SET "
            "inode=excluded.inode, position=excluded.position",
            (str(self._path), self._inode, self._handle.tell()),
        )

    def _read(self) -> list[str]:
        assert self._handle
        start = self._handle.tell()
        data = self._handle.read(CHUNK)
        if not data:
            return []
        end = data.rfind(b"\n") + 1
        if end == 0:
            # No newline yet. Wait for the rest, unless the line is absurdly long.
            if len(data) <= MAX_LINE * 4:
                self._handle.seek(start)
                return []
            end = len(data)
        self._handle.seek(start + end)
        return data[:end].decode("utf-8", "replace").splitlines()

    def poll(self) -> list[str]:
        """Return complete lines written since the last call."""
        if self._handle is None and not self._open():
            return []
        assert self._handle
        lines = self._read()
        if not lines:
            if os.fstat(self._handle.fileno()).st_size < self._handle.tell():
                self._handle.seek(0)  # truncated in place (copytruncate)
                lines = self._read()
            else:
                try:
                    rotated = os.stat(self._path).st_ino != self._inode
                except OSError:
                    rotated = False  # between rename and create; keep the old handle
                if rotated:
                    self._handle.close()
                    self._handle = open(self._path, "rb")
                    self._inode = os.fstat(self._handle.fileno()).st_ino
                    lines = self._read()
        if lines:
            self._save()
        return lines

    def close(self) -> None:
        if self._handle:
            self._handle.close()
            self._handle = None
