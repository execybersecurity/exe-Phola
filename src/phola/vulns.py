"""Find vulnerable dependencies with OSV.dev, and patch exact pins in requirements files."""

from __future__ import annotations

import json
import os
import re
import stat
import threading
from dataclasses import dataclass
from pathlib import Path

import httpx
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from phola.config import VulnerabilityConfig
from phola.health import run_command
from phola.store import Store

_PIN = re.compile(
    r"^(?P<head>\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*)"
    r"(?P<version>[A-Za-z0-9.!+_-]+)(?P<tail>\s*(?:;[^\\]*)?(?:\s#.*)?)$"
)


class PatchError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class Package:
    ecosystem: str
    name: str
    version: str


@dataclass(slots=True)
class Vulnerability:
    package: Package
    id: str
    severity: str
    summary: str
    fixed: str | None


def read_manifest(path: Path) -> list[Package]:
    text = path.read_text("utf-8")
    if path.name in ("package-lock.json", "npm-shrinkwrap.json"):
        found = {}
        for key, meta in (json.loads(text).get("packages") or {}).items():
            if key and meta.get("version") and not meta.get("link"):
                name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
                found[name, meta["version"]] = Package("npm", name, meta["version"])
        return list(found.values())
    pins = (_PIN.match(line) for line in text.splitlines())
    return [Package("PyPI", canonicalize_name(m["name"]), m["version"]) for m in pins if m]


def _version(text: str) -> Version | None:
    try:
        return Version(text)
    except InvalidVersion:
        return None


def pick_fix(record: dict, package: Package) -> str | None:
    """The lowest published fix above the installed version."""
    current = _version(package.version)
    candidates = []
    for affected in record.get("affected", []):
        about = affected.get("package", {})
        name = about.get("name", "")
        if package.ecosystem == "PyPI":
            name = canonicalize_name(name)
        if about.get("ecosystem") != package.ecosystem or name != package.name:
            continue
        for span in affected.get("ranges", []):
            if span.get("type") == "GIT":
                continue
            for event in span.get("events", []):
                fixed = _version(event.get("fixed", ""))
                if fixed and current and fixed > current:
                    candidates.append((fixed, event["fixed"]))
    return min(candidates)[1] if candidates else None


def _severity(record: dict) -> str:
    label = str(record.get("database_specific", {}).get("severity", "")).lower()
    return {"moderate": "medium"}.get(label, label if label in ("low", "high", "critical") else "medium")


class VulnerabilityScanner:
    def __init__(
        self, config: VulnerabilityConfig, store: Store,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._config = config
        self._store = store
        self._transport = transport
        self._lock = threading.RLock()  # a scan must not overlap a patch

    @property
    def enabled(self) -> bool:
        return bool(self._config.manifests)

    def _query(self, packages: list[Package]) -> list[Vulnerability]:
        results = []
        with httpx.Client(
            base_url=self._config.api_url, timeout=30, transport=self._transport
        ) as client:
            records: dict[str, dict] = {}
            for start in range(0, len(packages), 500):
                # Each entry is (package, page token); OSV paginates per query.
                pending: list[tuple[Package, str | None]] = [
                    (p, None) for p in packages[start : start + 500]
                ]
                while pending:
                    queries = []
                    for package, token in pending:
                        query: dict = {
                            "package": {"name": package.name, "ecosystem": package.ecosystem},
                            "version": package.version,
                        }
                        if token:
                            query["page_token"] = token
                        queries.append(query)
                    reply = client.post("/v1/querybatch", json={"queries": queries})
                    reply.raise_for_status()
                    batch, pending = pending, []
                    for (package, _), entry in zip(batch, reply.json()["results"], strict=True):
                        for item in (entry or {}).get("vulns", []):
                            if item["id"] not in records:
                                detail = client.get(f"/v1/vulns/{item['id']}")
                                detail.raise_for_status()
                                records[item["id"]] = detail.json()
                            record = records[item["id"]]
                            if not record.get("withdrawn"):
                                results.append((package, record))
                        if (entry or {}).get("next_page_token"):
                            pending.append((package, entry["next_page_token"]))
        return self._dedupe(results)

    @staticmethod
    def _dedupe(results: list[tuple[Package, dict]]) -> list[Vulnerability]:
        """OSV lists one flaw under several databases. Keep one, preferring GitHub's record."""
        seen: set[tuple[Package, str]] = set()
        found = []
        for package, record in sorted(results, key=lambda r: not r[1]["id"].startswith("GHSA-")):
            names = {record["id"], *record.get("aliases", [])}
            if any((package, n) in seen for n in names):
                continue
            seen.update((package, n) for n in names)
            summary = record.get("summary") or record.get("details", "")[:200]
            found.append(
                Vulnerability(
                    package, record["id"], _severity(record), summary, pick_fix(record, package)
                )
            )
        return found

    def scan(self, manifest: Path, now: float) -> list[Vulnerability]:
        """Query OSV and reconcile. Findings that disappeared are marked patched."""
        with self._lock:
            return self._scan(manifest, now)

    def _scan(self, manifest: Path, now: float) -> list[Vulnerability]:
        found = self._query(read_manifest(manifest))
        with self._store.tx():
            for v in found:
                self._store.run(
                    "INSERT INTO vulnerabilities VALUES(?,?,?,?,?,?,?,'open',?,?,NULL) "
                    "ON CONFLICT(manifest,package,version,vuln_id) DO UPDATE SET "
                    "severity=excluded.severity, summary=excluded.summary, "
                    "fixed_version=excluded.fixed_version, status='open', "
                    "last_seen=excluded.last_seen, patched_at=NULL",
                    (str(manifest), v.package.name, v.package.version, v.id, v.severity,
                     v.summary[:500], v.fixed, now, now),
                )
            self._store.run(
                "UPDATE vulnerabilities SET status='patched', patched_at=? "
                "WHERE manifest=? AND status='open' AND last_seen<?",
                (now, str(manifest), now),
            )
        return found

    def patch(self, manifest: Path, name: str, old: str, new: str) -> str:
        """Raise one exact pin, run the install command, and undo the edit if that fails."""
        with self._lock:
            return self._patch(manifest, name, old, new)

    def _patch(self, manifest: Path, name: str, old: str, new: str) -> str:
        if manifest not in self._config.manifests:
            raise PatchError("manifest is not configured")
        if not _version(new):
            raise PatchError("invalid fixed version")
        original = manifest.read_text("utf-8")
        lines, changed = original.split("\n"), 0
        for index, line in enumerate(lines):
            match = _PIN.match(line.rstrip("\r"))
            if match and canonicalize_name(match["name"]) == name and match["version"] == old:
                ending = "\r" if line.endswith("\r") else ""
                lines[index] = f"{match['head']}{new}{match['tail']}{ending}"
                changed += 1
        if not changed:
            raise PatchError(f"{name}=={old} is no longer pinned in {manifest.name}")
        self._write(manifest, "\n".join(lines))
        if command := self._config.post_patch_command:
            try:
                code, output = run_command(command, self._config.post_patch_timeout_seconds)
            except OSError as exc:
                code, output = 127, str(exc)
            if code:
                self._write(manifest, original)
                raise PatchError(f"install command failed ({code}); pin restored. {output[-300:]}")
            return f"{name} {old} -> {new}, install command succeeded"
        return f"{name} {old} -> {new} in {manifest.name}; redeploy to install it"

    @staticmethod
    def _write(path: Path, text: str) -> None:
        temporary = path.with_name(f".{path.name}.phola")
        info = path.stat()
        with open(temporary, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        os.chmod(temporary, stat.S_IMODE(info.st_mode))
        if os.geteuid() == 0:
            os.chown(temporary, info.st_uid, info.st_gid)
        os.replace(temporary, path)
