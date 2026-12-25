"""Connects sources, detectors and the responder, and supervises the workers."""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
from collections.abc import Callable
from pathlib import Path

import httpx
from packaging.version import Version

from aegis.anomaly import TrafficMonitor
from aegis.config import SEVERITIES, Config
from aegis.detection import Detection, RuleEngine, load_rules
from aegis.firewall import Firewall, make_firewall
from aegis.health import check
from aegis.integrity import IntegrityMonitor
from aegis.notify import Notifier
from aegis.parsers import parse_line
from aegis.responder import FAST, SLOW, Responder
from aegis.sources import LogTailer
from aegis.store import Store
from aegis.vulns import VulnerabilityScanner

log = logging.getLogger("aegis.engine")

DEDUPE_SECONDS = 3600
DISMISS_SECONDS = 86400
FINAL = ("healed", "patched", "resolved", "contained")


class Bus:
    """Fan-out of 'this topic changed' messages to live dashboards."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue[str]] = set()

    def subscribe(self) -> queue.Queue[str]:
        subscriber: queue.Queue[str] = queue.Queue(maxsize=200)
        with self._lock:
            self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: queue.Queue[str]) -> None:
        with self._lock:
            self._subscribers.discard(subscriber)

    def publish(self, topic: str) -> None:
        with self._lock:
            for subscriber in self._subscribers:
                try:
                    subscriber.put_nowait(topic)
                except queue.Full:
                    pass  # a slow client already has a refresh waiting


class Engine:
    def __init__(
        self, config: Config, store: Store, *, firewall: Firewall | None = None,
        clock: Callable[[], float] = time.time, osv_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.clock = clock
        self.bus = Bus()
        self.firewall = firewall or make_firewall(config.firewall)
        self.rules = load_rules(config.rules_files, config.disabled_rules)
        self.integrity = IntegrityMonitor(config.integrity, store, config.data_dir)
        self.scanner = VulnerabilityScanner(config.vulnerabilities, store, osv_transport)
        self.notifier = Notifier(config.webhooks)
        self.responder = Responder(
            config, store, self.firewall, self.integrity, self.scanner,
            self.bus.publish, self.notifier.send, clock,
        )
        self._detector = RuleEngine(self.rules)
        self._traffic = TrafficMonitor(config.anomaly)
        self._log_lock = threading.Lock()
        self._scan_lock = threading.Lock()
        self._tailers = [(s, LogTailer(store, s.path, s.from_start)) for s in config.sources]
        self._next_check: dict[str, float] = {}
        self._stop = threading.Event()
        self._rescan = threading.Event()
        self._threads: list[threading.Thread] = []

    # -- incidents -----------------------------------------------------------------

    def raise_incident(self, found: Detection) -> int:
        """Record a detection, folding repeats into one incident, and start the response."""
        now = self.clock()
        created = False
        with self.store.tx():
            row = self.store.one(
                "SELECT * FROM incidents WHERE rule=? AND ip IS ? AND target IS ? "
                "ORDER BY id DESC LIMIT 1", (found.rule, found.ip, found.target),
            )
            if row:
                if row["status"] == "dismissed":
                    fresh = now - row["updated"] < DISMISS_SECONDS
                else:
                    fresh = row["status"] not in FINAL and (
                        found.ip is None or now - row["updated"] < DEDUPE_SECONDS
                    )
                if not fresh:
                    row = None
            if row:
                incident_id = row["id"]
                evidence = (json.loads(row["evidence"]) + found.evidence)[-10:]
                # Leave `updated` alone on dismissed incidents so the suppression really ends.
                touched = row["updated"] if row["status"] == "dismissed" else now
                self.store.run(
                    "UPDATE incidents SET count=count+?, updated=?, evidence=? WHERE id=?",
                    (found.count, touched, json.dumps(evidence), incident_id),
                )
                if row["status"] == "dismissed":
                    return incident_id
            else:
                created = True
                incident_id = self.store.insert(
                    "INSERT INTO incidents(created,updated,rule,title,severity,source,ip,target,"
                    "count,status,mitre,evidence) VALUES(?,?,?,?,?,?,?,?,?,'open',?,?)",
                    (now, now, found.rule, found.title, found.severity, found.source, found.ip,
                     found.target, found.count, found.mitre, json.dumps(found.evidence)),
                )
            if found.respond:
                subject = found.ip if found.respond == "block_ip" else found.target
                if subject:
                    self.responder.propose(incident_id, found.respond, subject, found.params)
            incident = self.store.one("SELECT * FROM incidents WHERE id=?", (incident_id,))
        self.bus.publish("incidents")
        if created and incident:
            self.notifier.send("incident.created", incident)
        return incident_id

    # -- workers: each tick is also called directly by the tests ------------------------

    def process_lines(self, fmt: str, lines: list[str], source: str) -> int:
        """Parse lines and run detection. Returns how many lines were understood."""
        parsed = 0
        with self._log_lock, self.store.tx():
            for line in lines:
                event = parse_line(fmt, line, source)
                if event is None:
                    continue
                parsed += 1
                now = self.clock()
                detections = self._detector.process(event, now)
                if event.kind == "web":
                    self._traffic.record(event.ip, event.fields["status"], bool(detections), now)
                for detection in detections:
                    self.raise_incident(detection)
        return parsed

    def tick_logs(self) -> None:
        for source, tailer in self._tailers:
            while lines := tailer.poll():
                self.process_lines(source.format, lines, source.name)
                if self._stop.is_set():
                    return

    def tick_traffic(self) -> None:
        with self._log_lock:
            rolled = self._traffic.roll(self.clock())
        if not rolled:
            return
        bucket, anomaly = rolled
        self.store.run(
            "INSERT OR REPLACE INTO traffic VALUES(?,?,?,?)",
            (bucket.ts, bucket.requests, bucket.errors, bucket.flagged),
        )
        self.bus.publish("traffic")
        if anomaly:
            dominant = anomaly.top_ip if anomaly.top_share > 0.5 else None
            self.raise_incident(
                Detection(
                    "traffic-anomaly", "Unusual request volume", "high", "traffic", dominant,
                    respond="block_ip" if dominant else None, mitre="T1498",
                    evidence=[
                        f"{anomaly.requests} requests in {self.config.anomaly.bucket_seconds}s; "
                        f"expected about {anomaly.expected:.0f} ({anomaly.sigma:.1f} sigma). Busiest "
                        f"client {anomaly.top_ip or 'unknown'} sent {anomaly.top_share:.0%}."
                    ],
                )
            )

    def tick_health(self) -> None:
        for service in self.config.services:
            if self.clock() < self._next_check.get(service.name, 0):
                continue
            result = check(service)
            now = self.clock()
            self._next_check[service.name] = now + service.interval_seconds
            before = self.store.one("SELECT * FROM services WHERE name=?", (service.name,))
            failures = 0 if result.ok else (before["failures"] if before else 0) + 1
            down = failures >= service.failures
            status = "ok" if result.ok else "down" if down else "degraded"
            self.store.run(
                "INSERT INTO services VALUES(?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                "status=excluded.status, failures=excluded.failures, "
                "latency_ms=excluded.latency_ms, checked=excluded.checked, detail=excluded.detail",
                (service.name, status, failures, result.latency_ms, now, result.detail),
            )
            self.bus.publish("services")
            if down:
                self.raise_incident(
                    Detection(
                        "service-down", "Service is not responding", "high", "health",
                        target=service.name, respond="heal_service" if service.heal else None,
                        evidence=[f"{failures} failed checks in a row: {result.detail}"],
                    )
                )
            elif result.ok:
                self._recovered(service.name, now)

    def _close_file_incidents(self, paths: list[str], note: str) -> None:
        for path in paths:
            self.store.run(
                "UPDATE incidents SET status='resolved', updated=?, note=? WHERE target=? "
                "AND source='integrity' AND status IN ('open','awaiting_approval','failed')",
                (self.clock(), note, path),
            )
            for kind in ("restore_file", "quarantine_file"):
                self.responder.cancel_proposals(kind, path, note)
        if paths:
            self.bus.publish("incidents")

    def accept_baseline(self, actor: str) -> int:
        """Trust the files as they are now, for example after a planned deployment."""
        count = self.integrity.create_baseline(self.clock())
        self.store.audit(actor, "baseline.accepted", files=count)
        trusted = {r["path"] for r in self.store.all("SELECT path FROM baseline")}
        waiting = self.store.all(
            "SELECT DISTINCT target, rule FROM incidents WHERE source='integrity' "
            "AND status IN ('open','awaiting_approval','failed')"
        )
        # Deleted files are accepted as gone; malicious files are never trusted.
        accepted = [
            r["target"] for r in waiting
            if r["target"] in trusted or r["rule"] == "file-deleted"
        ]
        self._close_file_incidents(accepted, f"Accepted as trusted by {actor}")
        return count

    def _recovered(self, name: str, now: float) -> None:
        busy = self.store.scalar(
            "SELECT 1 FROM actions WHERE kind='heal_service' AND target=? "
            "AND status IN ('approved','running')", (name,),
        )
        if busy:
            return  # the heal action will record the outcome itself
        changed = self.store.run(
            "UPDATE incidents SET status='resolved', updated=?, note='Service recovered' "
            "WHERE rule='service-down' AND target=? "
            "AND status IN ('open','awaiting_approval','failed')", (now, name),
        )
        if changed:
            self.responder.cancel_proposals("heal_service", name, "Service recovered on its own")
            self.bus.publish("incidents")

    def tick_integrity(self) -> None:
        if not self.integrity.enabled:
            return
        if not self.integrity.has_baseline():
            count = self.integrity.create_baseline(self.clock())
            self.store.audit("system", "baseline.created", files=count)
        titles = {
            "modified": ("Monitored file was modified", "high"),
            "deleted": ("Monitored file was deleted", "high"),
            "added": ("Unexpected new file", "medium"),
            "malicious": ("Malicious file detected", "critical"),
        }
        for finding in self.integrity.scan():
            title, severity = titles[finding.kind]
            respond = None
            if finding.in_baseline and finding.restorable:
                respond = "restore_file"
            elif finding.kind == "malicious" and not finding.in_baseline:
                respond = "quarantine_file"
            evidence = [f"SHA-256: {finding.sha256 or 'file is missing'}"]
            if finding.signature:
                evidence.insert(0, f"Matched: {finding.signature}")
            self.raise_incident(
                Detection(
                    f"file-{finding.kind}", title, severity, "integrity", target=finding.path,
                    respond=respond, params={"sha256": finding.sha256}, evidence=evidence,
                    mitre={"malicious": "T1505.003", "modified": "T1565.001"}.get(finding.kind),
                )
            )
        self._close_file_incidents(self.integrity.cleared, "The file is back to its trusted state")

    def tick_vulnerabilities(self) -> None:
        if not self.scanner.enabled:
            return
        with self._scan_lock:
            errors = []
            for manifest in self.config.vulnerabilities.manifests:
                try:
                    found = self.scanner.scan(manifest, self.clock())
                except (OSError, ValueError, KeyError, httpx.HTTPError) as exc:
                    log.warning("vulnerability scan of %s failed: %s", manifest, exc)
                    errors.append(f"{manifest.name}: {type(exc).__name__}")
                    continue
                self._report_vulnerabilities(manifest, found)
            self.store.set_kv("vulnerability_scan", {"at": self.clock(), "errors": errors})
        self.bus.publish("vulnerabilities")

    def _report_vulnerabilities(self, manifest: Path, found: list) -> None:
        grouped: dict = {}
        for item in found:
            grouped.setdefault(item.package, []).append(item)
        current = set()
        for package, items in grouped.items():
            target = f"{manifest}: {package.name}=={package.version}"
            current.add(target)
            fixes = [i.fixed for i in items]
            patchable = package.ecosystem == "PyPI" and all(fixes)
            params = {}
            if patchable:
                params = {
                    "manifest": str(manifest), "package": package.name,
                    "from": package.version, "to": max(fixes, key=Version),
                }
            open_incident = self.store.scalar(
                "SELECT 1 FROM incidents WHERE rule='vulnerable-dependency' AND target=? "
                "AND status NOT IN ('patched','resolved','contained','healed')", (target,),
            )
            if open_incident:
                continue
            self.raise_incident(
                Detection(
                    "vulnerable-dependency", f"Vulnerable dependency: {package.name}",
                    max((i.severity for i in items), key=SEVERITIES.index), "vulnerabilities",
                    target=target, count=len(items),
                    respond="patch_dependency" if patchable else None, params=params,
                    evidence=[f"{i.id}: {i.summary[:160]} (fixed in {i.fixed or 'no release'})"
                              for i in items[:10]],
                )
            )
        for row in self.store.all(
            "SELECT id, target FROM incidents WHERE rule='vulnerable-dependency' "
            "AND status NOT IN ('patched','resolved','dismissed')"
        ):
            if row["target"].startswith(f"{manifest}: ") and row["target"] not in current:
                self.store.run(
                    "UPDATE incidents SET status='patched', updated=?, "
                    "note='No longer reported by the latest scan' WHERE id=?",
                    (self.clock(), row["id"]),
                )
                self.responder.cancel_proposals(
                    "patch_dependency", row["target"], "No longer vulnerable"
                )
                self.bus.publish("incidents")

    def tick_maintenance(self) -> None:
        self.responder.expire()

    def tick_retention(self) -> None:
        cutoff = self.clock() - self.config.retention_days * 86400
        self.store.run(
            "DELETE FROM incidents WHERE updated<? AND id NOT IN "
            "(SELECT incident_id FROM actions WHERE incident_id IS NOT NULL AND "
            "status IN ('proposed','approved','running','active'))", (cutoff,),
        )
        self.store.run("DELETE FROM traffic WHERE ts<?", (int(cutoff),))
        self.store.run("DELETE FROM sessions WHERE expires<?", (self.clock(),))

    def request_scan(self) -> None:
        self._rescan.set()

    # -- supervision ------------------------------------------------------------------

    def _supervise(self, name: str, tick: Callable[[], object], interval: float) -> None:
        """Run a tick forever. A crash is logged and retried with backoff, never fatal."""
        delay = interval
        while not self._stop.is_set():
            try:
                tick()
                delay = interval
            except Exception:
                delay = min(max(delay * 2, 1), 60)
                log.exception("worker %s failed; retrying in %.0fs", name, delay)
            if name == "vulnerabilities":
                self._rescan.wait(delay)
                self._rescan.clear()
            else:
                self._stop.wait(delay)

    def start(self) -> None:
        self.responder.startup()
        self.store.audit("system", "engine.started", demo=self.config.demo)
        self.notifier.start()
        workers: list[tuple[str, Callable[[], object], float]] = [
            ("logs", self.tick_logs, 0.5),
            ("traffic", self.tick_traffic, 1),
            ("health", self.tick_health, 0.5),
            ("integrity", self.tick_integrity, self.config.integrity.interval_seconds),
            ("vulnerabilities", self.tick_vulnerabilities,
             self.config.vulnerabilities.interval_hours * 3600),
            ("respond-fast", lambda: self.responder.execute_pending(FAST), 0.25),
            ("respond-slow", lambda: self.responder.execute_pending(SLOW), 0.5),
            ("maintenance", self.tick_maintenance, 5),
            ("retention", self.tick_retention, 3600),
        ]
        for name, tick, interval in workers:
            thread = threading.Thread(
                target=self._supervise, args=(name, tick, interval), name=name, daemon=True
            )
            thread.start()
            self._threads.append(thread)

    def alive(self) -> bool:
        return bool(self._threads) and all(t.is_alive() for t in self._threads)

    def stop(self) -> None:
        self._stop.set()
        self._rescan.set()
        for thread in self._threads:
            thread.join(5)
        self.notifier.stop()
        for _, tailer in self._tailers:
            tailer.close()
