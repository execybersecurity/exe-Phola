"""Decides, executes, verifies and reverses response actions.

Life of an action:
    proposed -> approved -> running -> active (blocks) | succeeded | failed
    proposed -> rejected | expired        active -> reverted | expired
State lives in the database, so approvals and blocks survive a restart.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from aegis.config import ACTION_KINDS, Config
from aegis.firewall import BlockPolicy, Firewall
from aegis.health import check, run_command
from aegis.integrity import IntegrityMonitor
from aegis.parsers import clean_ip
from aegis.store import Store
from aegis.vulns import VulnerabilityScanner

log = logging.getLogger("aegis.responder")

FAST = ("block_ip", "quarantine_file", "restore_file")
SLOW = ("heal_service", "patch_dependency")
SUCCESS_STATUS = {
    "block_ip": "blocked", "quarantine_file": "contained", "restore_file": "healed",
    "heal_service": "healed", "patch_dependency": "patched",
}


class ActionError(RuntimeError):
    """A request that cannot be carried out, with a message fit for the user."""


class Responder:
    def __init__(
        self, config: Config, store: Store, firewall: Firewall, integrity: IntegrityMonitor,
        scanner: VulnerabilityScanner, publish: Callable[[str], None],
        notify: Callable[[str, dict], None], clock: Callable[[], float],
    ) -> None:
        self._config = config
        self._store = store
        self._firewall = firewall
        self._integrity = integrity
        self._scanner = scanner
        self._publish = publish
        self._notify = notify
        self._clock = clock
        self._policy = BlockPolicy(config.firewall.never_block)
        self._services = {s.name: s for s in config.services}

    # -- modes -------------------------------------------------------------------

    def modes(self) -> dict[str, str]:
        saved = self._store.get_kv("modes", {})
        return {k: saved.get(k) or self._config.response.mode_for(k) for k in ACTION_KINDS}

    def set_modes(self, changes: dict[str, str], actor: str) -> None:
        with self._store.tx():
            before = self.modes()
            self._store.set_kv("modes", {**self._store.get_kv("modes", {}), **changes})
            self._store.audit(actor, "modes.changed", before=before, after=self.modes())
        self._publish("settings")

    # -- lifecycle -----------------------------------------------------------------

    def startup(self) -> None:
        """Recover state left by the previous run."""
        for row in self._store.all("SELECT * FROM actions WHERE status='running'"):
            self._finish(row, "failed", "Interrupted by a restart", incident_status="failed")
        self._firewall.setup()
        now = self._clock()
        for row in self._store.all(
            "SELECT * FROM actions WHERE kind='block_ip' AND status='active' AND expires>?", (now,)
        ):
            self._firewall.block(row["target"], max(1, int(row["expires"] - now)))

    def _incident(self, incident_id: int | None, **changes: Any) -> None:
        if incident_id is None:
            return
        columns = ", ".join(f"{k}=?" for k in changes)
        self._store.run(
            f"UPDATE incidents SET {columns}, updated=? WHERE id=?",
            (*changes.values(), self._clock(), incident_id),
        )
        self._publish("incidents")

    def propose(self, incident_id: int, kind: str, target: str, params: dict) -> int | None:
        """Create an action for an incident, following the configured mode."""
        now = self._clock()
        with self._store.tx():
            if self._store.scalar(
                "SELECT 1 FROM actions WHERE kind=? AND target=? AND "
                "(status IN ('proposed','approved','running') OR (status='active' AND expires>?))",
                (kind, target, now),
            ):
                # Keep a waiting proposal current, for example when the file changed again.
                self._store.run(
                    "UPDATE actions SET params=? WHERE kind=? AND target=? AND status='proposed'",
                    (json.dumps(params), kind, target),
                )
                # Already handled through another incident; show that on this one too.
                active = self._store.scalar(
                    "SELECT 1 FROM actions WHERE kind='block_ip' AND target=? AND status='active' "
                    "AND expires>?", (target, now),
                )
                if active and kind == "block_ip":
                    status = "dry_run" if self._firewall.dry_run else "blocked"
                    self._incident(incident_id, status=status)
                return None
            if self._store.scalar(
                "SELECT 1 FROM actions WHERE incident_id=? AND kind=? "
                "AND status IN ('rejected','reverted')",
                (incident_id, kind),
            ):
                return None  # a person already said no for this incident
            if kind == "block_ip" and (refusal := self._policy.refusal(target)):
                self._incident(incident_id, note=f"Not blocked: {refusal}")
                return None
            mode = self.modes()[kind]
            if mode == "observe":
                return None
            note = ""
            if mode == "auto" and (note := self._auto_limit(kind, target, now)):
                mode = "approve"
            status = "approved" if mode == "auto" else "proposed"
            action_id = self._store.insert(
                "INSERT INTO actions(incident_id,kind,target,params,status,created,decided_by) "
                "VALUES(?,?,?,?,?,?,?)",
                (incident_id, kind, target, json.dumps(params), status, now,
                 "policy" if mode == "auto" else None),
            )
            waiting = "responding" if mode == "auto" else "awaiting_approval"
            self._incident(incident_id, status=waiting, note=note)
            self._store.audit(
                "system", f"action.{status}", action=action_id, kind=kind, target=target
            )
        self._publish("actions")
        return action_id

    def _auto_limit(self, kind: str, target: str, now: float) -> str:
        """Circuit breakers. Returns why a person must decide, or an empty string."""
        if kind == "block_ip":
            limit = self._config.firewall.max_auto_blocks_per_hour
            count = self._store.scalar(
                "SELECT COUNT(*) FROM actions WHERE kind='block_ip' AND decided_by='policy' "
                "AND created>?", (now - 3600,),
            )
            if count >= limit:
                return f"Automatic block limit reached ({limit} per hour)"
        if kind == "heal_service" and (heal := self._services[target].heal):
            count = self._store.scalar(
                "SELECT COUNT(*) FROM actions WHERE kind='heal_service' AND target=? "
                "AND decided_by='policy' AND created>?",
                (target, now - heal.window_minutes * 60),
            )
            if count >= heal.max_attempts:
                return (
                    f"Automatic healing paused: {count} attempts in {heal.window_minutes} minutes"
                )
        return ""

    def _get(self, action_id: int) -> dict:
        row = self._store.one("SELECT * FROM actions WHERE id=?", (action_id,))
        if not row:
            raise KeyError(action_id)
        return row

    def decide(self, action_id: int, approve: bool, actor: str) -> None:
        with self._store.tx():
            row = self._get(action_id)
            status = "approved" if approve else "rejected"
            changed = self._store.run(
                "UPDATE actions SET status=?, decided_by=? WHERE id=? AND status='proposed'",
                (status, actor, action_id),
            )
            if not changed:
                raise ActionError(f"This action is already {row['status']}")
            self._incident(row["incident_id"], status="responding" if approve else "open")
            self._store.audit(
                actor, f"action.{status}", action=action_id, kind=row["kind"], target=row["target"]
            )
        self._publish("actions")

    def manual_block(self, ip: str, seconds: int, reason: str, actor: str) -> int:
        address = clean_ip(ip)
        if not address:
            raise ActionError("Enter a valid IPv4 or IPv6 address")
        if refusal := self._policy.refusal(address):
            raise ActionError(refusal)
        now = self._clock()
        with self._store.tx():
            if self._store.scalar(
                "SELECT 1 FROM actions WHERE kind='block_ip' AND target=? AND "
                "(status IN ('approved','running') OR (status='active' AND expires>?))",
                (address, now),
            ):
                raise ActionError(f"{address} is already blocked")
            action_id = self._store.insert(
                "INSERT INTO actions(kind,target,params,status,created,decided_by) "
                "VALUES('block_ip',?,?,'approved',?,?)",
                (address, json.dumps({"seconds": seconds, "reason": reason}), now, actor),
            )
            self._store.audit(
                actor, "action.approved", action=action_id, kind="block_ip",
                target=address, reason=reason,
            )
        self._publish("actions")
        return action_id

    def execute_pending(self, kinds: tuple[str, ...]) -> int:
        """Run every approved action of these kinds. Returns how many ran."""
        marks = ",".join("?" * len(kinds))
        rows = self._store.all(
            f"SELECT * FROM actions WHERE status='approved' AND kind IN ({marks}) "
            "ORDER BY id", kinds,
        )
        for row in rows:
            claimed = self._store.run(
                "UPDATE actions SET status='running' WHERE id=? AND status='approved'",
                (row["id"],),
            )
            if claimed:
                self._execute(row)
        return len(rows)

    def _execute(self, row: dict) -> None:
        params = json.loads(row["params"])
        try:
            detail, result, expires = getattr(self, f"_do_{row['kind']}")(row["target"], params)
        except Exception as exc:  # one bad action must not stop the executor
            log.exception("action %s (%s) failed", row["id"], row["kind"])
            self._finish(row, "failed", str(exc)[:500], incident_status="failed")
            if row["incident_id"]:
                incident = self._store.one(
                    "SELECT * FROM incidents WHERE id=?", (row["incident_id"],)
                )
                if incident:
                    self._notify("action.failed", incident)
            return
        status = "active" if row["kind"] == "block_ip" else "succeeded"
        outcome = SUCCESS_STATUS[row["kind"]]
        if row["kind"] == "block_ip" and self._firewall.dry_run:
            outcome = "dry_run"  # never claim that traffic was stopped when it was not
        if result.get("unverified"):
            outcome = "responding"  # the next successful scan closes the incident
        self._finish(
            row, status, detail, result=result, expires=expires,
            incident_status=outcome,
        )

    def _finish(
        self, row: dict, status: str, detail: str, *, result: dict | None = None,
        expires: float | None = None, incident_status: str | None = None,
    ) -> None:
        with self._store.tx():
            self._store.run(
                "UPDATE actions SET status=?, detail=?, result=?, expires=?, finished=?, dry_run=? "
                "WHERE id=?",
                (status, detail, json.dumps(result or {}), expires, self._clock(),
                 int(row["kind"] == "block_ip" and self._firewall.dry_run), row["id"]),
            )
            if incident_status:
                self._incident(row["incident_id"], status=incident_status, note=detail)
            self._store.audit(
                "system", f"action.{status}", action=row["id"], kind=row["kind"],
                target=row["target"], detail=detail,
            )
        self._publish("actions")

    # -- handlers: each returns (detail, result, expiry) ------------------------------

    def _do_block_ip(self, target: str, params: dict) -> tuple[str, dict, float | None]:
        seconds = int(params.get("seconds") or self._config.firewall.block_seconds)
        self._firewall.block(target, seconds)
        prefix = "Dry run: would block" if self._firewall.dry_run else "Blocked"
        return f"{prefix} {target} for {_duration(seconds)}", {}, self._clock() + seconds

    def _do_quarantine_file(self, target: str, params: dict) -> tuple[str, dict, float | None]:
        return "File moved to quarantine", self._integrity.quarantine(target, params["sha256"]), None

    def _do_restore_file(self, target: str, params: dict) -> tuple[str, dict, float | None]:
        return "Restored from the trusted copy", self._integrity.restore(target), None

    def _do_heal_service(self, target: str, params: dict) -> tuple[str, dict, float | None]:
        service = self._services[target]
        if service.heal is None:
            raise ActionError("no heal command is configured")
        code, output = run_command(service.heal.command, service.heal.timeout_seconds)
        if code:
            raise ActionError(f"Heal command failed ({code}): {output[-300:]}")
        deadline = time.monotonic() + service.heal.verify_seconds
        while True:  # the command succeeding is not proof; the health check has to pass
            result = check(service)
            if result.ok:
                return f"Service recovered ({result.detail})", {}, None
            if time.monotonic() >= deadline:
                raise ActionError(
                    f"Heal command ran, but the service is still failing ({result.detail})"
                )
            time.sleep(0.5)

    def _do_patch_dependency(self, target: str, params: dict) -> tuple[str, dict, float | None]:
        manifest = Path(params["manifest"])
        detail = self._scanner.patch(manifest, params["package"], params["from"], params["to"])
        try:
            remaining = self._scanner.scan(manifest, self._clock())
        except Exception as exc:
            detail += f". Not yet verified: rescan failed ({type(exc).__name__})"
            return detail, {"unverified": True}, None
        left = [v for v in remaining if v.package.name == params["package"]]
        if left:
            raise ActionError(f"{detail}, but {len(left)} known vulnerabilities remain")
        return f"{detail}. Rescan found no known vulnerabilities in it", {}, None

    # -- reversal and expiry -----------------------------------------------------------

    def revert(self, action_id: int, actor: str) -> None:
        row = self._get(action_id)
        if row["kind"] == "block_ip" and row["status"] == "active":
            self._firewall.unblock(row["target"])
        elif row["kind"] in ("quarantine_file", "restore_file") and row["status"] == "succeeded":
            self._integrity.undo(row["target"], json.loads(row["result"]))
        else:
            raise ActionError("This action cannot be undone")
        with self._store.tx():
            self._store.run("UPDATE actions SET status='reverted' WHERE id=?", (action_id,))
            self._incident(row["incident_id"], status="open", note=f"Response undone by {actor}")
            self._store.audit(
                actor, "action.reverted", action=action_id, kind=row["kind"], target=row["target"]
            )
        self._publish("actions")

    def cancel_proposals(self, kind: str, target: str, reason: str) -> None:
        if self._store.run(
            "UPDATE actions SET status='expired', detail=? "
            "WHERE status='proposed' AND kind=? AND target=?", (reason, kind, target),
        ):
            self._publish("actions")

    def expire(self) -> None:
        now = self._clock()
        for row in self._store.all(
            "SELECT * FROM actions WHERE status='active' AND expires<=?", (now,)
        ):
            self._firewall.unblock(row["target"])
            self._store.run("UPDATE actions SET status='expired' WHERE id=?", (row["id"],))
            self._store.audit("system", "action.expired", action=row["id"], target=row["target"])
            self._publish("actions")
        cutoff = now - self._config.response.proposal_ttl_hours * 3600
        for row in self._store.all(
            "SELECT * FROM actions WHERE status='proposed' AND created<?", (cutoff,)
        ):
            self._store.run(
                "UPDATE actions SET status='expired', detail='No decision in time' "
                "WHERE id=? AND status='proposed'", (row["id"],),
            )
            self._incident(row["incident_id"], status="open", note="Proposal expired undecided")
            self._publish("actions")


def _duration(seconds: int) -> str:
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size and seconds % size == 0:
            count = seconds // size
            return f"{count} {unit}{'s' if count != 1 else ''}"
    return f"{seconds} seconds"
