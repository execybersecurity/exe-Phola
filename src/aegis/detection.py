"""Rule engine: pattern matching, sliding-window thresholds and rule correlation."""

from __future__ import annotations

import re
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field, field_validator

from aegis.config import Severity, Strict
from aegis.parsers import Event

MAX_TRACKED = 50_000


class Rule(Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    title: str
    severity: Severity
    kind: Literal["web", "auth", "json"]
    match: dict[str, str] = Field(min_length=1)
    threshold: int = Field(1, ge=1, le=10_000)
    window: float = Field(60, gt=0)
    distinct: str | None = None
    after: str | None = None
    within: float = Field(3600, gt=0)
    respond: Literal["block_ip"] | None = None
    mitre: str | None = None

    @field_validator("match")
    @classmethod
    def _compiles(cls, value: dict[str, str]) -> dict[str, str]:
        for name, pattern in value.items():
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"invalid pattern for {name!r}: {exc}") from exc
        return value


@dataclass(slots=True)
class Detection:
    rule: str
    title: str
    severity: str
    source: str
    ip: str | None = None
    target: str | None = None
    count: int = 1
    respond: str | None = None
    params: dict = field(default_factory=dict)
    mitre: str | None = None
    evidence: list[str] = field(default_factory=list)


def load_rules(extra: list[Path] = [], disabled: list[str] = []) -> list[Rule]:  # noqa: B006
    """Load built-in rules, then files. A later rule replaces an earlier one with its id."""
    documents = [resources.files("aegis").joinpath("rules/default.yaml").read_text("utf-8")]
    documents += [p.read_text("utf-8") for p in extra]
    rules: dict[str, Rule] = {}
    for text in documents:
        for raw in yaml.safe_load(text) or []:
            rule = Rule.model_validate(raw)
            rules[rule.id] = rule
    unknown = set(disabled) - rules.keys()
    if unknown:
        raise ValueError(f"disabled_rules names unknown rules: {sorted(unknown)}")
    for rule in rules.values():
        if rule.after and rule.after not in rules:
            raise ValueError(f"rule {rule.id!r}: unknown rule in 'after': {rule.after!r}")
    return [r for r in rules.values() if r.id not in disabled]


class RuleEngine:
    def __init__(self, rules: list[Rule]) -> None:
        self._rules = [
            (r, [(name, re.compile(p)) for name, p in r.match.items()]) for r in rules
        ]
        # Bounded, so an attacker spraying source addresses cannot exhaust memory.
        self._hits: OrderedDict[tuple[str, str], deque[tuple[float, str, str]]] = OrderedDict()
        self._fired: OrderedDict[tuple[str, str], float] = OrderedDict()

    @staticmethod
    def _remember(table: OrderedDict, key: tuple[str, str], value: object) -> None:
        table[key] = value
        table.move_to_end(key)
        if len(table) > MAX_TRACKED:
            table.popitem(last=False)

    def process(self, event: Event, now: float) -> list[Detection]:
        found = []
        for rule, patterns in self._rules:
            if rule.kind != event.kind:
                continue
            if not all(p.search(event.fields.get(name, "")) for name, p in patterns):
                continue
            actor = event.ip or event.source
            if rule.after:
                fired = self._fired.get((rule.after, actor))
                if fired is None or now - fired > rule.within:
                    continue
            key = (rule.id, actor)
            hits = self._hits.get(key) or deque(maxlen=rule.threshold * 4)
            value = event.fields.get(rule.distinct, "") if rule.distinct else ""
            hits.append((now, value, event.raw))
            while hits[0][0] < now - rule.window:
                hits.popleft()
            self._remember(self._hits, key, hits)
            count = len({h[1] for h in hits}) if rule.distinct else len(hits)
            if count < rule.threshold:
                continue
            evidence = [h[2][:500] for h in list(hits)[-5:]]
            hits.clear()
            self._remember(self._fired, key, now)
            found.append(
                Detection(
                    rule.id, rule.title, rule.severity, event.source, event.ip,
                    count=count, respond=rule.respond if event.ip else None,
                    mitre=rule.mitre, evidence=evidence,
                )
            )
        return found
