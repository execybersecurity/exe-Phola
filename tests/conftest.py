from __future__ import annotations

import pytest

from aegis.config import Config
from aegis.engine import Engine
from aegis.responder import FAST, SLOW
from aegis.store import Store


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


class Harness:
    """An engine whose workers are stepped by hand, with a controllable clock."""

    def __init__(self, tmp_path, clock, **config):
        self.clock = clock
        self.config = Config.model_validate({"data_dir": str(tmp_path / "data"), **config})
        self.config.data_dir.mkdir(exist_ok=True)
        self.transport = config.pop("_transport", None)
        self.store = Store(self.config.data_dir / "aegis.db")
        self.engine = Engine(self.config, self.store, clock=clock)
        self.responder = self.engine.responder

    def run(self):
        self.responder.execute_pending(FAST)
        self.responder.execute_pending(SLOW)

    def incidents(self):
        return self.store.all("SELECT * FROM incidents ORDER BY id")

    def actions(self):
        return self.store.all("SELECT * FROM actions ORDER BY id")


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def make(tmp_path, clock):
    made = []

    def factory(**config):
        harness = Harness(tmp_path, clock, **config)
        made.append(harness)
        return harness

    yield factory
    for harness in made:
        harness.store.close()


def access(ip, target, status=200, method="GET", agent="Mozilla/5.0"):
    return f'{ip} - - [25/Dec/2026:10:00:00 +0000] "{method} {target} HTTP/1.1" {status} 10 "-" "{agent}"'


SQLI = "/p?id=1%27%20UNION%20SELECT%20password%20FROM%20users"
