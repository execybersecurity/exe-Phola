"""Request-rate anomaly detection with an exponentially weighted baseline."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass

from aegis.config import AnomalyConfig

ALPHA = 0.05
MAX_CLIENTS = 20_000


@dataclass(slots=True)
class Bucket:
    ts: int
    requests: int = 0
    errors: int = 0
    flagged: int = 0


@dataclass(slots=True)
class Anomaly:
    requests: int
    expected: float
    sigma: float
    top_ip: str | None
    top_share: float


class TrafficMonitor:
    def __init__(self, config: AnomalyConfig) -> None:
        self._config = config
        self._mean = 0.0
        self._var = 0.0
        self._seen = 0
        self._bucket: Bucket | None = None
        self._clients: Counter[str] = Counter()

    def _start(self, now: float) -> int:
        size = self._config.bucket_seconds
        return int(now // size * size)

    def record(self, ip: str | None, status: str, flagged: bool, now: float) -> None:
        bucket = self._bucket
        if bucket is None:
            bucket = self._bucket = Bucket(self._start(now))
        bucket.requests += 1
        bucket.errors += status.startswith("5")
        bucket.flagged += flagged
        if ip and (ip in self._clients or len(self._clients) < MAX_CLIENTS):
            self._clients[ip] += 1

    def roll(self, now: float) -> tuple[Bucket, Anomaly | None] | None:
        """Close the current bucket if its time has passed, and judge it."""
        start = self._start(now)
        if self._bucket is None:
            self._bucket = Bucket(start)
            return None
        if start <= self._bucket.ts:
            return None
        done, clients = self._bucket, self._clients
        self._bucket, self._clients = Bucket(start), Counter()
        return done, self._judge(done, clients)

    def _judge(self, bucket: Bucket, clients: Counter[str]) -> Anomaly | None:
        value = float(bucket.requests)
        # Counts are at least Poisson-noisy; the floor stops quiet sites alerting on tiny moves.
        sigma = max(math.sqrt(self._var), math.sqrt(self._mean), 1.0)
        score = (value - self._mean) / sigma
        config = self._config
        anomaly = None
        if (
            config.enabled
            and self._seen >= config.warmup_buckets
            and value >= config.minimum_requests
            and score >= config.threshold_sigma
        ):
            top_ip, top = clients.most_common(1)[0] if clients else (None, 0)
            anomaly = Anomaly(bucket.requests, self._mean, score, top_ip, top / value)
            # Clip, so an attack moves the baseline slowly instead of becoming normal.
            value = self._mean + config.threshold_sigma * sigma
        if self._seen == 0:
            self._mean = value
        else:
            alpha = max(ALPHA, 1 / (self._seen + 1))
            delta = value - self._mean
            self._mean += alpha * delta
            self._var = (1 - alpha) * (self._var + alpha * delta * delta)
        self._seen += 1
        return anomaly
