"""Webhook notifications, delivered in the background with retries."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import queue
import threading
import time

import httpx

from phola.config import SEVERITIES, WebhookConfig

log = logging.getLogger("phola.notify")


class Notifier:
    def __init__(
        self, webhooks: list[WebhookConfig], transport: httpx.BaseTransport | None = None
    ) -> None:
        self._targets = []
        for hook in webhooks:
            url = os.environ.get(hook.url_env)
            if not url:
                raise ValueError(f"webhook: environment variable {hook.url_env} is not set")
            secret = os.environ.get(hook.secret_env) if hook.secret_env else None
            if hook.secret_env and not secret:
                raise ValueError(f"webhook: environment variable {hook.secret_env} is not set")
            self._targets.append((hook, url, secret))
        self._transport = transport
        self._queue: queue.Queue = queue.Queue(maxsize=1000)
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._targets:
            self._thread = threading.Thread(target=self._work, name="notify", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        if self._thread:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            self._thread.join(5)

    def send(self, event: str, incident: dict) -> None:
        for target in self._targets:
            minimum = SEVERITIES.index(target[0].min_severity)
            if SEVERITIES.index(incident["severity"]) >= minimum:
                try:
                    self._queue.put_nowait((target, event, incident))
                except queue.Full:
                    log.warning("notification queue is full; dropped %s", event)

    def _work(self) -> None:
        while (item := self._queue.get()) is not None:
            self.deliver(*item)

    def deliver(self, target: tuple, event: str, incident: dict, wait: float = 2) -> bool:
        hook, url, secret = target
        keys = ("id", "title", "severity", "status", "source", "ip", "target", "count", "note")
        summary = {k: incident.get(k) for k in keys}
        if hook.format == "slack":
            subject = incident.get("ip") or incident.get("target") or incident["source"]
            text = f"[{incident['severity'].upper()}] {incident['title']}: {subject} ({incident['status']})"
            for raw, safe in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;")):
                text = text.replace(raw, safe)
            payload: dict = {"text": text}
        else:
            payload = {"event": event, "sent_at": time.time(), "incident": summary}
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if secret:
            digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            headers["X-Phola-Signature"] = f"sha256={digest}"
        for attempt in range(3):
            try:
                with httpx.Client(timeout=10, transport=self._transport) as client:
                    client.post(url, content=body, headers=headers).raise_for_status()
                return True
            except (httpx.HTTPError, httpx.InvalidURL) as exc:
                # Never log the URL: Slack-style webhook URLs are themselves secrets.
                log.warning("webhook attempt %d failed: %s", attempt + 1, type(exc).__name__)
                time.sleep(wait * 2**attempt)
        return False
