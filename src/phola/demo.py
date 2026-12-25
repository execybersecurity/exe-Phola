"""A self-contained demonstration.

Nothing in the pipeline is faked: this module writes log lines, damages files and kills a
real (throwaway) web service inside a temporary directory, and the normal engine reacts.
Attack addresses come from the ranges reserved for documentation (RFC 5737), and the
firewall stays in dry-run mode.
"""

from __future__ import annotations

import os
import random
import signal
import socket
import sys
import threading
import time
from pathlib import Path

from phola.config import Config

PAGES = ["/", "/products", "/pricing", "/about", "/blog/launch", "/api/items?page=2", "/contact"]
AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/143.0 Safari/537.36"


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def prepare(root: Path, port: int) -> Config:
    site = root / "site"
    site.mkdir()
    (site / "index.html").write_text("<h1>Example shop</h1>\n")
    (site / "checkout.html").write_text("<h1>Checkout</h1>\n")
    for name in ("access.log", "auth.log"):
        (root / name).touch()
    service_port = _free_port()
    start = [sys.executable, "-m", "phola.demo", str(service_port), str(root / "service.pid")]
    return Config.model_validate(
        {
            "data_dir": str(root / "data"),
            "demo": True,
            "server": {"port": port},
            "sources": [
                {"name": "shop-web", "path": str(root / "access.log"), "format": "access"},
                {"name": "bastion-ssh", "path": str(root / "auth.log"), "format": "sshd"},
            ],
            "response": {
                "default_mode": "auto",
                "modes": {"restore_file": "approve", "quarantine_file": "approve"},
            },
            "anomaly": {"bucket_seconds": 5, "warmup_buckets": 12, "minimum_requests": 40},
            "services": [
                {
                    "name": "Shop web service", "type": "http",
                    "url": f"http://127.0.0.1:{service_port}/", "interval_seconds": 2,
                    "timeout_seconds": 2, "failures": 2,
                    "heal": {"command": start, "timeout_seconds": 10, "verify_seconds": 10,
                             "max_attempts": 20},
                },
                {
                    "name": "Phola API", "type": "http",
                    "url": f"http://127.0.0.1:{port}/healthz", "interval_seconds": 5,
                },
            ],
            "integrity": {"paths": [str(site)], "interval_seconds": 3},
        }
    )


class Scenario:
    def __init__(self, root: Path) -> None:
        self._root = root
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="demo", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(3)
        self._kill_service()

    def _access(self, ip: str, target: str, status: int = 200, method: str = "GET",
                agent: str = AGENT) -> None:
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())
        with open(self._root / "access.log", "a") as log:
            log.write(
                f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} 512 "-" "{agent}"\n'
            )

    def _ssh(self, message: str) -> None:
        stamp = time.strftime("%b %d %H:%M:%S")
        with open(self._root / "auth.log", "a") as log:
            log.write(f"{stamp} bastion sshd[{random.randint(1000, 9999)}]: {message}\n")

    def _kill_service(self) -> None:
        try:
            os.kill(int((self._root / "service.pid").read_text()), signal.SIGKILL)
        except (OSError, ValueError):
            pass

    def _attack(self, step: int) -> None:
        ip = f"203.0.113.{random.randint(2, 250)}"
        match step % 7:
            case 0:
                self._access(ip, "/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--")
            case 1:
                for _ in range(6):
                    self._ssh(f"Failed password for invalid user admin from {ip} port 4242 ssh2")
            case 2:
                self._kill_service()
            case 3:
                (self._root / "site/index.html").write_text("<h1>Defaced</h1>\n")
            case 4:
                for _ in range(12):
                    self._access(ip, "/login", 401, "POST")
            case 5:
                shell = "<?php sys" + "tem($_" + "GET['c']); ?>\n"
                (self._root / "site/upload.php").write_text(shell)
            case 6:
                for _ in range(400):
                    self._access(ip, "/")

    def _run(self) -> None:
        started, step, due = time.monotonic(), 0, 12.0
        while not self._stop.wait(0.5):
            for _ in range(random.randint(1, 4)):
                visitor = f"198.51.100.{random.randint(1, 254)}"
                self._access(visitor, random.choice(PAGES))
            if time.monotonic() - started >= due:
                self._attack(step)
                step += 1
                due += random.uniform(8, 14)


def _service(port: int, pidfile: Path) -> None:
    """The throwaway web service that the demo kills and Phola restarts."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args: object) -> None:
            pass

    if os.fork():  # let the parent, which is the heal command, exit at once
        os._exit(0)
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    pidfile.write_text(str(os.getpid()))
    server.serve_forever()


if __name__ == "__main__":
    _service(int(sys.argv[1]), Path(sys.argv[2]))
