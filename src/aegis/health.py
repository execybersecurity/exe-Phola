"""Service health checks and heal commands."""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass

import httpx

from aegis.config import ServiceMonitor


@dataclass(slots=True)
class CheckResult:
    ok: bool
    latency_ms: float
    detail: str


def run_command(argv: list[str], timeout: float) -> tuple[int, str]:
    """Run without a shell. Output goes to a file, so a daemon the command starts
    cannot keep us waiting on an inherited pipe."""
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            code = process.wait(timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            return 124, f"timed out after {timeout:g}s"
        output.seek(0)
        return code, output.read(4000).decode("utf-8", "replace").strip()


def check(service: ServiceMonitor) -> CheckResult:
    started = time.perf_counter()
    try:
        if service.type == "http":
            response = httpx.get(service.url or "", timeout=service.timeout_seconds)
            ok = response.status_code == service.expect_status
            detail = f"HTTP {response.status_code}"
        elif service.type == "tcp":
            address = (service.host or "", service.port or 0)
            with socket.create_connection(address, service.timeout_seconds):
                ok, detail = True, "Port open"
        else:
            code, _ = run_command(service.command or [], service.timeout_seconds)
            ok, detail = code == 0, f"Exit code {code}"
    except (OSError, httpx.HTTPError, httpx.InvalidURL) as exc:
        ok, detail = False, type(exc).__name__
    return CheckResult(ok, round((time.perf_counter() - started) * 1000, 1), detail)
