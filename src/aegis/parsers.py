"""Turn raw log lines into events.

Log content is attacker-controlled. Patterns are anchored so text a client puts in a
username or header cannot be mistaken for the address the daemon recorded, and every
address is validated before it can reach the firewall.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

MAX_LINE = 8192


@dataclass(slots=True)
class Event:
    source: str
    kind: str  # "web", "auth" or "json"
    raw: str
    ip: str | None = None
    fields: dict[str, str] = field(default_factory=dict)


_ACCESS = re.compile(
    r"^(?P<ip>\S+) \S+ (?P<user>.{0,256}?) \[(?P<time>[^\]]+)\] "
    r'"(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)
_SSHD = re.compile(r"sshd(?:-session)?\[\d+\]: (?P<message>.*)$")
_SSH_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*)"
    r" from (?P<ip>\S+) port \d+(?: ssh2)?$"
)
_SSH_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$"
)


def clean_ip(value: str | None) -> str | None:
    """Return the canonical address, unwrapping IPv4-mapped IPv6, or None."""
    if not value:
        return None
    try:
        address = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        if address.scope_id:
            return None
    return str(address)


def decode_target(target: str) -> str:
    """Undo up to three layers of URL encoding, so double encoding cannot hide a payload."""
    for _ in range(3):
        decoded = unquote_plus(target)
        if decoded == target:
            break
        target = decoded
    return target


def parse_access(line: str, source: str) -> Event | None:
    match = _ACCESS.match(line)
    if not match or not (ip := clean_ip(match["ip"])):
        return None
    parts = match["request"].split(" ")
    method, target = (parts[0], " ".join(parts[1:-1])) if len(parts) >= 3 else ("", match["request"])
    return Event(
        source, "web", line, ip,
        {
            "method": method,
            "path": decode_target(target.split("?", 1)[0]),
            "target": decode_target(target),
            "status": match["status"],
            "agent": match["agent"] or "",
            "referer": decode_target(match["referer"] or ""),
        },
    )


def parse_sshd(line: str, source: str) -> Event | None:
    outer = _SSHD.search(line)
    if not outer:
        return None
    message = outer["message"]
    for pattern, outcome in ((_SSH_FAILED, "failure"), (_SSH_ACCEPTED, "success")):
        match = pattern.match(message)
        if match and (ip := clean_ip(match["ip"])):
            return Event(
                source, "auth", line, ip,
                {"outcome": outcome, "user": match["user"], "method": match["method"]},
            )
    return None


def parse_json(line: str, source: str) -> Event | None:
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    ip = clean_ip(str(data.get("ip") or data.get("remote_addr") or ""))
    fields = {
        str(k): str(v) for k, v in data.items() if isinstance(v, (str, int, float, bool))
    }
    return Event(source, "json", line, ip, fields)


PARSERS = {"access": parse_access, "sshd": parse_sshd, "json": parse_json}


def parse_line(fmt: str, line: str, source: str) -> Event | None:
    return PARSERS[fmt](line[:MAX_LINE].rstrip("\r\n"), source)
