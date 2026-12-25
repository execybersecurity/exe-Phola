"""Firewall backends. Addresses are validated here again, right before use."""

from __future__ import annotations

import ipaddress
import subprocess
from typing import Protocol

from aegis.config import FirewallConfig


class FirewallError(RuntimeError):
    pass


class Firewall(Protocol):
    dry_run: bool

    def setup(self) -> None: ...
    def block(self, ip: str, seconds: int) -> None: ...
    def unblock(self, ip: str) -> None: ...


class DryRunFirewall:
    """Records decisions without touching the network."""

    dry_run = True

    def __init__(self) -> None:
        self.blocked: dict[str, int] = {}

    def setup(self) -> None:
        pass

    def block(self, ip: str, seconds: int) -> None:
        self.blocked[str(ipaddress.ip_address(ip))] = seconds

    def unblock(self, ip: str) -> None:
        self.blocked.pop(str(ipaddress.ip_address(ip)), None)


SETUP = """
add table inet aegis
add set inet aegis blocked4 { type ipv4_addr; flags timeout; }
add set inet aegis blocked6 { type ipv6_addr; flags timeout; }
add chain inet aegis input { type filter hook input priority -10; policy accept; }
add chain inet aegis forward { type filter hook forward priority -10; policy accept; }
flush chain inet aegis input
flush chain inet aegis forward
add rule inet aegis input ip saddr @blocked4 counter drop
add rule inet aegis input ip6 saddr @blocked6 counter drop
add rule inet aegis forward ip saddr @blocked4 counter drop
add rule inet aegis forward ip6 saddr @blocked6 counter drop
"""


class NftablesFirewall:
    """Uses its own `inet aegis` table and never edits any other rule.

    The forward hook covers containers published with Docker, whose traffic skips input.
    """

    dry_run = False

    def _nft(self, script: str) -> None:
        try:
            done = subprocess.run(
                ["nft", "-f", "-"], input=script, text=True, capture_output=True, timeout=10
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FirewallError(f"could not run nft: {exc}") from exc
        if done.returncode:
            raise FirewallError(done.stderr.strip()[:300] or "nft failed")

    @staticmethod
    def _element(ip: str) -> tuple[str, str]:
        address = ipaddress.ip_address(ip)
        return f"blocked{address.version}", str(address)

    def setup(self) -> None:
        self._nft(SETUP)

    def block(self, ip: str, seconds: int) -> None:
        name, address = self._element(ip)
        # add + delete + add refreshes the timeout atomically, whether or not it exists.
        self._nft(
            f"add element inet aegis {name} {{ {address} }}\n"
            f"delete element inet aegis {name} {{ {address} }}\n"
            f"add element inet aegis {name} {{ {address} timeout {int(seconds)}s }}\n"
        )

    def unblock(self, ip: str) -> None:
        name, address = self._element(ip)
        self._nft(
            f"add element inet aegis {name} {{ {address} }}\n"
            f"delete element inet aegis {name} {{ {address} }}\n"
        )


def make_firewall(config: FirewallConfig) -> Firewall:
    return NftablesFirewall() if config.backend == "nftables" else DryRunFirewall()


class BlockPolicy:
    """Addresses that must never be blocked, whoever asks."""

    def __init__(self, never_block: list[str]) -> None:
        self._networks = [ipaddress.ip_network(n) for n in never_block]

    def refusal(self, ip: str) -> str | None:
        address = ipaddress.ip_address(ip)
        if address.is_loopback or address.is_unspecified or address.is_multicast or (
            address.is_link_local
        ):
            return f"{ip} is a reserved address"
        for network in self._networks:
            if address.version == network.version and address in network:
                return f"{ip} is protected by never_block ({network})"
        return None
