"""Runs against the real kernel firewall. Needs root: PHOLA_TEST_NFTABLES=1 pytest"""

import os
import subprocess

import pytest

from phola.firewall import NftablesFirewall

pytestmark = pytest.mark.skipif(
    not os.environ.get("PHOLA_TEST_NFTABLES"), reason="changes the host firewall; opt in"
)


def ruleset():
    return subprocess.run(
        ["nft", "list", "table", "inet", "phola"], capture_output=True, text=True, check=True
    ).stdout


def test_block_refresh_unblock():
    firewall = NftablesFirewall()
    try:
        firewall.setup()
        firewall.setup()  # idempotent
        firewall.block("203.0.113.9", 3600)
        firewall.block("203.0.113.9", 120)  # refreshes the timeout
        firewall.block("2001:db8::1", 60)
        text = ruleset()
        assert "203.0.113.9 timeout 2m" in text and "2001:db8::1 timeout 1m" in text
        assert text.count("ip saddr @blocked4 counter") == 2
        firewall.setup()
        assert "203.0.113.9" in ruleset()  # a restart keeps existing blocks
        firewall.unblock("203.0.113.9")
        firewall.unblock("203.0.113.9")  # safe when already gone
        assert "203.0.113.9" not in ruleset()
        with pytest.raises(ValueError):
            firewall.block("1.1.1.1 } ; flush ruleset", 60)
    finally:
        subprocess.run(["nft", "delete", "table", "inet", "phola"], check=False)
