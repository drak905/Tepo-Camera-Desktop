"""Tier 1: macOS interface listing for TDP discovery (fake getifaddrs table) and the real call."""
from __future__ import annotations

import ipaddress
import sys

import pytest

from tapo_desktop.core.discovery import tdp

pytestmark = pytest.mark.unit

IFF_UP, IFF_LOOPBACK = 0x1, 0x8
TABLE = [
    ("lo0", IFF_UP | IFF_LOOPBACK, "127.0.0.1", "255.0.0.0"),
    ("en0", IFF_UP, "192.168.1.10", "255.255.255.0"),
    ("en1", 0, "10.9.9.9", "255.0.0.0"),            # down
    ("utun0", IFF_UP, None, None),                  # no IPv4 address (IPv6 only)
    ("bridge0", IFF_UP, "10.0.4.7", "255.255.252.0"),
]


def test_filters_down_loopback_and_non_ipv4():
    assert tdp._darwin_ipv4_interfaces(TABLE) == [("192.168.1.10", "255.255.255.0"), ("10.0.4.7", "255.255.252.0")]


def test_default_targets_use_directed_broadcasts_on_macos(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(tdp, "_darwin_ipv4_interfaces", lambda table=None: [("192.168.1.10", "255.255.255.0"),
                                                                           ("10.0.4.7", "255.255.252.0")])
    hosts = {h for h, _ in tdp.default_targets()}
    assert hosts == {"255.255.255.255", "192.168.1.255", "10.0.7.255"}


@pytest.mark.skipif(sys.platform != "darwin", reason="getifaddrs through libc")
def test_real_getifaddrs_returns_valid_pairs():
    pairs = tdp._darwin_ipv4_interfaces()
    assert pairs, "a Mac has at least one non-loopback IPv4 interface when online"
    for addr, mask in pairs:
        ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
        assert not addr.startswith("127.")
