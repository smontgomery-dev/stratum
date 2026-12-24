"""The LAN address a connector reports: Stratum aims agents and switch setup at it."""

import socket
from types import SimpleNamespace

import pytest

import connector


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv("CONNECTOR_LAN_ADDRESS", raising=False)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setitem(connector.LAN, "for", None)


def routes(monkeypatch, answers):
    """Stand in for the routing table: target network -> source address."""
    asked = []

    class Probe:
        def __init__(self, *_):
            self.source = None

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def connect(self, where):
            asked.append(where[0])
            if where[0] not in answers:
                raise OSError("unreachable")
            self.source = answers[where[0]]

        def getsockname(self):
            return (self.source, 40000)

    monkeypatch.setattr(socket, "socket", Probe)
    return asked


def test_direct_link_reports_its_socket_address(monkeypatch):
    asked = routes(monkeypatch, {})
    ws = SimpleNamespace(local_address=("192.0.2.10", 50000))
    assert connector.lan_address(ws) == "192.0.2.10"
    assert not asked


def test_tunnel_channel_reports_the_address_under_it(monkeypatch):
    """Through the tunnel the WebSocket sits under the signed channel: a Linux
    service behind Cloudflare reported no address at all."""
    asked = routes(monkeypatch, {})
    link = SimpleNamespace(local_address=("192.0.2.10", 50000))
    assert connector.lan_address(SimpleNamespace(link=link)) == "192.0.2.10"
    assert not asked


def test_hub_over_ipv6_reports_the_address_towards_the_site(monkeypatch):
    asked = routes(monkeypatch, {"192.0.2.1": "192.0.2.10"})
    link = SimpleNamespace(local_address=("2001:db8::10", 50000, 0, 0))
    assert connector.lan_address(SimpleNamespace(link=link)) == "192.0.2.10"
    assert asked == ["192.0.2.1"]
    # Asked once, not with every exchange.
    assert connector.lan_address(SimpleNamespace(link=link)) == "192.0.2.10"
    assert asked == ["192.0.2.1"]


def test_address_outside_the_site_gives_way_to_one_inside(monkeypatch):
    """Two network cards: the hub is reached from one, the site from the other."""
    monkeypatch.setenv("MANAGEMENT_CIDRS", "198.51.100.0/24, 192.0.2.0/24")
    routes(monkeypatch, {"198.51.100.1": "203.0.113.5", "192.0.2.1": "192.0.2.10"})
    ws = SimpleNamespace(local_address=("203.0.113.5", 50000))
    assert connector.lan_address(ws) == "192.0.2.10"


def test_nothing_better_keeps_the_socket_address(monkeypatch):
    routes(monkeypatch, {})
    ws = SimpleNamespace(local_address=("203.0.113.5", 50000))
    assert connector.lan_address(ws) == "203.0.113.5"
    assert connector.lan_address(SimpleNamespace()) is None


def test_address_set_by_hand_wins(monkeypatch):
    asked = routes(monkeypatch, {"192.0.2.1": "192.0.2.10"})
    monkeypatch.setenv("CONNECTOR_LAN_ADDRESS", "192.0.2.77")
    ws = SimpleNamespace(local_address=("192.0.2.10", 50000))
    assert connector.lan_address(ws) == "192.0.2.77"
    assert not asked
