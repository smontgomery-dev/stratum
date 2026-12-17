"""Normalize IOS XE wireless operational tables, one controller at a time.

The shapes follow the published Cisco-IOS-XE-wireless-*-oper models. 17.12.1 is the
reference. 17.3 and 17.6 lack dot11-state on client rows, so the client's common
state (co-state, present in every 17.x release) decides association there.
"""

import hashlib
import ipaddress
import re
import time
from datetime import datetime

# Client co-state values that follow a completed 802.11 association.
ASSOCIATED = {
    "client-status-associated",
    "client-status-authenticating",
    "client-status-authenticated",
    "client-status-mobility-discovery",
    "client-status-mobility-complete",
    "client-status-ip-learning",
    "client-status-ip-learn-complete",
    "client-status-webauth-required",
    "client-status-static-ip-anchor-discovery",
    "client-status-run",
}
NOT_ASSOCIATED = {
    "client-status-idle",
    "client-status-associating",
    "client-status-delete-in-progress",
    "client-status-deleted",
}

BANDS = {
    "dot11-2-dot-4-ghz-band": "2.4 GHz",
    "dot11-5-ghz-band": "5 GHz",
    "dot11-6-ghz-band": "6 GHz",
}


def mac(value):
    if isinstance(value, str) and re.fullmatch(
        r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value
    ):
        return value.lower()
    return None


def ap_id(value):
    address = mac(value)
    return hashlib.sha256(address.encode()).hexdigest()[:24] if address else None


def number(value, low, high):
    return value if type(value) is int and low <= value <= high else None


def counter(value):
    """A uint64 counter, sent as a decimal string in RESTCONF JSON. Missing is not zero."""
    if isinstance(value, str) and value.isdigit() and len(value) <= 18:
        return int(value)
    return value if type(value) is int and 0 <= value < 10**18 else None


def ssid(value):
    # Spaces are significant in SSIDs.
    return value if isinstance(value, str) and 0 < len(value) <= 32 else None


def child(row, name):
    value = row.get(name)
    return value if isinstance(value, dict) else {}


def label(value):
    if isinstance(value, str) and value.isprintable() and len(value) <= 255:
        return value.strip() or None
    return None


def address(binding, version):
    if not isinstance(binding, dict):
        return None
    value = child(binding, "ip-key").get("ip-addr")
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if ip.version != version or ip.is_unspecified or ip.is_multicast:
        return None
    return str(ip)


class Reports:
    """Never join by AP name or slot alone. Missing lists remain distinct from empty ones."""

    def __init__(self, points):
        self.radios: dict = {}
        self.clients: dict = {}
        # Associated stations across the controller, or None until the table is read.
        self.associated: int | None = None
        self.reports: dict = {
            p["id"]: {"clients": None, "radios": None, "ssids": None}
            for p in points or []
            if p.get("id") and p["joined"] is True
        }

    def radio(self, row):
        key = ap_id(row.get("wtp-mac"))
        slot = number(row.get("radio-slot-id"), 0, 254)
        if key not in self.reports or slot is None:
            return None
        if (key, slot) not in self.radios:
            item = {"slot": slot, "band": None, "channel": None, "utilization": None}
            self.radios[key, slot] = item
            report = self.reports[key]
            if report["radios"] is None:
                report["radios"] = []
            report["radios"].append(item)
        return self.radios[key, slot]

    def radio_data(self, rows):
        for row in rows:
            radio = self.radio(row)
            if radio is None:
                continue
            band = row.get("current-active-band")
            if isinstance(band, str):
                radio["band"] = BANDS.get(band.split(":")[-1])
            config = child(child(row, "phy-ht-cfg"), "cfg-data")
            radio["channel"] = number(config.get("curr-freq"), 1, 233)
            vaps = row.get("vap-oper-config")
            if isinstance(vaps, list):
                report = self.reports[ap_id(row["wtp-mac"])]
                names = set(report["ssids"] or [])
                for vap in vaps:
                    name = ssid(vap.get("ssid")) if isinstance(vap, dict) else None
                    if name:
                        names.add(name)
                report["ssids"] = sorted(names)

    def measurements(self, rows):
        for row in rows:
            radio = self.radio(row)
            if radio is not None:
                radio["utilization"] = number(
                    child(row, "load").get("cca-util-percentage"), 0, 100
                )

    @staticmethod
    def states(rows):
        """client-oper common-oper-data: station MAC to co-state, for 17.3 to 17.6."""
        found = {}
        for row in rows:
            address = mac(row.get("client-mac"))
            state = row.get("co-state")
            if address and isinstance(state, str):
                found[address] = state
        return found

    def associations(self, rows, states=None):
        # One row per station. Do not count idle, associating or deleted clients.
        groups: dict = {key: [] for key in self.reports}
        total = 0
        for row in rows:
            state = row.get("dot11-state")
            if "dot11-state" not in row and states is not None:
                co = states.get(mac(row.get("ms-mac-address")))
                state = (
                    "associated"
                    if co in ASSOCIATED
                    else "idle"
                    if co in NOT_ASSOCIATED
                    else None
                )
            if state not in (
                "idle",
                "associating",
                "associated",
                "deleting",
                "deleted",
            ):
                return
            if state != "associated":
                continue
            key = ap_id(row.get("ap-mac-address"))
            address = mac(row.get("ms-mac-address"))
            if not key or not address or address in self.clients:
                return
            total += 1
            if key not in groups:
                continue
            station = {
                "mac": address,
                "ssid": ssid(row.get("vap-ssid")),
                "slot": number(row.get("ms-ap-slot-id"), 0, 254),
                "channel": number(row.get("current-channel"), 1, 233),
                "rssi": None,
                "hostname": None,
                "ip": None,
                "mobility": None,
                "bytes_rx": None,
                "bytes_tx": None,
            }
            groups[key].append(station)
            self.clients[address] = station
        for key, stations in groups.items():
            self.reports[key]["clients"] = stations
        self.associated = total

    def signals(self, rows):
        for row in rows:
            station = self.clients.get(mac(row.get("ms-mac-address")))
            if station:
                station["rssi"] = number(row.get("most-recent-rssi"), -127, -1)
                # uint64 leaves arrive as JSON strings. Bytes received from and sent to the client.
                station["bytes_rx"] = counter(row.get("bytes-rx"))
                station["bytes_tx"] = counter(row.get("bytes-tx"))

    def hostnames(self, rows):
        for row in rows:
            station = self.clients.get(mac(row.get("client-mac")))
            if station:
                station["hostname"] = label(row.get("device-hostname"))

    def bindings(self, rows):
        for row in rows:
            station = self.clients.get(mac(row.get("mac-addr")))
            if not station:
                continue
            ip = address(row.get("ipv4-binding"), 4)
            other = row.get("ipv6-binding")
            if not ip and isinstance(other, list):
                for binding in other[:8]:
                    ip = address(binding, 6)
                    if ip:
                        break
            station["ip"] = ip

    def mobility(self, rows):
        now = int(time.time())
        for row in rows:
            station = self.clients.get(mac(row.get("client-mac")))
            entries = child(row, "mobility-history").get("entry")
            if not station or not isinstance(entries, list):
                continue
            events = set()
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = label(entry.get("ap-name"))
                when = entry.get("ms-assoc-time")
                if not name or not isinstance(when, str):
                    continue
                try:
                    dt = datetime.fromisoformat(when)
                    if dt.tzinfo is None:
                        continue
                    stamp = int(dt.timestamp())
                except (ValueError, OverflowError, OSError):
                    continue
                if now - 86400 <= stamp <= now:
                    events.add((stamp, name))
            station["mobility"] = [
                {"stamp": stamp, "ap_name": name}
                for stamp, name in sorted(events)[-64:]
            ]
