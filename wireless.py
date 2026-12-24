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

# How a client moved to another access point: with a full sign-in or a faster way.
ROAM_KINDS = {
    "dot11-roam-type-slow-11i": "full",
    "dot11-roam-type-fast-okc": "okc",
    "dot11-roam-type-cckm": "cckm",
    "dot11-roam-type-fast-11r": "11r",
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


def whole(value, low, high):
    """A measurement that may arrive as a decimal, rounded. None when out of range."""
    if type(value) not in (int, float) or not low <= value <= high:
        return None
    return round(value)


def share(part, total, least=500):
    """part as a percentage of total, once enough was counted to mean something."""
    if part is None or total is None or total < least:
        return None
    return min(100, round(100 * part / total))


def megabits(value, unit):
    """A link rate in whole Mbps. unit is how many of the reported steps make one."""
    if type(value) not in (int, float) or not 0 < value / unit <= 100_000:
        return None
    return max(1, round(value / unit))


def quality(**measured):
    """How well one station's link works, only what the controller really measured:
    snr (dB), retries_pct (frames sent again), rate_mbps, streams and since (joined at)."""
    return {k: v for k, v in measured.items() if v is not None}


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

    def __init__(self, points, aliases=None):
        # Newer releases name a client's AP by its Ethernet MAC, older ones by the
        # radio MAC that identifies the AP everywhere else. aliases maps the first
        # to the second.
        self.aliases: dict = aliases or {}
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
            key = self.aliases.get(key, key)
            if key not in groups:
                # The BSSID is the radio MAC with its last four bits counting SSIDs.
                bssid = mac(row.get("ms-bssid"))
                base = ap_id(bssid[:-1] + "0") if bssid else None
                key = base if base in groups else key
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
                # Zero is what the controller sends before it measured anything.
                station.update(
                    quality(
                        snr=number(row.get("most-recent-snr"), 1, 100),
                        # Counted since the client joined its access point.
                        retries_pct=share(
                            counter(row.get("tx-retries")), counter(row.get("pkts-tx"))
                        ),
                        rate_mbps=number(row.get("speed"), 1, 100000),
                        streams=number(row.get("spatial-stream"), 1, 16),
                    )
                )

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
            events = {}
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
                    event = {"stamp": stamp, "ap_name": name}
                    # How long the client took to work again, and whether it could
                    # skip the full sign-in. A first association has no roam type.
                    took = number(entry.get("run-latency"), 1, 600_000)
                    if took:
                        event["ms"] = took
                    how = ROAM_KINDS.get(str(entry.get("dot11-roam-type")))
                    if how:
                        event["how"] = how
                    events[stamp, name] = event
            station["mobility"] = [events[k] for k in sorted(events)[-64:]]


# ---- Controller-wide RF insight: AP health, radios, channel scans, rogues, counters.

ROGUE_LIMIT = 400
WIDTHS = (20, 40, 80, 160, 320)
# Why the controller removed a client. Only these count as sign-in failures.
FAILURES = {
    "key-exchange-timeout": "Wrong Wi-Fi password or key exchange timed out",
    "eap-timeout-fail": "802.1X sign-in timed out",
    "client-8021x-fail": "802.1X sign-in failed",
    "client-credential-fail": "Credentials rejected",
    "client-eap-id-timeout": "802.1X identity request timed out",
    "client-dot1x-timeout": "802.1X timed out",
    "auth-fail": "Authentication failed",
    "sae-auth-fail": "WPA3 sign-in failed",
    "mab-fail": "MAC authentication failed",
    "webauth-fail": "Web sign-in failed",
    "captive-portal-sec-fail": "Captive portal sign-in failed",
    "reauth-fail": "Re-authentication failed",
    "recv-eap-key-mic-validate": "Wrong Wi-Fi password (key check failed)",
    "recv-eapkey-wr-replay-cnt": "Key exchange replayed",
    "ft-auth-response-fail": "Fast roaming sign-in failed",
    "aaa-service-unavailable": "RADIUS server unavailable",
    "l2auth-connect-timeout": "Sign-in did not finish in time",
    "client-block-list": "Client is on the block list",
    "client-dhcp-fail": "No address from DHCP",
    "iplearn-connect-timeout": "No IP address learned in time",
    "ap-iplearn-timeout": "No IP address learned in time (AP)",
    "connect-timeout": "Connection timed out",
    "dot11-max-client": "Radio is full",
    "dot11-denied-rates": "Client data rates not allowed",
    "dot11-caps-unsupported": "Client capabilities not supported",
    "ap-assoc-resp-fail-stat": "Association response failed",
    "client-decrypt-fail": "Decryption failed",
}
# Totals read from the controller, by the name stored in the report.
TOTALS = {
    "auth_ok": ("client-stats", "client-l2auth-success"),
    "auth_failed": ("client-stats", "client-l2auth-failures"),
    "web_failed": ("client-stats", "client-l3auth-failures"),
    "mab_failed": ("client-stats", "client-mab-failures"),
    "associations": ("client-stats", "assoc-requests-received"),
}
ASSOC = {
    "assoc_failed": "total-fail",
    "assoc_rejected": "total-resp-reject",
}
ROAM = {"roams": "total-roam", "roam_failed": "roam-fail", "fast_roams": "dot11r-roam"}
SECURITY = (
    ("wpa-support-wpa3", "WPA3"),
    ("wpa-support-wpa2", "WPA2"),
    ("wpa-support-wpa", "WPA"),
)


def moment(value):
    """A YANG date-and-time as Unix seconds. The controller's zero date is no time."""
    if not isinstance(value, str):
        return None
    try:
        seconds = int(datetime.fromisoformat(value.strip()).timestamp())
    except ValueError:
        return None
    return seconds if 946684800 < seconds < 4102444800 else None


def tag(value, prefix=""):
    """An enumeration such as rogue-classtype-unclassified as a short word."""
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9-]{1,80}", value):
        return None
    return value.removeprefix(prefix)[:40] or None


class Insight:
    """One controller's RF picture. Tables that were not read stay None."""

    def __init__(self, points):
        self.names = {
            p["id"]: p.get("name")
            for p in points or []
            if p.get("id") and p.get("joined") is True
        }
        self.aps: dict | None = None
        self.radios: dict | None = None
        self.rogues: list | None = None
        self.rogue_counts: dict | None = None
        self.counters: dict | None = None
        self.failures: dict | None = None
        self.wlans: list | None = None

    def result(self):
        return {
            "aps": None if self.aps is None else list(self.aps.values()),
            "radios": None if self.radios is None else list(self.radios.values()),
            "rogues": self.rogues,
            "rogue_counts": self.rogue_counts,
            "counters": self.counters,
            "failures": self.failures,
            "wlans": self.wlans,
        }

    def ap(self, address):
        key = ap_id(address)
        if key not in self.names:
            return None
        if self.aps is None:
            self.aps = {}
        return self.aps.setdefault(
            key,
            {
                "id": key,
                "name": self.names[key],
                "model": None,
                "software": None,
                "booted": None,
                "joined_at": None,
                "reboot": None,
                "site_tag": None,
                "rf_tag": None,
                "policy_tag": None,
                "country": None,
                "uplink_mbps": None,
                "uplink_errors": None,
            },
        )

    def capwap(self, rows):
        for row in rows:
            item = self.ap(row.get("wtp-mac"))
            if item is None:
                continue
            detail = child(row, "device-detail")
            static = child(detail, "static-info")
            item["model"] = label(child(static, "ap-models").get("model"))
            item["software"] = label(child(detail, "wtp-version").get("sw-version"))
            times = child(row, "ap-time-info")
            item["booted"] = moment(times.get("boot-time"))
            item["joined_at"] = moment(times.get("join-time"))
            reason = tag(
                child(row, "reboot-stats").get("reboot-reason"), "ap-reboot-reason-"
            )
            item["reboot"] = None if reason in (None, "none") else reason
            tags = child(child(row, "tag-info"), "resolved-tag-info")
            item["site_tag"] = label(tags.get("resolved-site-tag"))
            item["rf_tag"] = label(tags.get("resolved-rf-tag"))
            item["policy_tag"] = label(tags.get("resolved-policy-tag"))
            country = row.get("country-code")
            if isinstance(country, str) and re.fullmatch(r"[A-Z]{2}", country.strip()):
                item["country"] = country.strip()

    def uplinks(self, rows):
        for row in rows:
            item = self.ap(row.get("wtp-mac"))
            if item is None or row.get("oper-status") != "oper-state-up":
                continue
            speed = number(row.get("link-speed"), 1, 400000)
            if speed and speed >= (item["uplink_mbps"] or 0):
                item["uplink_mbps"] = speed
            errors = [counter(row.get(k)) for k in ("input-errors", "output-errors")]
            if None not in errors:
                item["uplink_errors"] = (item["uplink_errors"] or 0) + sum(errors)

    def radio(self, address, slot):
        key = ap_id(address)
        slot = number(slot, 0, 254)
        if key not in self.names or slot is None:
            return None
        if self.radios is None:
            self.radios = {}
        return self.radios.setdefault(
            (key, slot),
            {
                "ap": key,
                "slot": slot,
                "band": None,
                "channel": None,
                "width": None,
                "up": None,
                "enabled": None,
                "power_dbm": None,
                "power_level": None,
                "utilization": None,
                "rx_util": None,
                "tx_util": None,
                "interference": None,
                "stations": None,
                "noise": None,
                "changes": None,
                "changed": None,
                "tx_frames": None,
                "retries": None,
                "failed": None,
                "flags": [],
                "scan": None,
            },
        )

    def radio_data(self, rows):
        for row in rows:
            radio = self.radio(row.get("wtp-mac"), row.get("radio-slot-id"))
            if radio is None:
                continue
            band = row.get("current-active-band")
            if isinstance(band, str):
                radio["band"] = BANDS.get(band.split(":")[-1])
            config = child(child(row, "phy-ht-cfg"), "cfg-data")
            radio["channel"] = number(config.get("curr-freq"), 1, 233)
            width = config.get("chan-width")
            radio["width"] = width if width in WIDTHS else None
            state = row.get("oper-state")
            radio["up"] = state == "radio-up" if isinstance(state, str) else None
            admin = row.get("admin-state")
            radio["enabled"] = admin == "enabled" if isinstance(admin, str) else None
            bands = row.get("radio-band-info")
            info = bands[0] if isinstance(bands, list) and bands else {}
            info = info if isinstance(info, dict) else {}
            level = number(
                child(child(info, "phy-tx-pwr-cfg"), "cfg-data").get(
                    "current-tx-power-level"
                ),
                1,
                16,
            )
            radio["power_level"] = level
            if level:
                levels = child(child(info, "phy-tx-pwr-lvl-cfg"), "cfg-data")
                radio["power_dbm"] = number(
                    levels.get(f"tx-power-level-{level}"), -10, 40
                )

    def measurements(self, rows):
        for row in rows:
            radio = self.radio(row.get("wtp-mac"), row.get("radio-slot-id"))
            if radio is None:
                continue
            load = child(row, "load")
            radio["utilization"] = number(load.get("cca-util-percentage"), 0, 100)
            radio["rx_util"] = number(load.get("rx-util-percentage"), 0, 100)
            radio["tx_util"] = number(load.get("tx-util-percentage"), 0, 100)
            radio["interference"] = number(load.get("non-wifi-inter"), 0, 100)
            radio["stations"] = number(load.get("stations"), 0, 5000)
            scan = {}
            noise = child(child(row, "noise"), "noise").get("noise-data")
            for entry in noise if isinstance(noise, list) else []:
                if not isinstance(entry, dict):
                    continue
                chan = number(entry.get("chan"), 1, 233)
                if chan is not None:
                    scan[chan] = {
                        "channel": chan,
                        "noise": number(entry.get("noise"), -127, 0),
                        "strongest": None,
                        "networks": None,
                        "busy": None,
                    }
            foreign = child(child(row, "foreign"), "foreign").get("foreign-data")
            for entry in foreign if isinstance(foreign, list) else []:
                if not isinstance(entry, dict):
                    continue
                chan = number(entry.get("chan"), 1, 233)
                if chan is None:
                    continue
                item = scan.setdefault(
                    chan,
                    {
                        "channel": chan,
                        "noise": None,
                        "strongest": None,
                        "networks": None,
                        "busy": None,
                    },
                )
                # -128 means the radio heard nothing on that channel.
                item["strongest"] = number(entry.get("power"), -120, 0)
                counts = [
                    number(entry.get(k), 0, 10000)
                    for k in (
                        "rogue-20-count",
                        "rogue-40-primary-count",
                        "rogue-80-primary-count",
                    )
                ]
                item["networks"] = sum(c for c in counts if c is not None)
                item["busy"] = number(entry.get("chan-util"), 0, 100)
            if scan:
                radio["scan"] = [scan[k] for k in sorted(scan)][:64]
                if radio["channel"] in scan:
                    radio["noise"] = scan[radio["channel"]]["noise"]

    def slots(self, rows):
        for row in rows:
            radio = self.radio(row.get("wtp-mac"), row.get("radio-slot-id"))
            if radio is None:
                continue
            data = child(row, "radio-data")
            radio["flags"] = [
                name
                for name, key in (
                    ("load", "load-prof-passed"),
                    ("coverage", "coverage-profile-passed"),
                    ("interference", "interference-profile-passed"),
                    ("noise", "noise-profile-passed"),
                )
                if data.get(key) is False
            ]
            dca = child(data, "dca-stats")
            radio["changes"] = number(dca.get("chan-changes"), 0, 10**9)
            radio["changed"] = moment(dca.get("last-channel-changed-time"))

    def radio_stats(self, rows):
        for row in rows:
            radio = self.radio(row.get("ap-mac"), row.get("slot-id"))
            if radio is None:
                continue
            radio["tx_frames"] = counter(row.get("tx-frame-count"))
            radio["retries"] = counter(row.get("retry-count"))
            radio["failed"] = counter(row.get("failed-count"))

    def rogue_data(self, rows):
        found = []
        for row in rows:
            address = mac(row.get("rogue-address"))
            if not address:
                continue
            band = row.get("band-max-rssi")
            support = row.get("wpa-support-max-rssi")
            support = support if isinstance(support, str) else ""
            security = next(
                (name for key, name in SECURITY if key in support.split()), None
            )
            if security and "dot1x" in support:
                security += " Enterprise"
            if not security and row.get("encrypted-max-rssi") == "":
                security = "Open"
            wired = row.get("rogue-is-on-my-network")
            contained = row.get("contained")
            found.append(
                {
                    "mac": address,
                    "ssid": ssid(row.get("ssid-max-rssi")),
                    "kind": tag(row.get("rogue-class-type"), "rogue-classtype-"),
                    "channel": number(row.get("channel-max-rssi"), 1, 233)
                    or number(row.get("last-channel"), 1, 233),
                    "band": BANDS.get(band) if isinstance(band, str) else None,
                    "rssi": number(row.get("max-detected-rssi"), -120, 0),
                    "snr": number(row.get("snr-max-rssi"), 0, 100),
                    "heard_by": label(row.get("ap-name-max-rssi")),
                    "first": moment(row.get("rogue-first-timestamp")),
                    "last": moment(row.get("rogue-last-timestamp")),
                    "clients": number(row.get("n-clients"), 0, 100000),
                    "wired": wired if isinstance(wired, bool) else None,
                    "contained": contained if isinstance(contained, bool) else None,
                    "security": security,
                }
            )
        # The strongest are the ones that matter. Weak neighbors are counted, not listed.
        found.sort(key=lambda r: (not r["wired"], -(r["rssi"] or -200), r["mac"]))
        self.rogues = found[:ROGUE_LIMIT]
        if self.rogue_counts is None:
            self.rogue_counts = {"total": len(found)}

    def rogue_stats(self, data):
        counts = {}
        for name, key in (
            ("total", "total-count"),
            ("malicious", "malicious-count"),
            ("friendly", "friendly-count"),
            ("unclassified", "unclassified-count"),
            ("wired", "on-my-network-count"),
            ("contained", "contained-count"),
            ("adhoc", "adhoc-count"),
            ("clients", "total-client-count"),
        ):
            value = number(data.get(key), 0, 10**7)
            if value is not None:
                counts[name] = value
        if counts:
            self.rogue_counts = counts

    def client_stats(self, data):
        counters = {}
        stats = child(data, "client-stats")
        for name, (group, key) in TOTALS.items():
            value = counter(child(data, group).get(key))
            if value is not None:
                counters[name] = value
        dot11 = child(data, "client-dot11-stats")
        for name, key in ASSOC.items():
            value = counter(child(dot11, "client-assoc-stats").get(key))
            if value is not None:
                counters[name] = value
        for name, key in ROAM.items():
            value = counter(child(dot11, "client-roaming-stats").get(key))
            if value is not None:
                counters[name] = value
        sae = child(dot11, "wpa3-sae-stats")
        for name, key in (
            ("sae_attempts", "attempts"),
            ("sae_rejected", "commit-rejected"),
        ):
            value = counter(sae.get(key))
            if value is not None:
                counters[name] = value
        for name, key in (
            ("clients_24", "num-clients-on-24ghz-radio"),
            ("clients_5", "num-clients-on-5ghz-radio"),
            ("clients_6", "num-6ghz-clients"),
        ):
            value = number(dot11.get(key), 0, 10**6)
            if value is not None:
                counters[name] = value
        live = child(data, "client-live-stats")
        for name, key in (
            ("signing_in", "auth-state-clients"),
            ("getting_address", "iplearn-state-clients"),
            ("web_pending", "webauth-state-clients"),
            ("connected", "run-state-clients"),
            ("random_mac", "random-mac-clients"),
        ):
            value = number(live.get(key), 0, 10**6)
            if value is not None:
                counters[name] = value
        excluded = number(
            child(data, "client-exclusion-stats").get("excluded-clients"), 0, 10**6
        )
        if excluded is not None:
            counters["excluded"] = excluded
        self.counters = counters or None
        reasons = child(stats, "co-client-del-reason")
        failures = {}
        for key in FAILURES:
            value = counter(reasons.get(key))
            if value is not None:
                failures[key] = value
        self.failures = failures or None

    def wlan_stats(self, rows):
        found = []
        for row in rows[:512]:
            found.append(
                {
                    "id": number(row.get("wlan-id"), 0, 4096),
                    "profile": label(row.get("wlan-profile-name")),
                    "connected": number(row.get("client-curr-state-run"), 0, 10**6),
                    "signing_in": number(row.get("client-curr-state-l2auth"), 0, 10**6),
                    "bytes": counter(row.get("data-usage")),
                }
            )
        self.wlans = found


HISTORY_STEP = 300
HISTORY_KEEP = 86400
EVENT_KEEP = 7 * 86400
EVENT_LIMIT = 400
SERIES = (
    "auth_failed",
    "auth_ok",
    "web_failed",
    "mab_failed",
    "assoc_failed",
    "roams",
    "roam_failed",
)


def point(report, t):
    """The numbers kept every five minutes for a day, for trends and rates."""
    counters = report.get("counters") or {}
    radios = report.get("radios") or []
    loads = [r["utilization"] for r in radios if r.get("utilization") is not None]
    failures = report.get("failures") or {}
    return {
        "t": t,
        "clients": [counters.get(k) for k in ("clients_24", "clients_5", "clients_6")],
        "util": round(sum(loads) / len(loads)) if loads else None,
        "peak": max(loads) if loads else None,
        "rogues": (report.get("rogue_counts") or {}).get("total"),
        "totals": {k: counters[k] for k in SERIES if k in counters},
        "failed": sum(failures.values()) if failures else None,
    }


def band_word(radio):
    return radio.get("band") or "slot " + str(radio.get("slot"))


def changes(before, after, t):
    """What happened between two polls, in plain words. Counters that went
    backwards mean the controller restarted, so nothing is inferred from them."""
    events = []

    def add(kind, text, level="info", ap=None):
        events.append(
            {"t": t, "kind": kind, "level": level, "text": text[:240], "ap": ap}
        )

    old_aps = {a["id"]: a for a in before.get("aps") or []}
    new_aps = {a["id"]: a for a in after.get("aps") or []}
    if before.get("aps") is not None and after.get("aps") is not None:
        for key, item in new_aps.items():
            name = item.get("name") or "An access point"
            if key not in old_aps:
                add("ap", f"{name} joined the controller.", "good", key)
                continue
            was, now = old_aps[key].get("booted"), item.get("booted")
            if was and now and now - was > 120:
                why = (
                    f" Reason: {item['reboot'].replace('-', ' ')}."
                    if item.get("reboot")
                    else ""
                )
                add("ap", f"{name} restarted.{why}", "warn", key)
            slow, fast = old_aps[key].get("uplink_mbps"), item.get("uplink_mbps")
            if slow and fast and fast < slow:
                add(
                    "ap",
                    f"{name} uplink dropped from {slow} to {fast} Mbps.",
                    "warn",
                    key,
                )
        for key, item in old_aps.items():
            if key not in new_aps:
                add(
                    "ap",
                    f"{item.get('name') or 'An access point'} left the controller.",
                    "bad",
                    key,
                )
    old_radios = {(r["ap"], r["slot"]): r for r in before.get("radios") or []}
    for radio in after.get("radios") or []:
        was = old_radios.get((radio["ap"], radio["slot"]))
        if not was:
            continue
        name = (new_aps.get(radio["ap"]) or {}).get("name") or "An access point"
        band = band_word(radio)
        if (
            was.get("channel")
            and radio.get("channel")
            and was["channel"] != radio["channel"]
        ):
            add(
                "rf",
                f"{name} {band} moved from channel {was['channel']} to {radio['channel']}.",
                "info",
                radio["ap"],
            )
        if was.get("up") is True and radio.get("up") is False:
            add("rf", f"{name} {band} radio went down.", "bad", radio["ap"])
        if was.get("up") is False and radio.get("up") is True:
            add("rf", f"{name} {band} radio came back up.", "good", radio["ap"])
        before_load, load = was.get("utilization"), radio.get("utilization")
        if before_load is not None and load is not None and before_load < 70 <= load:
            add("rf", f"{name} {band} channel is {load}% busy.", "warn", radio["ap"])
        if (
            was.get("power_dbm") is not None
            and radio.get("power_dbm") is not None
            and was["power_dbm"] != radio["power_dbm"]
        ):
            add(
                "rf",
                f"{name} {band} transmit power changed from {was['power_dbm']} to {radio['power_dbm']} dBm.",
                "info",
                radio["ap"],
            )
    old_failures, failures = before.get("failures") or {}, after.get("failures") or {}
    for key, text in FAILURES.items():
        if key in old_failures and key in failures:
            more = failures[key] - old_failures[key]
            if 0 < more < 100000:
                add(
                    "auth",
                    f"{text}: {more} {'client' if more == 1 else 'clients'}.",
                    "warn",
                )
    old_counts, counts = before.get("counters") or {}, after.get("counters") or {}
    for key, text in (
        ("web_failed", "Web sign-in failed"),
        ("mab_failed", "MAC authentication failed"),
        ("assoc_rejected", "Association rejected"),
        ("roam_failed", "Roam failed"),
        ("sae_rejected", "WPA3 sign-in rejected"),
    ):
        if key in old_counts and key in counts:
            more = counts[key] - old_counts[key]
            if 0 < more < 100000:
                add(
                    "auth",
                    f"{text}: {more} {'time' if more == 1 else 'times'}.",
                    "warn",
                )
    if (
        "excluded" in old_counts
        and "excluded" in counts
        and counts["excluded"] > old_counts["excluded"]
    ):
        add(
            "auth",
            f"{counts['excluded'] - old_counts['excluded']} more clients are excluded (blocked after repeated failures).",
            "bad",
        )
    if before.get("rogues") is not None and after.get("rogues") is not None:
        known = {r["mac"] for r in before["rogues"]}
        shown = 0
        for rogue in after["rogues"]:
            if rogue["mac"] in known or shown >= 8:
                continue
            serious = rogue.get("wired") or rogue.get("kind") == "malicious"
            if not serious and (rogue.get("rssi") or -200) < -60:
                continue
            shown += 1
            name = f"“{rogue['ssid']}”" if rogue.get("ssid") else "A hidden network"
            where = f" on channel {rogue['channel']}" if rogue.get("channel") else ""
            near = f", heard by {rogue['heard_by']}" if rogue.get("heard_by") else ""
            if rogue.get("wired"):
                add(
                    "rogue",
                    f"Rogue access point {name} is connected to your wired network{where}{near}.",
                    "bad",
                )
            elif rogue.get("kind") == "malicious":
                add(
                    "rogue",
                    f"Malicious access point {name} detected{where}{near}.",
                    "bad",
                )
            else:
                add(
                    "rogue",
                    f"New nearby network {name} at {rogue.get('rssi')} dBm{where}{near}.",
                    "info",
                )
    return events


def roll(previous, report, t):
    """The stored record: the latest report, a day of five-minute points and a week of events."""
    previous = previous if isinstance(previous, dict) else {}
    history = [
        p
        for p in previous.get("history") or []
        if isinstance(p, dict) and t - HISTORY_KEEP <= p.get("t", 0) <= t
    ]
    if not history or t - history[-1]["t"] >= HISTORY_STEP:
        history.append(point(report, t))
    events = [
        e
        for e in previous.get("events") or []
        if isinstance(e, dict) and t - EVENT_KEEP <= e.get("t", 0) <= t
    ]
    if isinstance(previous.get("report"), dict):
        events.extend(changes(previous["report"], report, t))
    return {
        "report": report,
        "history": history[-400:],
        "events": events[-EVENT_LIMIT:],
    }
