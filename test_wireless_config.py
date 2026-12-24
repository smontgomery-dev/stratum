"""Wi-Fi of a Catalyst 9800 from the console. A simulated controller only.

Controller keeps its configuration the way RESTCONF answers it (without defaults) and
holds a change to the rules of the published models: YangModels vendor/cisco/xe,
Cisco-IOS-XE-wireless-wlan-cfg "must" statements for security, and the leaf names and
ranges of the access point calls.
"""

import asyncio
import copy
import json
from urllib.parse import unquote

import httpx
import pytest

import db
import drivers
import poll
import port_config
import wireless
import wireless_config
from test_app import login
from test_approvals import answer, requests, team  # noqa: F401
from test_port_config import ACCOUNT, ADDRESS, fast  # noqa: F401

SECRET = "correct horse battery"
WLAN = "Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data"
OPER = "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data"
KEYS = {
    "wlan-cfg-entry": "profile-name",
    "wlan-policy": "policy-profile-name",
    "policy-list-entry": "tag-name",
    "site-tag-config": "site-tag-name",
    "rf-tag": "tag-name",
    "rf-profile": "name",
    "ap-cfg-profile": "profile-name",
    "ap-tag": "ap-mac",
}
AKM = "auth-key-mgmt-"


def wlan(name, number, ssid, *, on=True, **leaves):
    return {
        "profile-name": name,
        "wlan-id": number,
        "apf-vap-id-data": {"ssid": ssid, "wlan-status": on},
        **leaves,
    }


def psk(**more):
    return {AKM + "dot1x": False, AKM + "psk": True, "psk": "0 " + SECRET, **more}


def radio(ap, slot, band, channel, *, kind=None):
    names = {"2.4": "dot11-2-dot-4", "5": "dot11-5", "6": "dot11-6"}
    kinds = {"2.4": "radio-80211bg", "5": "radio-80211a", "6": "radio-80211-6ghz"}
    return {
        "wtp-mac": ap,
        "radio-slot-id": slot,
        "slot-id": slot,
        "radio-type": kind or kinds[band],
        "admin-state": "enabled",
        "current-active-band": names[band] + "-ghz-band",
        "phy-ht-cfg": {
            "cfg-data": {
                "phy-ht-cfg-config-type": "config-auto",
                "curr-freq": channel,
                "chan-width": 20 if band == "2.4" else 40,
            }
        },
        "radio-band-info": [
            {
                "band-id": 0,
                "phy-tx-pwr-cfg": {
                    "cfg-data": {
                        "phy-tx-power-config-type": "config-auto",
                        "current-tx-power-level": 3,
                    }
                },
                "phy-tx-pwr-lvl-cfg": {
                    "cfg-data": {
                        "num-supp-power-levels": 6,
                        "curr-tx-power-in-dbm": 14,
                    }
                },
            }
        ],
    }


def point(number, name, *, place="default location"):
    mac = f"02:00:00:0a:00:{number:02x}"
    return {
        "wtp-mac": mac,
        "ip-addr": f"192.0.2.{40 + number}",
        "name": name,
        "device-detail": {
            "static-info": {
                "board-data": {
                    "wtp-enet-mac": f"02:00:00:0b:00:{number:02x}",
                    "wtp-serial-num": "SIMAP",
                },
                "ap-models": {"model": "C9130AXI-B"},
            }
        },
        "ap-location": {"location": place},
        "ap-state": {"ap-admin-state": "adminstate-enabled"},
        "tag-info": {
            "tag-source": "tag-source-default",
            "policy-tag-info": {"policy-tag-name": "default-policy-tag"},
            "site-tag": {"site-tag-name": "default-site-tag"},
            "rf-tag": {"rf-tag-name": "default-rf-tag"},
        },
    }


class Controller:
    """A C9800 that keeps lists of entries and applies RESTCONF edits to them."""

    def __init__(self, release="17.12"):
        self.release = tuple(map(int, release.split(".")))
        self.lists = {
            "wlan-cfg-entry": [
                wlan("corp", 17, "Corp", **{"authentication-list": "ISE"}),
                wlan("guest", 18, "Guest", **psk()),
                wlan("lab", 3, "Lab", on=False, **psk()),
                wlan("scanner", 19, "Scan", **psk(**{"mpsk-enable": True})),
            ],
            "wlan-policy": [
                {
                    "policy-profile-name": "office",
                    "status": True,
                    "interface-name": "10",
                    "wlan-switching-policy": {"central-switching": False},
                },
                {
                    "policy-profile-name": "visitors",
                    "status": True,
                    "interface-name": "GUESTS",
                },
                {"policy-profile-name": "default-policy-profile", "status": True},
            ],
            "policy-list-entry": [
                {
                    "tag-name": "floor",
                    "wlan-policies": {
                        "wlan-policy": [
                            {
                                "wlan-profile-name": "corp",
                                "policy-profile-name": "office",
                            },
                            {
                                "wlan-profile-name": "guest",
                                "policy-profile-name": "visitors",
                            },
                        ]
                    },
                },
                {"tag-name": "default-policy-tag"},
            ],
            "site-tag-config": [
                {"site-tag-name": "default-site-tag"},
                {
                    "site-tag-name": "branch",
                    "is-local-site": False,
                    "flex-profile": "branch-flex",
                },
            ],
            "rf-tag": [
                {"tag-name": "default-rf-tag"},
                {"tag-name": "dense", "dot11a-rf-profile-name": "dense-5"},
            ],
            "rf-profile": [
                {
                    "name": "dense-5",
                    "band": "dot11-5-ghz-band",
                    "status": True,
                    "tx-power-max": 14,
                }
            ],
            "ap-cfg-profile": [{"profile-name": "default-ap-profile"}],
            "ap-tag": [
                {"ap-mac": "02:00:00:0b:00:01", "policy-tag": "floor"},
                {"ap-mac": "02:00:00:0b:00:02", "policy-tag": "floor"},
            ],
        }
        self.points = [
            point(1, "AP-North-1"),
            point(2, "AP-North-2"),
            point(3, "Attic"),
        ]
        self.radios = []
        for p in self.points:
            mac = p["wtp-mac"]
            self.radios += [radio(mac, 0, "2.4", 6), radio(mac, 1, "5", 36)]
        self.radios.append(radio(self.points[0]["wtp-mac"], 2, "6", 37))
        self.radios.append(
            radio(self.points[2]["wtp-mac"], 2, "5", 149, kind="radio-80211abgn")
        )
        self.sent: list[tuple] = []
        self.refuse = self.ignore = ""
        self.deny = self.dead = False
        self.away: set = set()  # Radio addresses of access points that left.
        self.restarted: list[str] = []
        self.saved = 0

    # ------------------------------------------------ RESTCONF
    def __call__(self, request):
        assert request.url.scheme == "https"
        path = unquote(request.url.raw_path.decode().split("?")[0])
        if self.dead:
            raise httpx.ConnectError("private diagnostic")
        if self.deny:
            return httpx.Response(401, text="private diagnostic")
        if request.method == "GET":
            return self.get(path.removeprefix("/restconf/data/"))
        body = json.loads(request.content) if request.content else None
        if path.endswith("save-config"):
            self.saved += 1
            return httpx.Response(200, json={"cisco-ia:output": {"result": "Success"}})
        self.sent.append((request.method, path.split("/", 2)[2], body))
        if self.refuse and self.refuse in request.method + path + json.dumps(body):
            self.refuse = ""
            return httpx.Response(400, text="private diagnostic")
        if self.ignore and self.ignore in path:
            return httpx.Response(204)
        if "/operations/" in path:
            return self.call(path.split(":")[-1], next(iter(body.values())))
        return self.write(request.method, path.removeprefix("/restconf/data/"), body)

    def get(self, path):
        module = path.split(":")[0]
        name, _, key = path.split("/")[-1].partition("=")
        if name == "capwap-data":
            rows = [p for p in self.points if p["wtp-mac"] not in self.away]
            rows = [p for p in rows if key in ("", p["wtp-mac"])]
        elif name == "radio-oper-data":
            rows = [r for r in self.radios if r["wtp-mac"] not in self.away]
            if key:
                mac, slot = key.split(",")
                rows = [
                    r
                    for r in rows
                    if (r["wtp-mac"], str(r["radio-slot-id"])) == (mac, slot)
                ]
        elif name in KEYS:
            rows = [x for x in self.lists[name] if key in ("", x[KEYS[name]])]
        else:
            return httpx.Response(404)
        if not rows:
            return httpx.Response(204 if key == "" else 404)
        return httpx.Response(200, json={f"{module}:{name}": rows})

    def write(self, method, path, body):
        lists = copy.deepcopy(self.lists)
        parts = [p.partition("=") for p in path.split("/")]
        (name, _, key), inner = parts[-1], None
        if "/wlan-policies/wlan-policy=" in path and "policy-list" in path:
            inner, (name, _, key) = key, parts[-3]
        rows = lists[name]
        found = next((x for x in rows if x[KEYS[name]] == key), None)
        if inner:
            maps = found["wlan-policies"]["wlan-policy"]
            maps[:] = [m for m in maps if m["wlan-profile-name"] != inner]
        elif method == "DELETE":
            if not found:
                return httpx.Response(404)
            rows.remove(found)
        else:
            ((label, row),) = body.items()
            assert label.endswith(":" + name) and row[KEYS[name]] == key
            if method == "PATCH" and not found:
                return httpx.Response(404)
            if method == "PUT":
                rows[:] = [x for x in rows if x is not found]
                rows.append(copy.deepcopy(row))
            else:
                merge(found, row)
        if not all(self.sound(x) for x in lists["wlan-cfg-entry"]):
            return httpx.Response(400, text="private diagnostic")
        numbers = [x["wlan-id"] for x in lists["wlan-cfg-entry"]]
        if len(set(numbers)) != len(numbers):
            return httpx.Response(409, text="private diagnostic")
        self.lists = lists
        if name == "ap-tag":
            for p in self.points:
                board = p["device-detail"]["static-info"]["board-data"]
                if board["wtp-enet-mac"] == key:
                    self.away.add(p["wtp-mac"])
        return httpx.Response(204 if found else 201)

    @staticmethod
    def sound(x):
        """The rules of the model for a network's security."""
        on = lambda leaf, default=False: x.get(leaf, default)
        wpa2, wpa3 = on("wpa2-enabled", True), on("wpa3-enabled")
        dot1x, sha, key = (
            on(AKM + "dot1x", True),
            on(AKM + "dot1x-sha256"),
            on(AKM + "psk"),
        )
        sae, owe, ft = (
            on(AKM + "sae"),
            on("akm-owe"),
            on("ft-mode", "dot11r-adaptive-enabled"),
        )
        pmf = on("pmf-options", "apf-vap-pmf-disabled").removeprefix("apf-vap-pmf-")
        if (sae and (not x.get("psk") or dot1x or sha)) or (
            owe and (wpa2 or sae or key or dot1x or sha)
        ):
            return False
        if x.get("sae-pwe-mode", "both-h2e-hnp") != "both-h2e-hnp" and not sae:
            return False
        if not x["apf-vap-id-data"].get("wlan-status"):
            return True
        if key and not x.get("psk"):
            return False
        if wpa2 and not (dot1x or sha or key or on(AKM + "ft-psk")):
            return False
        if not wpa3:
            return not (sae or owe)
        return (
            on("wpa2-aes", True)
            and (sha or sae or owe)
            and (wpa2 or not (dot1x or key))
            and (wpa2 or not sae or ft == "dot11r-disabled")
            and (not owe or ft == "dot11r-disabled")
            and (pmf == "required" or (wpa2 and pmf == "optional"))
        )

    def call(self, rpc, values):
        named = [p for p in self.points if p["name"] == values["ap-name"]]
        if len(named) != 1:
            return httpx.Response(400, text="private diagnostic")
        p, state = named[0], values.get("mode", "").removeprefix("admin-state-")
        if rpc == "ap-reset":
            self.restarted.append(p["name"])
            return httpx.Response(204)
        if rpc == "set-ap-name":
            p["name"] = values["name"]
        elif rpc == "set-ap-location":
            p["ap-location"]["location"] = values["location"]
        elif rpc == "set-ap-admin-state":
            p["ap-state"]["ap-admin-state"] = "adminstate-" + state
        else:
            self.radio(rpc, p, values, state)
        return httpx.Response(204)

    def radio(self, rpc, p, values, state):
        at = (p["wtp-mac"], values["slot-id"])
        (r,) = [r for r in self.radios if (r["wtp-mac"], r["radio-slot-id"]) == at]
        band = {
            "dot11-2-dot-4-ghz-band": (1, "band-2-dot-4-ghz"),
            "dot11-5-ghz-band": (2, "band-5-ghz"),
            "dot11-6-ghz-band": (4, "band-6-ghz"),
        }[r["current-active-band"]]
        channel = r["phy-ht-cfg"]["cfg-data"]
        power = r["radio-band-info"][0]["phy-tx-pwr-cfg"]["cfg-data"]
        assert (
            values["band"]
            == band["ht-chan" in rpc and "rad-" not in rpc or "ht-customize" in rpc]
        )
        if rpc == "set-ap-slot-admin-state":
            r["admin-state"] = state
        elif rpc in ("set-ap-slot-phy-ht-chan", "set-rad-slot-phy-ht-chan"):
            assert (rpc == "set-rad-slot-phy-ht-chan") == (band[0] == 4)
            channel |= {
                "phy-ht-cfg-config-type": "customized",
                "curr-freq": values["chan"],
            }
        elif rpc == "set-ap-slot-phy-ht-customize":
            channel |= {"phy-ht-cfg-config-type": "config-auto", "curr-freq": 44}
        elif rpc == "set-ap-slot-tx-power-level":
            power |= {
                "phy-tx-power-config-type": "customized",
                "current-tx-power-level": values["tx-power-level"],
            }
        elif rpc == "set-ap-slot-tx-power-customize":
            assert values["mode"] == "config-auto"
            power["phy-tx-power-config-type"] = "config-auto"
        else:
            raise AssertionError(rpc)

    def entry(self, name, key):
        return next((x for x in self.lists[name] if x[KEYS[name]] == key), None)


def merge(old, new):
    for k, v in new.items():
        if isinstance(v, dict):
            merge(old.setdefault(k, {}), v)
        elif isinstance(v, list):
            key = "wlan-profile-name"
            rows = {x[key]: x for x in old.get(k, [])} | {x[key]: x for x in v}
            old[k] = list(rows.values())
        else:
            old[k] = v


def job(box, **values):
    return asyncio.run(
        drivers.wifi_job("c9800", ADDRESS, ACCOUNT, values, httpx.MockTransport(box))
    )


def state(box):
    out = job(box, op="read")
    assert out["code"] == "read"
    wireless_config.State.model_validate(out["settings"])
    return out["settings"]


def one(rows, name):
    return next(x for x in rows if x["name"] == name)


def apply(box, topic, before, after, key=""):
    out = job(box, op="apply", topic=topic, before=before, after=after, key=key)
    assert SECRET not in json.dumps(out)
    return out["code"], out["settings"]


# ---------------------------------------------------------------- reading


def test_what_is_read():
    box = Controller()
    found = state(box)
    assert SECRET not in json.dumps(found) and "SIMAP" not in json.dumps(found)
    assert [(x["name"], x["id"], x["security"]) for x in found["wlans"]] == [
        ("corp", 17, "dot1x2"),
        ("guest", 18, "psk2"),
        ("lab", 3, "psk2"),
        ("scanner", 19, "other"),
    ]
    assert one(found["wlans"], "guest")["has_key"]
    office = one(found["policies"], "office")
    assert office == {
        "name": "office",
        "description": "",
        "enabled": True,
        "vlan": "10",
        "session": 1800,
        "idle": 300,
    }
    assert one(found["site_tags"], "branch")["flex"] == "branch-flex"
    assert one(found["rf_tags"], "dense") == {
        "name": "dense",
        "description": "",
        "rf24": "default_rf_24gh",
        "rf5": "dense-5",
        "rf6": "default-rf-profile-6ghz",
    }
    north = one(found["aps"], "AP-North-1")
    assert (north["policy_tag"], north["site_tag"], north["pinned"]) == (
        "floor",
        "default-site-tag",
        True,
    )
    assert [r["band"] for r in north["radios"]] == ["2.4", "5", "6"]
    assert north["radios"][1] == {
        "slot": 1,
        "band": "5",
        "flexible": False,
        "enabled": True,
        "channel": "auto",
        "power": "auto",
        "levels": 6,
        "on_channel": 36,
        "width": 40,
        "dbm": 14,
    }
    attic = one(found["aps"], "Attic")
    assert not attic["pinned"] and attic["radios"][2]["flexible"]
    assert not box.sent


def test_a_controller_without_answers():
    box = Controller()
    box.deny = True
    assert job(box, op="read")["code"] == "refused"
    box.deny, box.dead = False, True
    assert job(box, op="read")["code"] == "unreachable"
    box = Controller()
    box.lists = {k: [] for k in box.lists}
    box.points, box.radios = [], []
    assert state(box)["wlans"] == [] == state(box)["aps"]


def test_fields_filter_the_controller_does_not_know():
    box = Controller()
    plain = box.get

    def picky(request):
        if request.url.query:
            return httpx.Response(400)
        return plain(unquote(request.url.path).removeprefix("/restconf/data/"))

    out = asyncio.run(
        drivers.wifi_job(
            "c9800", ADDRESS, ACCOUNT, {"op": "read"}, httpx.MockTransport(picky)
        )
    )
    assert len(out["settings"]["aps"]) == 3


# ---------------------------------------------------------------- networks


@pytest.mark.parametrize("first", drivers.WIFI_SECURITY)
@pytest.mark.parametrize("second", drivers.WIFI_SECURITY)
def test_every_change_of_security(first, second):
    """Each kind of security, from each other one, keeps to the controller's rules."""
    box = Controller()
    blank = {
        **one(state(box)["wlans"], "guest"),
        "name": "new",
        "id": 30,
        "ssid": "New",
        "has_key": first in drivers.WIFI_KEYED,
        "security": first,
    }
    key = SECRET if blank["has_key"] else ""
    code, found = apply(box, "wlans", {}, blank, key)
    assert code == "applied" and one(found["wlans"], "new") == blank
    if first == second:
        return
    after = {**blank, "security": second}
    key = SECRET if second in drivers.WIFI_KEYED and not blank["has_key"] else ""
    after["has_key"] = bool(key) or blank["has_key"]
    code, found = apply(box, "wlans", blank, after, key)
    assert code == "applied" and one(found["wlans"], "new") == after


def test_a_network_goes_off_while_it_changes():
    box = Controller()
    before = one(state(box)["wlans"], "guest")
    code, _ = apply(box, "wlans", before, {**before, "ssid": "Visitors"})
    assert code == "applied"
    label = "Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-entry"
    vaps = [body[label]["apf-vap-id-data"] for _, _, body in box.sent]
    assert vaps == [{"wlan-status": False}, {"ssid": "Visitors"}, {"wlan-status": True}]
    # Its other settings stay, and a description interrupts nobody.
    assert box.entry("wlan-cfg-entry", "guest")["psk"] == "0 " + SECRET
    before = one(state(box)["wlans"], "guest")
    box.sent.clear()
    assert apply(box, "wlans", before, {**before, "description": "x"})[0] == "applied"
    assert len(box.sent) == 1


def test_leaving_wpa3_clears_what_belongs_to_it():
    box = Controller()
    entry = box.entry("wlan-cfg-entry", "guest")
    entry |= {
        "wpa2-enabled": False,
        "wpa3-enabled": True,
        AKM + "psk": False,
        AKM + "sae": True,
        "ft-mode": "dot11r-disabled",
        "pmf-options": "apf-vap-pmf-required",
        "sae-pwe-mode": "hash-to-element-only",
    }
    before = one(state(box)["wlans"], "guest")
    assert before["security"] == "sae" and before["h2e"]
    code, found = apply(box, "wlans", before, {**before, "security": "psk2"})
    assert code == "applied" and not one(found["wlans"], "guest")["h2e"]
    entry = box.entry("wlan-cfg-entry", "corp")
    entry[AKM + "ft-dot1x"] = True
    before = one(state(box)["wlans"], "corp")
    assert (before["security"], before["extra"]) == ("dot1x2", [AKM + "ft-dot1x"])
    code, found = apply(box, "wlans", before, {**before, "security": "dot1x3"})
    assert code == "applied" and one(found["wlans"], "corp")["extra"] == []


def test_a_refused_step_puts_the_network_back():
    box = Controller()
    before, raw = (
        one(state(box)["wlans"], "guest"),
        box.entry("wlan-cfg-entry", "guest"),
    )
    raw = copy.deepcopy(raw)
    box.refuse = "Visitors"
    code, found = apply(box, "wlans", before, {**before, "ssid": "Visitors"})
    assert code == "rejected" and one(found["wlans"], "guest") == before
    # With its passphrase, which Stratum never kept.
    assert box.entry("wlan-cfg-entry", "guest") == raw
    # A refusal of the very first step changed nothing, so nothing is put back.
    box.sent.clear()
    box.refuse = "wlan-status"
    assert apply(box, "wlans", before, {**before, "ssid": "V"})[0] == "rejected"
    assert len(box.sent) == 1


def test_a_change_the_controller_drops():
    box = Controller()
    before = one(state(box)["policies"], "office")
    box.ignore = "wlan-policy=office"
    assert apply(box, "policies", before, {**before, "idle": 600})[0] == "reverted"


def test_only_what_was_reviewed_is_changed():
    box = Controller()
    before = one(state(box)["wlans"], "guest")
    box.entry("wlan-cfg-entry", "guest")["description"] = "by somebody else"
    assert apply(box, "wlans", before, {**before, "ssid": "V"})[0] == "changed"
    assert not box.sent
    # In use since the review.
    before = one(state(box)["wlans"], "lab")
    maps = box.entry("policy-list-entry", "floor")["wlan-policies"]["wlan-policy"]
    maps.append({"wlan-profile-name": "lab", "policy-profile-name": "office"})
    assert apply(box, "wlans", before, {})[0] == "changed" and not box.sent
    maps.pop()
    assert apply(box, "wlans", before, {})[0] == "applied"
    assert box.entry("wlan-cfg-entry", "lab") is None


@pytest.mark.parametrize(
    "topic, change",
    [
        ("wlans", {"security": "other"}),
        ("wlans", {"id": 40}),
        ("wlans", {"ssid": "a\nb"}),
        ("wlans", {"ssid": ""}),
        ("policies", {"vlan": "10\n"}),
        ("policy_tags", {"maps": [{"wlan": "a/../b\n", "policy": "x"}]}),
        ("rf_profiles", {"band": "6"}),
        ("rf_profiles", {"power_min": 20, "power_max": 5}),
        ("aps", {"name": "AP 1"}),
        ("aps", {"location": ""}),
        ("aps", {"model": "x"}),
        ("aps", {"policy_tag": "other", "name": "x"}),
    ],
)
def test_values_that_are_never_sent(topic, change):
    box = Controller()
    before = state(box)[topic][0]
    assert apply(box, topic, before, {**before, **change})[0] == "unsupported"
    assert not box.sent


# ---------------------------------------------------------------- tags and profiles


def test_tags_and_profiles():
    box = Controller()
    found = state(box)
    floor = one(found["policy_tags"], "floor")
    maps = [{"wlan": "corp", "policy": "visitors"}, {"wlan": "lab", "policy": "office"}]
    code, found = apply(box, "policy_tags", floor, {**floor, "maps": maps})
    assert code == "applied" and one(found["policy_tags"], "floor")["maps"] == maps
    assert [m for m, _, _ in box.sent] == ["DELETE", "PATCH"]
    new = {"name": "warehouse", "description": "Hall 2", "maps": maps[:1]}
    assert apply(box, "policy_tags", {}, new)[0] == "applied"
    assert apply(box, "policy_tags", new, {})[0] == "applied"
    branch = one(found["site_tags"], "branch")
    code, found = apply(box, "site_tags", branch, {**branch, "local": True, "flex": ""})
    assert code == "applied"
    dense = one(found["rf_profiles"], "dense-5")
    wanted = {**dense, "power_min": 5, "power_max": 11, "width": "40"}
    assert apply(box, "rf_profiles", dense, wanted)[0] == "applied"
    six = {**wanted, "name": "six", "band": "6", "width": "80"}
    assert apply(box, "rf_profiles", {}, six)[0] == "applied"
    tag = one(found["rf_tags"], "dense")
    assert apply(box, "rf_tags", tag, {**tag, "rf6": "six"})[0] == "applied"
    assert apply(box, "rf_profiles", six, {})[0] == "changed"  # It is in use now.
    vlan = one(found["policies"], "office")
    assert apply(box, "policies", vlan, {**vlan, "vlan": "20"})[0] == "applied"
    entry = box.entry("wlan-policy", "office")
    assert entry["interface-name"] == "20" and entry["status"] is True
    assert entry["wlan-switching-policy"] == {"central-switching": False}


def test_the_default_tags_stay():
    box = Controller()
    for topic, name in drivers.WIFI_DEFAULTS.items():
        item = next((x for x in state(box)[topic] if x["name"] == name), None)
        assert apply(box, topic, item, {})[0] == "unsupported"
    assert not box.sent


# ---------------------------------------------------------------- access points


def test_an_access_point():
    box = Controller()
    before = one(state(box)["aps"], "AP-North-1")
    radios = copy.deepcopy(before["radios"])
    radios[0]["enabled"] = False
    radios[1] |= {"channel": 100, "power": 2}
    radios[2]["channel"] = 53
    after = {
        **before,
        "name": "AP-Lobby",
        "location": "Lobby, by the stairs",
        "radios": radios,
    }
    code, found = apply(box, "aps", before, after)
    assert code == "applied"
    now = one(found["aps"], "AP-Lobby")
    assert now["location"] == after["location"]
    assert [(r["enabled"], r["channel"], r["power"]) for r in now["radios"]] == [
        (False, "auto", "auto"),
        (True, 100, 2),
        (True, 53, "auto"),
    ]
    # The name goes last: the calls before it use the old one.
    assert box.sent[-1][1].endswith("set-ap-name")
    back = {
        **now,
        "radios": [{**r, "channel": "auto", "power": "auto"} for r in now["radios"]],
    }
    assert apply(box, "aps", now, back)[0] == "applied"


def test_a_refused_radio_is_put_back():
    box = Controller()
    before = one(state(box)["aps"], "AP-North-1")
    radios = copy.deepcopy(before["radios"])
    radios[1] |= {"channel": 100, "power": 2}
    after = {**before, "location": "Roof", "radios": radios}
    box.refuse = "tx-power-level"
    code, found = apply(box, "aps", before, after)
    assert code == "rejected"
    now = one(found["aps"], "AP-North-1")
    assert (now["location"], now["radios"][1]["channel"]) == (
        before["location"],
        "auto",
    )


def test_new_tags_take_the_access_point_away():
    box = Controller()
    before = one(state(box)["aps"], "Attic")
    after = {**before, "policy_tag": "floor", "pinned": True}
    code, found = apply(box, "aps", before, after)
    assert code == "applied" and before["id"] in box.away
    # Listed although it is still on its way back.
    assert one(found["aps"], "Attic")["policy_tag"] == "floor"
    assert box.entry("ap-tag", after["wired"]) == {
        "ap-mac": after["wired"],
        "policy-tag": "floor",
        "site-tag": "default-site-tag",
        "rf-tag": "default-rf-tag",
    }
    box.away.clear()
    now = one(state(box)["aps"], "Attic")
    box.ignore = "ap-tag"
    moved = {**now, "rf_tag": "dense"}
    assert apply(box, "aps", now, moved)[0] == "reverted"


def test_two_access_points_with_one_name():
    box = Controller()
    before = one(state(box)["aps"], "AP-North-1")
    box.points[1]["name"] = "AP-North-1"
    assert apply(box, "aps", before, {**before, "location": "x"})[0] == "changed"
    assert job(box, op="restart", before=before)["code"] == "changed"
    assert not box.sent


def test_a_restart():
    box = Controller()
    before = one(state(box)["aps"], "AP-North-2")
    assert job(box, op="restart", before=before)["code"] == "applied"
    assert box.restarted == ["AP-North-2"]
    assert box.sent == [
        (
            "POST",
            "operations/Cisco-IOS-XE-wireless-access-point-cmd-rpc:ap-reset",
            {
                "Cisco-IOS-XE-wireless-access-point-cmd-rpc:input": {
                    "ap-name": "AP-North-2"
                }
            },
        )
    ]
    box.away.add(before["id"])
    assert job(box, op="restart", before=before)["code"] == "changed"


# ---------------------------------------------------------------- the console


def enroll(client, name="wlc", address=ADDRESS, release="17.12"):
    uid = client.post(
        "/devices",
        json={
            "name": name,
            "address": address,
            "site": "sandbox",
            "username": "monitor",
            "password": "fixture-secret",
            "platform": "c9800",
        },
    ).json()["id"]
    d = poll.claim()
    clients = lambda *ssids: [
        {
            "mac": f"02:5a:00:00:{len(s):02x}:{n:02x}",
            "ip": None,
            "hostname": None,
            "ssid": s,
            "slot": 1,
            "channel": 36,
            "rssi": -50,
            "bytes_rx": None,
            "bytes_tx": None,
            "mobility": None,
        }
        for n, s in enumerate(ssids)
    ]
    ids = [wireless.ap_id(f"02:00:00:0a:00:0{n}") for n in (1, 2, 3)]
    seen = [["Corp", "Corp", "Guest"], ["Guest"], []]
    poll.record(
        d,
        {
            "status": "online",
            "release": release,
            "model": "C9800-L",
            "ports": None,
            "access_points": [
                {"id": i, "name": f"ap{n}", "address": None, "joined": True}
                for n, i in enumerate(ids)
            ],
            "_ap_reports": {
                i: {"clients": clients(*s), "radios": [], "ssids": []}
                for i, s in zip(ids, seen, strict=True)
            },
        },
    )
    return uid


def work(box):
    return asyncio.run(poll.port_once(httpx.MockTransport(box)))


class Page:
    def __init__(self, client, uid, box):
        self.client, self.box = client, box
        self.url = f"/devices/{uid}/wireless-config"

    def view(self):
        return self.client.get(self.url).json()

    def read(self):
        assert self.client.post(self.url + "/read").is_success and work(self.box)
        found = self.view()
        assert found["job"]["code"] == "read", found["job"]
        return found["state"]

    def allow(self, on=True):
        return self.client.post(self.url + "/access", json={"config": on})

    def ask(self, topic, key="", **body):
        return self.client.post(self.url, json={"topic": topic, "key": key, **body})

    def plan(self, topic, key="", **body):
        reply = self.ask(topic, key, **body)
        assert reply.is_success, reply.text
        return reply.json()["plan"]

    def go(self, topic, key="", **body):
        plan = self.plan(topic, key, **body)
        sent = self.ask(topic, key, **body, approve=plan["digest"], confirm=True)
        assert sent.is_success, sent.text
        return sent.json()

    def done(self, topic, key="", **body):
        self.go(topic, key, **body)
        assert work(self.box)
        return self.view()["job"]


@pytest.fixture
def page(client):
    login(client)
    page = Page(client, enroll(client), Controller())
    page.read()
    assert page.allow().is_success
    return page


GUEST = {"ssid": "Guest", "security": "psk2"}


def test_read_only_until_an_administrator_allows_it(client):
    login(client)
    page = Page(client, enroll(client), Controller())
    first = page.view()
    assert not first["access"] and first["can_allow"] and first["state"] is None
    assert first["locked"] == "This controller is read-only in Stratum."
    assert page.read()["wlans"]
    reply = page.ask("wlans", "guest", values={**GUEST, "ssid": "x"})
    assert reply.status_code == 409 and "read-only" in reply.json()["detail"]
    assert page.allow().json()["locked"] == ""
    page.go("wlans", "guest", values={**GUEST, "ssid": "x"})
    # Turned off again before a poll picked it up.
    page.allow(False)
    assert not work(page.box) and not page.box.sent
    assert "turned off for this controller" in page.view()["job"]["message"]
    page.allow()
    client.post("/settings/device-writes", json={"enabled": False, "name": "ports"})
    assert "Port changes are turned off" in page.view()["locked"]
    with db.engine.connect() as c:
        actions = [r[0] for r in db.run(c, "SELECT action FROM audit").all()]
    assert actions.count("Wi-Fi changes allowed") == 2
    assert "Wi-Fi changes turned off" in actions


def test_a_new_network_and_its_passphrase(page):
    values = {"name": "visitors", "ssid": "Visitors", "security": "psk23"}
    assert page.ask("wlans", values=values).json()["detail"] == (
        "Give the network a Wi-Fi password."
    )
    plan = page.plan("wlans", values={**values, "key": SECRET})
    shown = json.dumps(plan, ensure_ascii=False)
    assert SECRET not in shown and wireless_config.MASK in shown
    assert plan["after"]["id"] == 20 and "No access point broadcasts it" in shown
    # The passphrase belongs to what was reviewed.
    other = {**values, "key": SECRET + "!"}
    reply = page.ask("wlans", values=other, approve=plan["digest"])
    assert reply.status_code == 409
    page.go("wlans", values={**values, "key": SECRET})
    with db.engine.connect() as c:
        rows = db.run(c, "SELECT job FROM port_jobs WHERE state='queued'").all()
    assert "sealed" in rows[0][0] and SECRET not in rows[0][0]
    assert work(page.box)
    found = page.view()
    assert found["job"]["code"] == "applied"
    assert one(found["state"]["wlans"], "visitors")["security"] == "psk23"
    assert page.box.entry("wlan-cfg-entry", "visitors")["psk"] == SECRET
    with db.engine.connect() as c:
        rows = db.run(c, "SELECT job,result FROM port_jobs").all()
        audit = db.run(c, "SELECT detail FROM audit").all()
    assert not any('"sealed": "g' in r[0] for r in rows)
    kept = json.dumps([[*r] for r in (*rows, *audit)], default=str)
    assert SECRET not in kept
    assert "Visitors" not in json.dumps([[*r] for r in audit], default=str)


def test_spaces_in_a_name_and_a_passphrase_count(page):
    values = {
        "name": "hall",
        "ssid": "Hall 2 ",
        "security": "psk2",
        "key": " a b c d e ",
    }
    job = page.done("wlans", values=values)
    assert job["code"] == "applied", job
    sent = page.box.entry("wlan-cfg-entry", "hall")
    assert sent["psk"] == " a b c d e "
    assert sent["apf-vap-id-data"]["ssid"] == "Hall 2 "


def test_warnings_count_the_devices(page):
    plan = page.plan("wlans", "guest", values={**GUEST, "key": SECRET + "2"})
    assert plan["needs_confirm"] and plan["clients"] == 2
    assert "2 devices on it at the last poll" in plan["warnings"][0]
    assert "Every device needs the new Wi-Fi password." in plan["warnings"]
    body = {"values": {**GUEST, "key": SECRET + "2"}, "approve": plan["digest"]}
    assert page.ask("wlans", "guest", **body).status_code == 409  # Not confirmed.
    quiet = page.plan("wlans", "guest", values={**GUEST, "description": "Hello"})
    assert not quiet["needs_confirm"] and not quiet["warnings"]
    plan = page.plan("policies", "office", values={"vlan": "20"})
    assert plan["clients"] == 2
    floor = {"maps": [{"wlan": "corp", "policy": "office"}]}
    plan = page.plan("policy_tags", "floor", values=floor)
    assert "They stop broadcasting Guest." in plan["warnings"]
    north = "02:00:00:0a:00:01"
    plan = page.plan("aps", north, restart=True)
    assert plan["needs_confirm"] and plan["clients"] == 3
    assert "about 5 minutes" in plan["warnings"][0]
    plan = page.plan("aps", north, values={"site_tag": "branch"})
    assert "leaves the controller and joins again" in plan["warnings"][0]
    plan = page.plan("aps", north, values={"location": "Roof"})
    assert not plan["needs_confirm"] and plan["clients"] == 0
    radios = [{"slot": 1, "enabled": True, "channel": 100, "power": "auto"}]
    plan = page.plan("aps", north, values={"radios": radios})
    assert any("shared with radar" in w for w in plan["warnings"])
    assert plan["changes"] == [
        {"label": "5 GHz channel", "before": "Automatic", "after": "Channel 100"}
    ]


@pytest.mark.parametrize(
    "topic, key, body, status, words",
    [
        ("wlans", "guest", {"remove": True}, 409, "Policy tag floor still"),
        ("wlans", "scanner", {"values": GUEST}, 422, "options Stratum does not set"),
        ("wlans", "nope", {"values": GUEST}, 409, "no longer"),
        ("wlans", "guest", {"values": GUEST}, 409, "Nothing is different"),
        ("wlans", "guest", {"values": {**GUEST, "key": "short"}}, 422, "8 to 63"),
        ("wlans", "guest", {"values": {**GUEST, "id": 5}}, 422, "keeps its number"),
        (
            "wlans",
            "",
            {"values": {"name": "CORP", "ssid": "x", "security": "open"}},
            422,
            "already a Wi-Fi network",
        ),
        (
            "wlans",
            "",
            {"values": {"name": "x", "id": 17, "ssid": "x", "security": "open"}},
            422,
            "already has number 17",
        ),
        (
            "wlans",
            "",
            {"values": {"name": "x", "ssid": "x", "security": "open", "key": SECRET}},
            422,
            "no Wi-Fi password",
        ),
        ("policies", "office", {"remove": True}, 409, "Policy tag floor uses"),
        ("policies", "office", {"values": {"vlan": "5000"}}, 422, "1 to 4094"),
        ("policy_tags", "floor", {"remove": True}, 409, "2 access points still have"),
        (
            "policy_tags",
            "default-policy-tag",
            {"values": {"maps": []}},
            409,
            "keeps the default policy tag",
        ),
        (
            "policy_tags",
            "",
            {"values": {"name": "x", "maps": [{"wlan": "no", "policy": "office"}]}},
            422,
            "no network no",
        ),
        ("site_tags", "default-site-tag", {"remove": True}, 409, "stays"),
        (
            "site_tags",
            "",
            {"values": {"name": "x", "join": "nope"}},
            422,
            "no AP join profile",
        ),
        (
            "rf_tags",
            "dense",
            {"values": {"rf24": "dense-5", "rf5": "dense-5"}},
            422,
            "not for 2.4 GHz",
        ),
        ("rf_profiles", "dense-5", {"remove": True}, 409, "RF tag dense uses"),
        (
            "aps",
            "02:00:00:0a:00:01",
            {"values": {"name": "attic"}},
            422,
            "already called",
        ),
        (
            "aps",
            "02:00:00:0a:00:01",
            {"values": {"name": "x", "rf_tag": "dense"}},
            422,
            "on their own",
        ),
        ("aps", "02:00:00:0a:00:01", {"remove": True}, 422, "by itself"),
        (
            "aps",
            "02:00:00:0a:00:03",
            {
                "values": {
                    "radios": [
                        {
                            "slot": 2,
                            "enabled": False,
                            "channel": "auto",
                            "power": "auto",
                        }
                    ]
                }
            },
            422,
            "can change its band",
        ),
        ("wlans", "guest", {"restart": True}, 409, "no longer"),
    ],
)
def test_what_is_refused_and_why(page, topic, key, body, status, words):
    reply = page.ask(topic, key, **body)
    assert reply.status_code == status, reply.text
    assert words in reply.json()["detail"], reply.json()
    assert not page.box.sent


def test_from_a_network_to_the_air(page):
    """A new network, its profile and its tag, and an access point that gets them."""
    hall = {"name": "hall", "vlan": "30"}
    assert page.done("policies", values=hall)["code"] == "applied"
    values = {"name": "hall", "ssid": "Hall", "security": "owe"}
    assert page.done("wlans", values=values)["code"] == "applied"
    maps = [{"wlan": "hall", "policy": "hall"}]
    values = {"name": "hall", "maps": maps}
    assert page.done("policy_tags", values=values)["code"] == "applied"
    key = "02:00:00:0a:00:03"
    job = page.done("aps", key, values={"policy_tag": "hall"})
    assert job["message"] == "Applied and confirmed on the controller."
    found = page.view()
    assert found["uses"]["wlans"]["hall"] == 1 == found["uses"]["policies"]["hall"]
    assert page.done("aps", "02:00:00:0a:00:02", restart=True)["message"].startswith(
        "The controller took the restart."
    )
    assert page.box.restarted == ["AP-North-2"]


def test_saving_to_startup(page):
    page.client.post(
        "/settings/device-writes", json={"enabled": True, "name": "save_startup"}
    )
    assert page.view()["can_save"]
    values = {**GUEST, "description": "x"}
    job = page.done("wlans", "guest", values=values, save=True)
    assert "Saved to the startup" in job["message"] and page.box.saved == 1


def test_a_poller_is_not_trusted(client):
    login(client)
    uid = enroll(client)
    page = Page(client, uid, Controller())
    good = state(page.box)
    for outcome, code in (
        ({"code": "read", "config": None, "settings": {**good, "x": 1}}, "unreadable"),
        ({"code": "read", "config": None, "settings": None}, "unreadable"),
        ({"code": "read", "config": None, "settings": good}, "read"),
    ):
        client.post(page.url + "/read").raise_for_status()
        assert port_config.take_local("local")
        port_config.finish_local(uid, outcome)
        assert page.view()["job"]["code"] == code
    assert page.view()["state"] == good


def test_confirmed_but_not_read_again(page):
    page.go("wlans", "guest", values={**GUEST, "description": "x"})
    assert port_config.take_local("local")
    uid = page.url.split("/")[2]
    outcome = {"code": "applied", "config": None, "settings": None}
    port_config.finish_local(uid, outcome)
    found = page.view()
    assert found["job"]["code"] == "applied" and found["state"]


def test_a_second_administrator(team):  # noqa: F811
    page = Page(team, enroll(team), Controller())
    page.read()
    page.allow()
    values = {**GUEST, "key": SECRET + "9"}
    asked = page.go("wlans", "guest", values=values)
    assert asked["asked"] and not work(page.box)
    (row,) = requests(team)
    assert row["kind"] == "wireless" and row["title"] == "Change Wi-Fi network guest"
    assert SECRET not in json.dumps(row) and row["warnings"]
    with db.engine.connect() as c:
        assert SECRET not in str(db.run(c, "SELECT * FROM change_requests").all())
    assert answer(team, "second", row["id"]).is_success
    assert work(page.box)
    assert page.box.entry("wlan-cfg-entry", "guest")["psk"] == SECRET + "9"
    (row,) = requests(team)
    assert row["state"] == "done"


def test_approved_after_the_controller_became_read_only(team):  # noqa: F811
    page = Page(team, enroll(team), Controller())
    page.read()
    page.allow()
    page.go("wlans", "guest", values={**GUEST, "ssid": "V"})
    page.allow(False)
    (row,) = requests(team)
    answer(team, "second", row["id"])
    (row,) = requests(team)
    assert row["state"] == "failed" and "read-only" in row["result"]
    assert not work(page.box)


def test_who_may_open_it(page):
    client = page.client
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO users(name,digest,role) VALUES('looker',:d,'viewer')",
            d=db.digest("only-for-testing"),
        )
        db.run(
            c,
            "INSERT INTO memberships(username,tenant,role) VALUES('looker','default','viewer')",
        )
    login(client, "looker")
    found = page.view()
    assert found["blocked"] and found["state"] is None
    assert client.post(page.url + "/read").status_code == 403
    assert page.allow().status_code == 403
    assert page.ask("wlans", "guest", values=GUEST).status_code == 403
    assert client.get("/devices/unknown/wireless-config").status_code == 404


def test_another_site_starts_read_only(page):
    uid = page.url.split("/")[2]
    client = page.client
    reply = client.post("/sites", json={"name": "other"})
    assert reply.is_success, reply.text
    moved = client.post(f"/devices/{uid}/site", json={"name": "other"})
    assert moved.is_success, moved.text
    assert not page.view()["access"]


def test_older_releases(client):
    login(client)
    page = Page(client, enroll(client, release="17.3"), Controller("17.3"))
    page.read()
    page.allow()
    assert not page.view()["six"]
    radios = [{"slot": 2, "enabled": True, "channel": 53, "power": "auto"}]
    reply = page.ask("aps", "02:00:00:0a:00:01", values={"radios": radios})
    assert "17.12" in reply.json()["detail"]
    values = {"rf24": "default_rf_24gh", "rf5": "dense-5", "rf6": "x"}
    assert "no 6 GHz" in page.ask("rf_tags", "dense", values=values).json()["detail"]
