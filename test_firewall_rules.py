"""Firewall rules to clean up: reading FortiGate policies, comparing them, remembering
when each was used and what the page answers. Addresses are documentation ranges, names
are made up, and answers follow Fortinet's documents, not captures."""

import asyncio
import json
import time

import httpx
import pytest

import db
import drivers
import firewall_rules as fr
import offboard
import poll
import remote_results
from test_firewall_vendors import TOKEN, Session, fortigate
from test_vpn_clients import SITE, enroll, site_with_firewall

HOST = "192.0.2.92"
DAY = 86400


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    drivers._rules_read.clear()


def firewall(client, name="edge", address="192.0.2.95"):
    if name == "edge":
        site_with_firewall(client)
    return enroll(client, "fortigate", address, name)


def names(*values):
    return [{"name": v, "q_origin_key": v} for v in values]


def policy(number, **more):
    """A policy as FortiOS returns it: LAN to internet, everything, unless told."""
    row = {
        "policyid": number,
        "uuid": f"00000000-0000-51ef-0000-{number:012d}",
        "name": f"rule-{number}",
        "status": "enable",
        "srcintf": names("internal"),
        "dstintf": names("wan1"),
        "srcaddr": names("all"),
        "dstaddr": names("all"),
        "srcaddr6": [],
        "dstaddr6": [],
        "service": names("ALL"),
        "schedule": "always",
        "action": "accept",
        "groups": [],
        "users": [],
        "internet-service": "disable",
        "geoip-match": "physical-location",
        "tos-mask": "0x00",
        "vlan-filter": "",
        "reputation-minimum": 0,
        "reputation-direction": "destination",
        "ztna-status": "disable",
        "comments": "",
        "logtraffic": "utm",
    }
    for key, value in more.items():
        key = key.replace("_", "-")
        row[key] = names(*value) if isinstance(value, tuple) else value
    return row


TABLES = {
    "cmdb/firewall/address": [
        {"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"},
        {"name": "office", "type": "ipmask", "subnet": "10.1.0.0 255.255.0.0"},
        {"name": "desk", "type": "ipmask", "subnet": "10.1.2.0 255.255.255.0"},
        {"name": "low", "type": "iprange", "start-ip": "10.1.2.0", "end-ip": "10.1.2.127"},
        {"name": "high", "type": "iprange", "start-ip": "10.1.2.128", "end-ip": "10.1.2.255"},
        {"name": "server", "type": "ipmask", "subnet": "10.9.0.10 255.255.255.255"},
        {"name": "vendor", "type": "fqdn", "fqdn": "vendor.example"},
        {"name": "land", "type": "geography", "country": "NL"},
    ],
    "cmdb/firewall/address6": [{"name": "all", "ip6": "::/0"}, {"name": "v6", "ip6": "2001:db8::/32"}],
    "cmdb/firewall/addrgrp": [
        {"name": "halves", "member": names("low", "high"), "exclude": "disable"},
        {"name": "mixed", "member": names("halves", "vendor"), "exclude": "disable"},
        {"name": "loop", "member": names("loop", "desk"), "exclude": "disable"},
        {"name": "without", "member": names("office"), "exclude": "enable", "exclude-member": names("desk")},
    ],
    "cmdb/firewall/vip": [
        {"name": "web", "type": "static-nat", "portforward": "enable", "protocol": "tcp", "extport": "443", "mappedport": "443"},
        {"name": "rdp", "type": "static-nat", "portforward": "enable", "protocol": "tcp", "extport": "13389", "mappedport": "3389"},
        {"name": "whole", "type": "static-nat", "portforward": "disable"},
        {"name": "fenced", "type": "static-nat", "portforward": "disable", "src-filter": [{"range": "198.51.100.0/24"}]},
    ],
    "cmdb/firewall.service/custom": [
        {"name": "ALL", "protocol": "IP", "protocol-number": 0},
        {"name": "ALL_TCP", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "1-65535"},
        {"name": "HTTPS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "443"},
        {"name": "HTTP", "protocol": "TCP/UDP/UDP-Lite/SCTP", "tcp-portrange": "80"},
        {"name": "SSH", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "22"},
        {"name": "DNS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "53", "udp-portrange": "53"},
        {"name": "PING", "protocol": "ICMP", "icmptype": 8, "icmpcode": ""},
        {"name": "ALL_ICMP", "protocol": "ICMP", "icmptype": "", "icmpcode": ""},
        {"name": "NARROW", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "443:1024-2000"},
    ],
    "cmdb/firewall.service/group": [{"name": "Web", "member": names("HTTP", "HTTPS")}],
    "cmdb/system/interface": [{"name": "wan1", "role": "wan"}, {"name": "internal", "role": "lan"}, {"name": "dmz", "role": "dmz"}],
    "cmdb/system/sdwan/zone": [{"name": "uplinks"}],
    "cmdb/system/zone": [{"name": "outside", "interface": [{"interface-name": "wan1"}]}],
}  # fmt: skip


def fortios(policies, stats=None, *, refused=(), extra=None, seen=None, own="root"):
    tables = {**TABLES, **(extra or {}), "cmdb/firewall/policy": policies}
    tables["monitor/firewall/policy"] = stats or []

    def respond(request):
        if seen is not None:
            seen.append(request)
        path = request.url.path.removeprefix("/api/v2/")
        if path in refused:
            return httpx.Response(403)
        if path not in tables:
            return httpx.Response(404)
        body = {"status": "success", "vdom": own, "results": tables[path]}
        return httpx.Response(200, json=[body] if "vdom" in request.url.params else body)  # fmt: skip

    return httpx.MockTransport(respond)


def collect(policies, stats=None, **more):
    found = asyncio.run(
        drivers.FortiRules(fortios(policies, stats, **more)).collect(
            HOST, TOKEN, 443, None
        )
    )
    # What crosses the connector boundary is what the hub works with.
    clean = remote_results.FirewallRules.model_validate(found).model_dump()
    return json.loads(json.dumps(clean))


def findings(*policies, wan=(), **more):
    data = collect(list(policies), **more)
    found = fr.compare(data, wan)
    ids = {fr.key_of(r): r["id"] for r in data["rules"]}
    return {
        ids[k]: [(f["kind"], ids.get(f.get("by"), f.get("why"))) for f in items]
        for k, items in found.items()
    }


def hidden(first, second, **more):
    return [
        by for kind, by in findings(first, second, **more).get(2, []) if kind == "hidden"
    ] == [1]  # fmt: skip


# ------------------------------------------------------------ reading


def test_policies_with_their_counters_and_objects():
    seen = []
    used = db.now() - 40 * DAY
    data = collect(
        [policy(7, srcaddr=("mixed",), service=("Web",), groups=("staff",))],
        [
            {"policyid": 0, "hit_count": 9},
            {"policyid": 7, "hit_count": 12, "bytes": 3400, "active_sessions": 0, "last_used": used, "first_used": used - 5},
        ],
        seen=seen,
    )  # fmt: skip
    (rule,) = data["rules"]
    assert (rule["id"], rule["hits"], rule["last_used"]) == (7, 12, used)
    assert (rule["src"], rule["who"], rule["extras"]) == (["mixed"], ["groups:staff"], {})  # fmt: skip
    # Only what the policy names, through its groups.
    assert {o["name"] for o in data["objects"]} == {"all", "mixed", "halves", "low", "high", "vendor"}  # fmt: skip
    assert {s["name"] for s in data["services"]} == {"Web", "HTTP", "HTTPS"}
    assert ["root", "wan1"] in data["wan"] and ["root", "outside"] in data["wan"]
    # Read only, and the token never in the URL.
    assert {r.method for r in seen} == {"GET"}
    assert not any(TOKEN in str(r.url) for r in seen)


@pytest.mark.parametrize(
    "transport,state",
    [
        (fortios([], refused=("cmdb/firewall/policy",)), "denied"),
        (httpx.MockTransport(lambda r: httpx.Response(401)), "denied"),
        (httpx.MockTransport(lambda r: httpx.Response(404)), "unavailable"),
    ],
)
def test_no_answer_is_not_an_empty_rule_set(transport, state):
    found = asyncio.run(drivers.FortiRules(transport).collect(HOST, TOKEN, 443, None))
    assert (found["state"], found["rules"]) == (state, None)
    remote_results.FirewallRules.model_validate(found)


def test_odd_answers_do_not_break_the_read():
    odd = [{"policyid": "x"}, {"policyid": 3}, policy(4, srcaddr="all", service=[None, 5, {}])]  # fmt: skip
    extra = {
        "cmdb/firewall/address": [{"name": "all"}, {"name": "x", "type": "iprange", "start-ip": "a"}, {"type": "ipmask"}],
        "cmdb/firewall.service/custom": [{"name": "ALL", "protocol": "IP", "protocol-number": "x"}],
    }  # fmt: skip
    data = collect(odd, extra=extra)
    assert [r["id"] for r in data["rules"]] == [3, 4]
    fr.compare(data)


def polled(transport, token=TOKEN):
    driver = drivers.SnmpFirewall()
    driver.api_transport, driver.host = transport, HOST
    driver.rest = (token, 443, None) if token else None
    return remote_results.normalize(
        asyncio.run(driver.read(Session(fortigate()))), "fortigate"
    )


def test_a_poll_reads_the_policies_every_half_hour_and_again_after_a_failure(monkeypatch):  # fmt: skip
    api = fortios([policy(1)])
    assert polled(api)["_rules"]["state"] == "ok"
    assert "_rules" not in polled(api)
    clock = time.monotonic() + drivers.RULES_EVERY
    monkeypatch.setitem(drivers._rules_read, HOST, clock - 2 * drivers.RULES_EVERY)
    assert polled(fortios([], refused=("cmdb/firewall/policy",)))["_rules"]["state"] == "denied"  # fmt: skip
    assert polled(api)["_rules"]["state"] == "ok"  # The next poll, not half an hour on.


def test_a_poll_without_a_token_says_so():
    assert polled(fortios([]), token=None)["_rules"]["state"] == "no_key"


def test_a_device_test_never_captures_a_rule_set():
    marker = drivers.RECORDER.set(object())
    try:
        assert not drivers.rules_due(HOST)
    finally:
        drivers.RECORDER.reset(marker)


# ------------------------------------------------------------ hidden rules


@pytest.mark.parametrize(
    "first,second",
    [
        ({}, {"srcaddr": ("desk",), "service": ("HTTPS",)}),
        ({"srcaddr": ("office",)}, {"srcaddr": ("desk",)}),
        ({"srcaddr": ("halves",)}, {"srcaddr": ("desk",)}),  # Two ranges make the subnet.
        ({"srcaddr": ("loop",)}, {"srcaddr": ("low",)}),
        ({"srcaddr": ("mixed",)}, {"srcaddr": ("vendor",)}),
        ({}, {"srcaddr": ("vendor",)}),
        ({}, {"srcaddr": ("land",)}),
        ({"service": ("Web",)}, {"service": ("HTTP",)}),
        ({"service": ("ALL_TCP",)}, {"service": ("Web",)}),
        ({"service": ("ALL_ICMP",)}, {"service": ("PING",)}),
        ({"srcintf": ("any",)}, {}),
        ({}, {"groups": ("staff",)}),
        ({"groups": ("staff", "it")}, {"groups": ("staff",)}),
        ({}, {"schedule": "nights"}),
        ({}, {"action": "deny"}),
        ({"action": "deny"}, {}),
        ({"dstaddr": ("web",)}, {"dstaddr": ("web",), "service": ("HTTPS",)}),
        ({}, {"internet_service": "enable", "internet_service_name": ("Microsoft-Office365",), "dstaddr": (), "service": ()}),
        ({"srcaddr": ("desk",), "srcaddr_negate": "enable"}, {"srcaddr": ("desk",), "srcaddr_negate": "enable"}),
        ({"srcaddr6": ("all",), "dstaddr6": ("all",)}, {"srcaddr": (), "dstaddr": (), "srcaddr6": ("v6",), "dstaddr6": ("all",)}),
    ],
)  # fmt: skip
def test_a_rule_behind_a_wider_one_is_hidden(first, second):
    assert hidden(policy(1, **first), policy(2, **second))


@pytest.mark.parametrize(
    "first,second",
    [
        ({"srcaddr": ("desk",)}, {}),
        ({"srcaddr": ("low",)}, {"srcaddr": ("desk",)}),
        ({"srcaddr": ("vendor",)}, {"srcaddr": ("server",)}),
        ({"srcaddr": ("land",)}, {"srcaddr": ("desk",)}),
        ({"srcaddr": ("without",)}, {"srcaddr": ("desk",)}),  # A group with exclusions.
        ({"srcaddr": ("desk",), "srcaddr_negate": "enable"}, {"srcaddr": ("desk",)}),
        ({"srcaddr": ("office",)}, {"srcaddr": ("desk",), "srcaddr_negate": "enable"}),
        ({"srcaddr": ("gone",)}, {"srcaddr": ("desk",)}),
        ({"service": ("HTTPS",)}, {"service": ("Web",)}),
        ({"service": ("NARROW",)}, {"service": ("HTTPS",)}),
        ({"service": ("PING",)}, {"service": ("ALL_ICMP",)}),
        ({"service": ("ALL_TCP",)}, {"service": ("DNS",)}),  # It also needs UDP.
        ({"srcintf": ("dmz",)}, {}),
        ({}, {"srcintf": ("any",)}),
        ({"groups": ("staff",)}, {}),  # Others fall through to the second rule.
        ({"groups": ("staff",)}, {"groups": ("staff", "it")}),
        ({"schedule": "nights"}, {}),
        ({"status": "disable"}, {}),
        ({}, {"dstaddr": ("web",)}),  # "all" does not match a virtual IP.
        ({"action": "deny"}, {"dstaddr": ("web",)}),
        ({"ztna_status": "enable"}, {}),
        ({"geoip_match": "registered-location"}, {}),
        ({"src_vendor_mac": [{"id": 9}]}, {}),
        ({"policy_expiry": "enable"}, {}),
        ({"action": "ipsec"}, {}),
        ({"internet_service": "enable", "internet_service_name": ("A",)}, {}),
        ({"service": ("HTTPS",)}, {"internet_service": "enable", "internet_service_name": ("A",)}),
        ({}, {"srcaddr6": ("all",), "dstaddr6": ("all",)}),  # IPv6 still gets through.
    ],
)  # fmt: skip
def test_a_rule_that_still_matches_something_is_not_hidden(first, second):
    assert not hidden(policy(1, **first), policy(2, **second))


def test_policy_based_vdoms_and_cut_lists_are_left_alone():
    extra = {"cmdb/firewall/security-policy": [{"policyid": 1}]}
    assert findings(policy(1), policy(2), extra=extra) == {}
    data = collect([policy(1), policy(2)])
    data["rules"][1]["whole"] = False
    assert "hidden" not in json.dumps(fr.compare(data))


def test_vdoms_are_compared_apart():
    data = collect([policy(1), policy(2)])
    data["rules"][1]["vdom"] = "guest"
    assert "hidden" not in json.dumps(fr.compare(data))


# ------------------------------------------------------------ too open


@pytest.mark.parametrize(
    "rule,why",
    [
        ({}, "outbound"),
        ({"dstintf": ("uplinks",)}, "outbound"),
        ({"dstintf": ("dmz",)}, "internal"),
        ({"srcaddr": ("desk",)}, None),
        ({"service": ("Web",)}, None),
        ({"action": "deny"}, None),
        ({"status": "disable"}, None),
        ({"srcintf": ("wan1",), "dstintf": ("internal",)}, "internet_all"),
        ({"srcintf": ("outside",), "dstintf": ("internal",), "dstaddr": ("whole",)}, "internet_all"),
        ({"srcintf": ("any",), "dstintf": ("any",)}, "internet_all"),
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "dstaddr": ("whole",), "service": ("SSH",)}, "internet_risky"),
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "dstaddr": ("rdp",)}, "internet_risky"),
        # Forwarding one harmless port is that port only, whatever the service says.
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "dstaddr": ("web",)}, None),
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "dstaddr": ("whole",), "service": ("HTTPS",)}, None),
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "dstaddr": ("fenced",)}, None),
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "service": ("HTTPS",)}, "internet_anywhere"),
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "srcaddr": ("land",)}, None),
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "srcaddr": ("land",), "srcaddr_negate": "enable"}, "internet_all"),
        ({"srcintf": ("wan1",), "dstintf": ("internal",), "groups": ("staff",)}, None),
        ({"srcaddr": ("desk",), "srcaddr6": ("all",), "dstaddr6": ("v6",), "dstintf": ("dmz",)}, None),
    ],
)  # fmt: skip
def test_what_counts_as_too_open(rule, why):
    found = findings(policy(1, **rule)).get(1, [])
    assert found == ([("open", why)] if why else [])


def test_the_internet_link_of_the_poll_counts_without_a_role():
    rule = policy(1, srcintf=("port9",), dstintf=("internal",))
    assert findings(rule) == {1: [("open", "internal")]}
    assert findings(rule, wan=["port9"]) == {1: [("open", "internet_all")]}


# ------------------------------------------------------------ use, over time


def counted(number, hits, last=None, **more):
    return {"policyid": number, "hit_count": hits, "bytes": 0, "active_sessions": 0, "last_used": last, **more}  # fmt: skip


def synced(uid, t, policies, stats, uptime=400 * DAY, **more):
    report = collect(policies, stats, **more)
    with db.engine.begin() as c:
        device = db.run(c, "SELECT id,tenant,site FROM devices WHERE id=:i", i=uid)
        fr.sync(c, dict(device.mappings().first()), report, {"uptime_seconds": uptime}, t)  # fmt: skip


def kinds(client, days=90):
    data = client.get("/firewall-rules", params={"days": days}).json()
    return {r["id"]: [f["kind"] for f in r["findings"]] for r in data["rules"] if r["findings"]}  # fmt: skip


NARROW = {"srcaddr": ("desk",), "service": ("HTTPS",)}


def test_a_rule_is_unused_after_the_chosen_time(client):
    uid, t = firewall(client), db.now()
    rules = [policy(1, **NARROW), policy(2, srcaddr=("server",))]
    synced(uid, t - 100 * DAY, rules, [counted(1, 5, t - 300 * DAY), counted(2, 0)])
    synced(uid, t, rules, [counted(1, 5, t - 300 * DAY), counted(2, 0)])
    assert kinds(client) == {1: ["unused"], 2: ["unused"]}
    # The last use proves 300 days. The other was watched for 100.
    assert kinds(client, 180) == {1: ["unused"]}
    synced(uid, t, rules, [counted(1, 5, t - 300 * DAY), counted(2, 1, t - 60)])
    assert kinds(client) == {1: ["unused"]}


def test_a_new_firewall_does_not_call_rules_unused(client):
    uid, t = firewall(client), db.now()
    synced(uid, t, [policy(1, **NARROW)], [counted(1, 0)])
    page = client.get("/firewall-rules").json()
    assert page["rules"] == []
    assert page["firewalls"][0]["waiting"] == 1


def test_a_restart_that_clears_the_counters_keeps_the_last_use(client):
    """A FortiGate without a disk, such as the 60F, starts from zero."""
    uid, t = firewall(client), db.now()
    rules = [policy(1, **NARROW)]
    synced(uid, t - 100 * DAY, rules, [counted(1, 50, t - 101 * DAY)])
    synced(uid, t - 10 * DAY, rules, [counted(1, 51, t - 10 * DAY)])
    synced(uid, t - 10 * DAY + 1800, rules, [counted(1, 0)], uptime=600)
    (rule,) = client.get(f"/firewall-rules/{uid}").json()["rules"]
    assert rule["used"] == t - 10 * DAY and rule["findings"] == []


def test_a_restart_nobody_saw_starts_the_watch_again(client):
    uid, t = firewall(client), db.now()
    rules = [policy(1, **NARROW)]
    synced(uid, t - 200 * DAY, rules, [counted(1, 0)])
    synced(uid, t - 60, rules, [counted(1, 0)], uptime=5 * DAY)
    assert kinds(client, 30) == {}
    # Without a restart in between the counters covered the gap.
    synced(uid, t, rules, [counted(1, 0)], uptime=400 * DAY)
    with db.engine.begin() as c:
        db.run(c, "UPDATE firewall_rule_use SET since=:s", s=t - 200 * DAY)
        db.run(c, "UPDATE firewall_rules SET counted=:s", s=t - 100 * DAY)
    synced(uid, t, rules, [counted(1, 0)], uptime=400 * DAY)
    assert kinds(client, 30) == {1: ["unused"]}


def test_a_changed_or_reenabled_rule_is_watched_from_then(client):
    uid, t = firewall(client), db.now()
    synced(uid, t - 200 * DAY, [policy(1, **NARROW)], [counted(1, 0)])
    synced(uid, t - 20 * DAY, [policy(1, srcaddr=("server",))], [counted(1, 0)])
    assert kinds(client, 30) == {}
    synced(uid, t - 19 * DAY, [policy(1, status="disable")], [counted(1, 0)])
    assert kinds(client, 30) == {1: ["disabled"]}


def test_long_sessions_and_missing_counters_are_not_unused(client):
    uid, t = firewall(client), db.now()
    rules = [policy(1, **NARROW)]
    synced(uid, t - 200 * DAY, rules, [counted(1, 1, t - 300 * DAY)])
    synced(uid, t, rules, [counted(1, 1, t - 300 * DAY, active_sessions=1)])
    assert kinds(client) == {}
    other = firewall(client, "edge-2", "192.0.2.93")
    synced(other, t, rules, None, refused=("monitor/firewall/policy",))
    page = client.get("/firewall-rules").json()
    assert {f["name"]: f["counted"] for f in page["firewalls"]} == {
        "edge": True,
        "edge-2": False,
    }
    assert page["rules"] == []


def test_a_use_after_the_comparison_disproves_a_hidden_rule(client):
    uid, t = firewall(client), db.now()
    rules = [policy(1, srcaddr=("office",)), policy(2, **NARROW)]
    synced(uid, t - 5 * DAY, rules, [counted(1, 9, t), counted(2, 3, t - 6 * DAY)])
    assert kinds(client) == {2: ["hidden"]}
    synced(uid, t, rules, [counted(1, 9, t), counted(2, 4, t - DAY)])
    assert kinds(client) == {}
    # Moved to another place behind another rule: judged afresh.
    other = [policy(3), policy(2, **NARROW)]
    synced(uid, t, other, [counted(3, 9, t), counted(2, 4, t - DAY)])
    assert kinds(client)[2] == ["hidden"]


def test_a_failed_read_keeps_the_rules_and_says_why(client):
    uid, t = firewall(client), db.now()
    synced(uid, t - 60, [policy(1, status="disable")], [counted(1, 0)])
    synced(uid, t, [], refused=("cmdb/firewall/policy",), stats=None)
    page = client.get("/firewall-rules").json()
    assert page["firewalls"][0]["state"] == "denied"
    assert page["firewalls"][0]["read"] == t - 60
    assert kinds(client) == {1: ["disabled"]}


# ------------------------------------------------------------ the page


def test_a_finding_can_be_kept_until_the_rule_changes(client):
    uid, t = firewall(client), db.now()
    synced(uid, t, [policy(1)], [counted(1, 1, t)])
    (rule,) = client.get("/firewall-rules").json()["rules"]
    path = f"/firewall-rules/{uid}/keep"
    body = {"rule": rule["key"], "kind": "open", "note": "Guests\n need it"}
    assert client.post(path, json=body).status_code == 200
    page = client.get("/firewall-rules").json()
    assert page["counts"]["all"] == 0
    assert page["rules"][0]["kept"][0]["note"] == "Guests need it"
    assert client.post(path, json={**body, "keep": False}).status_code == 200
    assert kinds(client) == {1: ["open"]}
    client.post(path, json=body)
    # Renaming it changes nothing. Another source does.
    synced(uid, t, [policy(1, name="new name")], [counted(1, 1, t)])
    assert kinds(client) == {}
    synced(uid, t, [policy(1, srcintf=("dmz",))], [counted(1, 1, t)])
    assert kinds(client) == {1: ["open"]}
    assert client.post(path, json={**body, "rule": "root/none"}).status_code == 404
    with db.engine.connect() as c:
        actions = [r.action for r in db.run(c, "SELECT action FROM audit")]
    assert "keep firewall rule" in actions and "review firewall rule again" in actions


def test_the_list_keeps_the_order_and_gives_commands(client):
    uid, t = firewall(client), db.now()
    synced(uid, t, [policy(5, **NARROW), policy(2)], [counted(5, 1, t), counted(2, 1, t)])  # fmt: skip
    page = client.get(f"/firewall-rules/{uid}").json()
    assert [(r["place"], r["id"]) for r in page["rules"]] == [(1, 5), (2, 2)]
    assert page["rules"][0]["commands"].split("\n") == [
        "config firewall policy",
        "    edit 5",
        "        set status disable",
        "    next",
        "end",
    ]
    assert client.get(f"/firewall-rules/{uid}?days=7").status_code == 422
    assert client.get("/firewall-rules/none").status_code == 404


def test_commands_enter_the_vdom():
    rule = {"id": 5, "vdom": "guest"}
    assert fr._commands(rule, True).startswith("config vdom\nedit guest\nconfig firewall policy")  # fmt: skip
    assert fr._commands({**rule, "vdom": "a\nend"}, True) is None


def test_a_poll_reaches_the_page_and_leaves_no_rules_in_the_device(client):
    uid = firewall(client)
    clean = polled(fortios([policy(1, name="secret-project", status="disable")]))
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET lease='L' WHERE id=:i", i=uid)
    poll.record({"id": uid, "lease": "L", "platform": "fortigate"}, clean)
    page = client.get("/firewall-rules").json()
    assert page["rules"][0]["name"] == "secret-project"
    with db.engine.connect() as c:
        latest = db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
    assert "secret-project" not in latest and "_rules" not in latest


def test_only_administrators_see_the_rules(client):
    uid = firewall(client)
    body = {"username": "watcher", "password": "only-for-testing", "access": "none"}
    body["sites"] = [{"site": SITE, "privilege": "read"}]
    assert client.post("/members", json=body).is_success
    client.post("/logout")
    client.post("/login", json={k: body[k] for k in ("username", "password")})
    assert client.get("/firewall-rules").status_code == 403
    assert client.get(f"/firewall-rules/{uid}").status_code == 403


def test_removing_the_firewall_removes_its_rules(client):
    uid, t = firewall(client), db.now()
    synced(uid, t, [policy(1)], [counted(1, 1, t)])
    with db.engine.begin() as c:
        offboard.purge(c, uid)
        for table in ("firewall_rules", "firewall_rule_use", "firewall_rule_keeps"):
            assert not db.run(c, f"SELECT COUNT(*) FROM {table}").scalar()


def test_a_large_rule_set_is_compared_quickly():
    rules = [policy(n, srcaddr=(f"h{n}",), service=("HTTPS",)) for n in range(1, 2001)]
    hosts = [
        {"name": f"h{n}", "type": "ipmask", "subnet": f"10.{n // 250}.{n % 250}.0/24"}
        for n in range(1, 2001)
    ]
    data = collect(rules, extra={"cmdb/firewall/address": TABLES["cmdb/firewall/address"] + hosts})  # fmt: skip
    began = time.monotonic()
    assert fr.compare(data) == {}
    assert time.monotonic() - began < 10


def test_a_hidden_rule_is_not_called_unused_as_well(client):
    uid, t = firewall(client), db.now()
    rules = [policy(1, srcaddr=("office",)), policy(2, **NARROW)]
    for at in (t - 100 * DAY, t):
        synced(uid, at, rules, [counted(1, 9, at), counted(2, 0)])
    assert kinds(client) == {2: ["hidden"]}
