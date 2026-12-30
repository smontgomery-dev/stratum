"""One end of a site-to-site VPN on a Meraki MX (site_vpn_meraki.py), against the simulated
dashboard of meraki_lab.py and the simulated FortiGate of test_site_vpn.py. Nothing here
was captured from a real one."""

import asyncio
import copy
import json

import pytest

import db
import fortigate_setup as setup
import meraki_lab
import site_vpn
import site_vpn_meraki as mx
import test_site_vpn as two
from meraki_lab import HARBOR, KEY, SUMMIT, WRITE_KEY
from test_meraki_networks import OFFICE, add, fresh, lab, poll_now, sql
from test_site_vpn import pair, post

__all__ = ["fresh", "lab", "pair"]
HOST = "api.meraki.com"
PUBLIC = "198.51.100.10"  # what the lab says of every MX
FULL = {"username": "key", "password": WRITE_KEY}
BILLING = {"peerId": "7001", "name": "Billing provider", "publicIp": "198.51.100.200", "privateSubnets": ["10.99.0.0/24", "10.98.0.0/24"], "secret": "theirs-and-not-ours", "ikeVersion": "1", "ipsecPoliciesPreset": "default (insecure)", "networkTags": ["all"], "network": {"ids": [], "names": []}, "isRouteBased": False}  # fmt: skip


@pytest.fixture
def at(pair, lab, monkeypatch):
    add(pair.client)
    # Only the Meraki organization is polled here, not the two simulated firewalls.
    sql("UPDATE devices SET due=:d WHERE platform<>'meraki'", d=db.now() + 10**6)
    poll_now(pair.client)
    monkeypatch.setattr(mx, "TRANSPORT", lab.transport())
    monkeypatch.setattr(mx.meraki.PACE, "wait", lambda bucket: 0)
    devices = pair.client.get("/inventory").json()["devices"]
    pair.mx = next(d["id"] for d in devices if d["platform"] == "meraki-mx")
    pair.lab = lab
    lab.requests.clear()
    return pair


def want(at, **more):
    return {
        "sides": [
            {"device": at.mx, "link": "wan1", "public": PUBLIC, "networks": ["172.16.5.0/24"]},
            {"device": at.forti, "link": "wan1", "public": two.WAN[two.FORTI], "networks": ["10.1.0.0/24"]},
        ],
        **more,
    }  # fmt: skip


def reviewed(at):
    body = want(at)
    seen = post(at, "/plan", **body)
    assert seen["ready"], seen
    for side, found in zip(body["sides"], seen["sides"], strict=True):
        side["approve"] = found["approve"]
    return seen, post(at, "", **body, name=seen["name"])


def go(at, uid, sign=None):
    for _ in range(10):
        now = post(at, f"/{uid}/step")
        if "need" in now and sign:
            assert now["sides"][now["need"]]["platform"] == "meraki-mx", now
            now = post(at, f"/{uid}/step", sign=sign)
        if now["state"] in ("active", "removed") or "need" in now or now.get("stuck"):
            return now
    raise AssertionError(now)


def writes(lab):
    return [r.url.path.removeprefix("/api/v1") for r in lab.requests if r.method != "GET"]  # fmt: skip


def test_the_list_and_what_an_mx_has(at):
    found = {f["name"]: f for f in at.client.get("/site-vpn").json()["firewalls"]}
    (one,) = [f for f in found.values() if f["platform"] == "meraki-mx"]
    assert one["why"] == "" and one["key"] is True and "sign" not in one
    seen = post(at, "/read", device=at.mx)
    assert seen["links"] == [{"name": "wan1", "address": PUBLIC, "moves": False, "open": False}]  # fmt: skip
    assert seen["networks"] == [{"network": "172.16.5.0/24", "at": "172.16.5.0/24", "ticked": True}]  # fmt: skip
    assert not writes(at.lab)


def test_a_tunnel_from_an_mx_to_a_fortigate(at):
    lab = at.lab
    lab.peers[SUMMIT] = [copy.deepcopy(BILLING)]
    seen, made = reviewed(at)
    name = seen["name"]
    said = " ".join(x["detail"] for x in seen["sides"][0]["lines"])
    assert f"non-Meraki VPN peer {name}" in said and "in the VPN of this MX already" in said  # fmt: skip
    assert not writes(lab)
    # The key Stratum has may only read: nothing is written, and the dialog asks.
    now = go(at, made["id"])
    assert now["need"] == 0 and "may only read" in now["why"], now
    assert lab.peers[SUMMIT] == [BILLING] and not lab.tags
    now = go(at, made["id"], FULL)
    assert now["state"] == "active", now
    theirs, ours = lab.peers[SUMMIT]
    assert theirs == BILLING | {"network": {"ids": []}}, "sent back as it was read"
    applied = {address: t for address, t in at.tasks if t["op"] == "vpn-apply"}
    forti = applied[two.FORTI]
    assert forti["pairs"] == [["172.16.5.0/24", "10.1.0.0/24"]] and forti["dh"] == 14
    assert ours == {"peerId": "8001", "ipsecPoliciesPreset": "custom", "isRouteBased": False, "name": name, "publicIp": two.WAN[two.FORTI], "privateSubnets": ["10.1.0.0/24"], "secret": forti["key"], "ikeVersion": "2", "ipsecPolicies": mx.POLICIES, "networkTags": [name]}  # fmt: skip
    assert lab.tags == {OFFICE: [name]} and OFFICE not in lab.vpn
    row = two.stored()[0]
    assert row["secret"] is None and WRITE_KEY not in json.dumps(dict(row))
    # Whether it is up is a read, which Stratum's own key may do.
    live = post(at, f"/{now['id']}/test")["sides"]
    assert live[0]["state"] == "down" and not live[0]["sign"]
    lab.reachable.add(name)
    assert post(at, f"/{now['id']}/test")["sides"][0]["state"] == "up"
    # Taking it away is a write again.
    post(at, f"/{now['id']}/remove")
    gone = go(at, now["id"])
    assert gone["need"] == 0 and len(lab.peers[SUMMIT]) == 2
    assert go(at, now["id"], FULL)["state"] == "removed"
    assert lab.peers[SUMMIT] == [BILLING | {"network": {"ids": []}}]
    assert lab.tags == {OFFICE: []} and not two.stored()
    assert {r.url.host for r in lab.requests} == {HOST}


def test_when_meraki_saves_something_else_all_of_it_is_taken_back(at):
    lab = at.lab
    lab.peers[SUMMIT] = [copy.deepcopy(BILLING)]
    lab.vpn[OFFICE] = {"mode": "none"}
    seen, made = reviewed(at)
    assert "Turn on site-to-site VPN on this MX, as a hub" in seen["sides"][0]["lines"][1]["detail"]  # fmt: skip
    go(at, made["id"])
    lab.spoil = True
    now = go(at, made["id"], FULL)
    assert now["state"] == "removed" and "the old VPN peers were put back" in now["error"], now  # fmt: skip
    assert lab.peers[SUMMIT][0]["privateSubnets"] == BILLING["privateSubnets"]
    assert len(lab.peers[SUMMIT]) == 1 and lab.tags == {OFFICE: []}
    assert lab.vpn[OFFICE] == {"mode": "none", "hubs": [], "subnets": [{"localSubnet": "172.16.5.0/24", "useVpn": False}]}  # fmt: skip
    assert not two.stored()


def test_an_mx_without_vpn_gets_it(at):
    lab = at.lab
    lab.vpn[OFFICE] = {"mode": "none"}
    _, made = reviewed(at)
    go(at, made["id"])
    assert go(at, made["id"], FULL)["state"] == "active"
    assert lab.vpn[OFFICE] == {"mode": "hub", "hubs": [], "subnets": [{"localSubnet": "172.16.5.0/24", "useVpn": True}]}  # fmt: skip
    assert writes(lab)[-3:] == [f"/networks/{OFFICE}", f"/networks/{OFFICE}/appliance/vpn/siteToSiteVpn", f"/organizations/{SUMMIT}/appliance/vpn/thirdPartyVPNPeers"]  # fmt: skip


def test_two_mx_are_left_to_auto_vpn(at):
    other = add(at.client, network="L_1001", organization=HARBOR, site="Harbor Dental")
    poll_now(at.client, times=2)
    devices = at.client.get("/inventory").json()["devices"]
    second = next(d["id"] for d in devices if d["platform"] == "meraki-mx" and d["id"] != at.mx)  # fmt: skip
    body = want(at)
    body["sides"][1] = {"device": second, "link": "wan1", "public": "198.51.100.11", "networks": ["10.10.1.0/24"]}  # fmt: skip
    r = at.client.post("/site-vpn/plan", json=body)
    assert r.status_code == 422 and "Auto VPN" in r.json()["detail"], (r.text, other)


# ------------------------------------------------------- the dashboard alone


def ask(lab, op, network=OFFICE, organization=SUMMIT, key=WRITE_KEY, **more):
    task = {"op": "vpn-" + op, "name": "st-a-b-0001", "link": "wan1", "public": PUBLIC, "peer": "8.8.4.10", "local": ["172.16.5.0/24"], "remote": ["10.1.0.0/24"], "dh": 14, "key": "k" * 40, "approve": "", **more}  # fmt: skip
    return asyncio.run(mx.run((HOST, organization, network), key, task, lab.transport()))  # fmt: skip


def apply(lab, **more):
    found = ask(lab, "read", **more)
    assert found["status"] == "online", found
    task = {"name": "st-a-b-0001", "link": "wan1", "peer": "8.8.4.10", "local": ["172.16.5.0/24"], "remote": ["10.1.0.0/24"], "dh": 14, **more}  # fmt: skip
    lines = mx.End.lines(found["vpn"], task)
    return ask(lab, "apply", approve=setup.digest(lines), **more)


@pytest.fixture
def fast(monkeypatch):
    monkeypatch.setattr(mx.meraki.PACE, "wait", lambda bucket: 0)
    return meraki_lab.Dashboard()


def test_peers_without_their_keys_are_not_written(fast):
    lab = fast
    lab.peers[SUMMIT] = [copy.deepcopy(BILLING)]
    lab.no_secrets = True
    found = apply(lab)
    assert found["status"] == "error" and "without their keys" in found["reason"]
    assert "took its changes back" in found["reason"] and found["left"] is False
    assert lab.peers[SUMMIT] == [BILLING] and lab.tags == {OFFICE: []}


def test_what_is_in_the_vpn_already_cannot_be_at_the_other_site(fast):
    lab = fast
    lab.peers[SUMMIT] = [BILLING | {"privateSubnets": ["10.1.0.0/16"]}]
    seen = ask(lab, "read")["vpn"]
    with pytest.raises(setup.Problem, match="overlaps 10.1.0.0/16"):
        mx.End.lines(seen, {"name": "st-a-b-0001", "link": "wan1", "peer": "8.8.4.10", "local": ["172.16.5.0/24"], "remote": ["10.1.0.0/24"], "dh": 14})  # fmt: skip
    # Nor a network of another MX of the organization.
    lab.peers[SUMMIT] = []
    seen = ask(lab, "read", network="L_2001", organization="100002")["vpn"]
    assert "used 192.168.1.0/24" in seen["config"]


def test_an_mx_sends_all_its_vpn_networks(fast):
    lab = fast
    seen = ask(lab, "read", network="L_1001", organization=HARBOR)["vpn"]
    assert [x["network"] for x in seen["links"][1:]] == ["10.10.1.0/24", "10.10.20.0/24", "10.10.30.0/24"]  # fmt: skip
    assert seen["routes"] == [{"to": "10.10.90.0/24", "link": mx.OUTSIDE}]
    task = {"name": "st-a-b-0001", "link": "wan1", "peer": "8.8.4.10", "local": ["10.10.1.0/24"], "remote": ["10.1.0.0/24"], "dh": 14}  # fmt: skip
    with pytest.raises(setup.Problem, match=r"Tick 10.10.20.0/24, 10.10.30.0/24 too"):
        mx.End.lines(seen, task)
    every = ["10.10.1.0/24", "10.10.20.0/24", "10.10.30.0/24", "10.10.90.0/24"]
    lines = mx.End.lines(seen, task | {"local": every})
    assert lines[1]["state"] == "change" and "Put 10.10.90.0/24 into the VPN" in lines[1]["detail"]  # fmt: skip
    found = apply(lab, network="L_1001", organization=HARBOR, local=every)
    assert found["status"] == "online", found
    assert all(r["useVpn"] for r in lab.vpn["L_1001"]["subnets"]) and lab.vpn["L_1001"]["mode"] == "hub"  # fmt: skip
    with pytest.raises(setup.Problem, match="has no network 10.77.0.0/24"):
        mx.End.lines(seen, task | {"local": ["10.77.0.0/24"]})


def test_where_it_does_not_start(fast):
    lab = fast
    lab.templates.add(OFFICE)
    assert "configuration template" in ask(lab, "read")["reason"]
    lab.templates.clear()
    found = ask(lab, "read", key="somebody-elses", sign=["key", "wrong-key"])
    assert site_vpn._refused(found) and found["left"] is False
    found = apply(lab, key=KEY)
    assert found["reason"] == mx.READ_ONLY and found["left"] is False
    assert site_vpn._refused(found) and not lab.tags and not lab.peers
    assert ask(lab, "state")["setup"][0]["detail"] == "gone"
    assert "Nothing of this tunnel" in ask(lab, "remove")["setup"][0]["detail"]
    assert apply(lab)["status"] == "online"
    with pytest.raises(setup.Problem, match="already a tunnel"):
        apply(lab)
