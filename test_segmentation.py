"""Security › Segmentation (segmentation.py): what each network is for, whether it can reach
servers, and the rules that close a gap. Simulated firewalls and switches, nothing captured
from a device, documentation and private addresses only."""

import json

import pytest

import db
import firewall_rules
import segmentation as seg
from test_app import login
from test_firewall_rules import collect, policy

SITE = "HQ"
NETS = {
    "GUEST_WIFI": ("10.0.30.0/24", 30),
    "CCTV": ("10.0.40.0/24", 40),
    "Voice": ("10.0.50.0/24", 50),
    "Servers": ("10.0.10.0/24", 10),
    "Users": ("10.0.20.0/24", 20),
}
GUEST, CCTV, VOICE, SERVERS, USERS = (NETS[n][0] for n in NETS)
OBJECTS = {
    "cmdb/firewall/address": [
        {"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0"},
        {"name": "guests", "type": "ipmask", "subnet": "10.0.30.0 255.255.255.0"},
        {"name": "servers", "type": "ipmask", "subnet": "10.0.10.0 255.255.255.0"},
        {"name": "nvr", "type": "ipmask", "subnet": "10.0.10.20 255.255.255.255"},
        {"name": "land", "type": "geography", "country": "NL"},
        {"name": "host", "type": "fqdn", "fqdn": "files.example"},
    ],
    "cmdb/system/zone": [],
}


@pytest.fixture(autouse=True)
def fresh():
    seg._kept.clear()


def add(table, **row):
    with db.engine.begin() as c:
        db.run(c, f"INSERT INTO {table}({','.join(row)}) VALUES({','.join(':' + k for k in row)})", **row)  # fmt: skip


def route(prefix, port=None, hop=None, kind="Connected", vrf="default"):
    return {"vrf": vrf, "prefix": prefix, "next_hop": hop, "interface": port, "protocol": kind}  # fmt: skip


def subnets(*names):
    for name in names or NETS:
        prefix, vlan = NETS[name]
        gateway = prefix.replace(".0/24", ".1")
        add("ipam_subnets", id=name, tenant="default", site=SITE, prefix=prefix, name=name, vlan=vlan, gateway=gateway, source="manual", created=1)  # fmt: skip


def machine(name, platform, address, rows, stamp=None):
    uid = f"{name:0<24}"[:24]
    seg._parsed.clear()  # The backups of an earlier test have the same ids.
    with db.engine.begin() as c:
        db.run(c, """INSERT INTO devices(id,name,address,site,platform,secret,due,tenant,collector)
            VALUES(:i,:n,:a,:s,:p,'x',0,'default','local')""", i=uid, n=name, a=address, s=SITE, p=platform)  # fmt: skip
    if rows is not None:
        add("routing_views", device=uid, stamp=stamp or db.now(), current_view=json.dumps({"IPv4": rows}))  # fmt: skip
    return uid


def rules(uid, policies, zones=None, **extra):
    data = collect(policies, extra={**OBJECTS, **({"cmdb/system/zone": zones} if zones is not None else {}), **extra})  # fmt: skip
    with db.engine.begin() as c:
        db.run(c, "DELETE FROM firewall_rules WHERE device=:d", d=uid)
        firewall_rules.sync(c, {"id": uid}, data, {}, db.now())


def local(names):
    """Connected networks with the firewall's own address in each."""
    out = []
    for name in names:
        prefix, vlan = NETS[name]
        out += [route(prefix, f"vlan{vlan}"), route(prefix.replace(".0/24", ".1/32"), f"vlan{vlan}", kind="Local")]  # fmt: skip
    return out


def between(number, one, other, **more):
    return policy(number, srcintf=(one,), dstintf=(other,), **more)


@pytest.fixture
def hq(client):
    login(client)
    assert client.post("/sites", json={"name": SITE}).is_success
    return client


@pytest.fixture
def gate(hq):
    subnets()
    uid = machine("edge", "fortigate", "10.0.10.1", [*local(NETS), route("0.0.0.0/0", "wan1", "192.0.2.1", "Static")])  # fmt: skip
    rules(uid, [])
    return uid


def report(client, site=SITE):
    answer = client.get("/segmentation", params={"site": site})
    assert answer.status_code == 200, answer.text
    return answer.json()["sites"][0]


def check(client, source=GUEST, target=SERVERS):
    return next(x for x in report(client)["checks"] if (x["source"], x["target"]) == (source, target))  # fmt: skip


# ------------------------------------------------------------ what a network is for


@pytest.mark.parametrize(
    "name,role",
    [
        ("GUEST_WIFI", "guest"), ("Guest-WLAN", "guest"), ("VLAN30 gasten", "guest"), ("BYOD", "guest"),
        ("CCTV", "camera"), ("IP Cameras", "camera"), ("Server room cameras", "camera"),
        ("Voice", "phone"), ("VoIP phones", "phone"), ("SERVERS", "server"), ("Data center", "server"),
        ("mgmt", "management"), ("Printers", "iot"), ("Users", "office"), ("Corp", "office"),
        ("stratum-quarantine-vlan", "quarantine"), ("Untrusted", "untrusted"), ("DMZ1", "dmz"), ("DMZ servers", "dmz"),
        ("POS", "payment"), ("SCADA", "industrial"), ("Test servers", "lab"), ("WAN2", "transit"), ("Transit-Core", "transit"),
        ("SQL servers", "database"), ("Backup", "storage"), ("App servers", "application"), ("SSL-VPN", "remote"),
        ("Campus", None), ("Position", None), ("Robots", None), ("Scampi", None), ("", None), (None, None),
    ],
)  # fmt: skip
def test_the_name_says_what_a_network_is_for(name, role):
    assert seg.role_of(name) == role


def test_devices_say_it_when_the_name_does_not(hq):
    for n, vendor in enumerate(("ac:cc:8e", "44:19:b6", "3c:ef:8c"), 5):
        add("ip_sightings", tenant="default", site=SITE, ip=f"10.0.40.{n}", mac=f"{vendor}:00:00:{n:02}", source="arp", since=1, last_seen=db.now())  # fmt: skip
    add("ipam_subnets", id="x", tenant="default", site=SITE, prefix=CCTV, source="found", created=1)  # fmt: skip
    (room,) = report(hq)["networks"]
    assert (room["role"], room["how"], room["devices"]) == ("camera", "devices", 3)


def test_a_person_can_say_it_and_take_it_back(hq, gate):
    def role():
        return next((n["role"], n["how"]) for n in report(hq)["networks"] if n["prefix"] == USERS)  # fmt: skip

    body = {"site": SITE, "prefix": USERS, "role": "server"}
    assert role() == ("office", "name")
    assert hq.post("/segmentation/role", json=body).status_code == 200
    assert role() == ("server", "person")
    assert hq.post("/segmentation/role", json=body | {"role": ""}).status_code == 200
    assert role() == ("office", "name")
    assert hq.post("/segmentation/role", json=body | {"role": "x"}).status_code == 422
    assert hq.post("/segmentation/role", json=body | {"prefix": "10.9.9.0/24"}).status_code == 404  # fmt: skip


# ------------------------------------------------------------ FortiGate rules


def test_no_rule_means_blocked(hq, gate):
    x = check(hq)
    assert (x["state"], x["severity"], x["why"]) == ("blocked", None, "rules")
    pairs = {(c["source"], c["target"]) for c in report(hq)["checks"]}
    assert pairs == {(GUEST, SERVERS), (GUEST, USERS), (CCTV, SERVERS), (VOICE, SERVERS)}  # fmt: skip


@pytest.mark.parametrize(
    "found,state,severity",
    [
        ([between(1, "vlan30", "vlan10")], "open", "high"),
        ([policy(1, srcintf=("any",), dstintf=("any",))], "open", "high"),
        ([between(1, "vlan30", "vlan10", action="deny"), between(2, "vlan30", "vlan10")], "blocked", None),
        ([between(1, "vlan30", "wan1")], "blocked", None),
        ([between(1, "vlan30", "vlan10", status="disable")], "blocked", None),
        ([between(1, "vlan30", "vlan10", service=("HTTPS",))], "partly", "low"),
        ([between(1, "vlan30", "vlan10", service=("SSH",))], "partly", "medium"),
        ([between(1, "vlan30", "vlan10", service=("DNS",))], "needed", None),
        ([between(1, "vlan30", "vlan10", service=("ALL_ICMP",))], "needed", None),
        # Only one server, and the block for the rest behind it.
        ([between(1, "vlan30", "vlan10", dstaddr=("nvr",)), between(2, "vlan30", "vlan10", action="deny")], "partly", "medium"),
        # A country is never a network of the site. A name can be.
        ([between(1, "vlan30", "vlan10", srcaddr=("land",))], "blocked", None),
        ([between(1, "vlan30", "vlan10", dstaddr=("host",))], "partly", "medium"),
        ([between(1, "vlan30", "vlan10", groups=("staff",))], "partly", "medium"),
        ([between(1, "vlan30", "vlan10", schedule="nights")], "partly", "medium"),
        # A block that holds only at night leaves it open.
        ([between(1, "vlan30", "vlan10", action="deny", schedule="nights"), between(2, "vlan30", "vlan10")], "open", "high"),
        # Everything except the guests, and everything except the servers.
        ([between(1, "vlan30", "vlan10", srcaddr=("guests",), srcaddr_negate="enable")], "blocked", None),
        ([between(1, "vlan30", "vlan10", srcaddr=("servers",), srcaddr_negate="enable")], "open", "high"),
        ([between(1, "vlan30", "vlan10", internet_service="enable", internet_service_name=("Google-DNS",), dstaddr=(), service=())], "blocked", None),
    ],
)  # fmt: skip
def test_policies_decide(hq, gate, found, state, severity):
    rules(gate, found)
    x = check(hq)
    assert (x["state"], x["severity"]) == (state, severity)


def test_the_answer_names_ports_and_the_rule(hq, gate):
    rules(gate, [between(4, "vlan30", "vlan10", service=("Web", "SSH", "DNS"))])
    x = check(hq)
    # DNS is needed and not named.
    assert [p[:3] for p in x["opened"]] == [["tcp", 22, 22], ["tcp", 80, 80], ["tcp", 443, 443]]  # fmt: skip
    assert x["risky"] == ["SSH"] and x["exact"]
    assert [(r["device"], r["id"], r["rule"], r["name"]) for r in x["by"]] == [("edge", gate, 4, "rule-4")]  # fmt: skip


def test_zones(hq, gate):
    zones = [{"name": "inside", "interface": [{"interface-name": "vlan30"}, {"interface-name": "vlan10"}], "intrazone": "deny"}]  # fmt: skip
    rules(gate, [], zones)
    assert check(hq)["state"] == "blocked"
    rules(gate, [between(1, "inside", "inside")], zones)
    assert check(hq)["state"] == "open"
    lines = hq.get("/segmentation/plan", params={"site": SITE, "source": GUEST, "target": SERVERS}).json()["lines"]  # fmt: skip
    assert 'set srcintf "inside"' in lines and "vlan30" not in lines
    zones[0]["intrazone"] = "allow"
    rules(gate, [], zones)
    x = check(hq)
    assert x["state"] == "open" and "Zone inside" in x["by"][0]["text"]


def test_a_relay_that_reads_no_zones_yet(hq, gate):
    rules(gate, [between(1, "inside", "inside")])
    with db.engine.begin() as c:
        data = json.loads(db.run(c, "SELECT rules FROM firewall_rules").scalar())
        del data["zones"]
        db.run(c, "UPDATE firewall_rules SET rules=:r", r=json.dumps(data))
    x = check(hq)
    assert (x["state"], x["missing"][0]["why"]) == ("unknown", "zones")


# ------------------------------------------------------------ what cannot be known


def test_without_rules_or_routes_nothing_is_called_blocked(hq):
    subnets()
    assert [m["why"] for m in check(hq)["missing"]] == ["gateway"]
    uid = machine("edge", "fortigate", "10.0.10.1", local(NETS))
    assert [m["why"] for m in check(hq)["missing"]] == ["rules"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='panos' WHERE id=:i", i=uid)
    x = check(hq)
    assert (x["state"], x["severity"], x["missing"][0]["why"]) == ("unknown", None, "vendor")  # fmt: skip
    with db.engine.begin() as c:
        db.run(c, "UPDATE routing_views SET stamp=:t", t=db.now() - 3 * seg.DAY)
    assert [m["why"] for m in check(hq)["missing"]] == ["gateway"]


# ------------------------------------------------------------ switches

CONFIG = """hostname core
ip access-list extended GUEST-IN
 10 permit udp any host 10.0.10.5 eq domain
 20 deny ip any 10.0.10.0 0.0.0.255
 30 permit ip any any
interface Vlan30
 ip address 10.0.30.1 255.255.255.0
 ip access-group GUEST-IN in
interface Vlan40
 ip address 10.0.40.1 255.255.255.0
"""


def backup(uid, text, number=1):
    add("config_versions", id=f"v{number}{uid[:8]}", device=uid, stamp=number, digest=str(number), encrypted=db.vault().encrypt(text.encode()).decode())  # fmt: skip
    add("version_sites", version=f"v{number}{uid[:8]}", tenant="default", site=SITE, sequence_no=number)  # fmt: skip


def svis(names):
    return [{**r, "interface": r["interface"].replace("vlan", "Vlan")} for r in local(names)]  # fmt: skip


@pytest.fixture
def core(hq):
    subnets()
    return machine("core", "ios", "10.0.10.1", svis(NETS))


def test_access_lists_of_a_switch(hq, core):
    x = check(hq)
    assert (x["state"], x["missing"][0]["why"]) == ("unknown", "backup")
    backup(core, CONFIG)
    assert check(hq)["state"] == "needed"  # Only DNS to one server.
    x = check(hq, CCTV)
    assert (x["state"], x["severity"], x["by"], x["path"]) == ("open", "high", [], ["core"])  # fmt: skip
    # The newest backup counts.
    backup(core, CONFIG.replace(" 20 deny ip any 10.0.10.0 0.0.0.255\n", ""), 2)
    x = check(hq)
    assert x["state"] == "open"
    assert x["by"][-1]["text"] == "GUEST-IN, entry 30"


def test_a_list_on_the_way_out_counts_too(hq, core):
    backup(core, CONFIG + """ip access-list extended TO-SERVERS
 10 permit tcp any any established
 20 permit tcp any any eq 443
interface Vlan10
 ip access-group TO-SERVERS out
""")  # fmt: skip
    x = check(hq, CCTV)
    assert x["state"] == "partly" and [p[:3] for p in x["opened"]] == [["tcp", 443, 443]]  # fmt: skip


def test_the_way_leads_over_a_switch_to_the_firewall(hq):
    subnets()
    machine("core", "ios", "10.0.99.2", [*svis(["GUEST_WIFI", "CCTV"]), route("10.0.99.0/29", "Vlan99"), route("0.0.0.0/0", None, "10.0.99.1", "Static")])  # fmt: skip
    edge = machine("edge", "fortigate", "10.0.99.1", [*local(["Servers"]), route("10.0.99.0/29", "transit"), route("10.0.99.1/32", "transit", kind="Local"), route("0.0.0.0/0", "wan1", "192.0.2.1", "Static")])  # fmt: skip
    backup("core".ljust(24, "0"), CONFIG)
    rules(edge, [between(1, "transit", "vlan10")])
    x = check(hq, CCTV)
    assert (x["state"], x["path"]) == ("open", ["core", "edge"])
    assert check(hq)["state"] == "needed"  # The switch already stops the rest.
    rules(edge, [])
    assert check(hq, CCTV)["state"] == "blocked"


def test_another_vrf_and_an_unknown_router(hq):
    subnets()
    rows = svis(NETS)
    for r in rows:
        if r["prefix"].startswith("10.0.30"):
            r["vrf"] = "guest"
    uid = machine("core", "ios", "10.0.10.1", rows)
    backup(uid, "hostname core\n")
    x = check(hq)
    assert (x["state"], x["why"]) == ("blocked", "route")
    with db.engine.begin() as c:
        rows.append(route("0.0.0.0/0", None, "10.0.30.254", "Static", "guest"))
        db.run(c, "UPDATE routing_views SET current_view=:v", v=json.dumps({"IPv4": rows}))  # fmt: skip
    x = check(hq)
    assert (x["state"], x["missing"][-1]["why"], x["missing"][-1]["hop"]) == ("unknown", "hop", "10.0.30.254")  # fmt: skip


# ------------------------------------------------------------ connections in use


def flow(client, server, port, ways=(1, 0), age=0, proto=6):
    with db.engine.begin() as c:
        if not db.run(c, "SELECT 1 FROM flow_exporters").first():
            db.run(c, """INSERT INTO flow_exporters(id,tenant,site,address,kind,via,first_seen,last_seen)
                VALUES('x','default',:s,'10.0.10.1','netflow','c',1,:t)""", s=SITE, t=db.now())  # fmt: skip
        for up in ways:
            db.run(c, """INSERT INTO flow_usage(exporter,step,bucket,client,server,proto,port,app,up,in_if,out_if,echo,bytes,packets,flows)
                VALUES('x',3600,:b,:who,:s,:o,:p,'',:u,1,2,0,5000,10,1)""", b=(db.now() // 3600 - age) * 3600, who=client, s=server, o=proto, p=port, u=up)  # fmt: skip


def test_an_answered_connection_proves_a_gap(hq):
    subnets()
    flow("10.0.30.9", "10.0.10.8", 445, ways=(1,))  # Dropped, or never answered.
    flow("10.0.30.9", "10.0.10.5", 53, proto=17)  # DNS is fine.
    x = check(hq)
    assert (x["state"], x["proved"], x["severity"]) == ("unknown", False, None)
    flow("10.0.30.9", "10.0.10.8", 3389)
    x = check(hq)
    assert (x["proved"], x["severity"]) == (True, "high")
    assert next((s["server"], s["port"], s["service"]) for s in x["seen"]) == ("10.0.10.8", 3389, "Remote Desktop")  # fmt: skip


def test_a_gap_that_was_closed_is_not_proved_by_old_connections(hq, gate):
    flow("10.0.30.9", "10.0.10.8", 3389, age=6)
    assert (check(hq)["state"], check(hq)["severity"]) == ("blocked", None)
    flow("10.0.30.9", "10.0.10.8", 445)
    assert check(hq)["severity"] == "high"


def test_servers_in_an_office_network_count_and_cameras_beside_them(hq):
    subnets("GUEST_WIFI", "Users")
    for n in range(3):
        flow(f"10.0.20.{50 + n}", "10.0.20.8", 445)
    add("ip_sightings", tenant="default", site=SITE, ip="10.0.20.77", mac="ac:cc:8e:00:00:01", source="arp", since=1, last_seen=db.now())  # fmt: skip
    found = report(hq)
    room = next(n for n in found["networks"] if n["prefix"] == USERS)
    assert room["role"] == "office" and room["server_count"] == 1
    assert found["mixed"] == [{"room": USERS, "kind": "camera", "count": 1}]
    assert [(x["source"], x["target"]) for x in found["checks"]] == [(GUEST, USERS)]


# ------------------------------------------------------------ the rules to add


def plan(client, source=GUEST, target=SERVERS, **more):
    return client.get("/segmentation/plan", params={"site": SITE, "source": source, "target": target, **more})  # fmt: skip


def applied(lines, before):
    """Put the FortiOS lines into a rule set the way the firewall would."""
    addresses, services, table, item, order = [], [], None, None, list(before)
    for line in lines.splitlines():
        word, *rest = line.replace('"', "").split()
        if word == "config":
            table = rest[-1]
        elif word == "edit":
            item = {"name": rest[0]}
        elif word == "set" and table == "address":
            item |= {"type": "ipmask", "subnet": " ".join(rest[1:])}
        elif word == "set" and table == "custom":
            item |= {"protocol": "TCP/UDP/SCTP", rest[0]: rest[1]}
        elif word == "set":
            item[rest[0]] = tuple(rest[1:]) if rest[0] in ("srcintf", "dstintf", "srcaddr", "dstaddr", "service") else rest[1]  # fmt: skip
        elif word == "next":
            if table == "policy":
                number = int(item.pop("name").split("-")[1])
                assert number not in [p["policyid"] for p in order]
                order.append(policy(number, **{k: v for k, v in item.items() if k != "logtraffic"}))  # fmt: skip
            else:
                (addresses if table == "address" else services).append(item)
        elif word == "move":
            moved = next(p for p in order if p["policyid"] == int(rest[0]))
            order.remove(moved)
            order.insert([p["policyid"] for p in order].index(int(rest[2])), moved)
    return order, addresses, services


def test_the_lines_for_a_fortigate_close_the_gap(hq, gate):
    from test_firewall_rules import TABLES

    before = [between(3, "vlan30", "wan1"), policy(7, srcintf=("any",), dstintf=("any",))]  # fmt: skip
    rules(gate, before)
    add("dhcp_servers", id="d", tenant="default", site=SITE, name="dc01", address="10.0.10.5", token_hash="x", token_hint="x", created=1, actor="a", names=4)  # fmt: skip
    flow("10.0.30.9", "10.0.10.8", 445)
    answer = plan(hq).json()
    assert [(r["server"], r["port"], r["keep"]) for r in answer["connections"]] == [("10.0.10.5", 53, True), ("10.0.10.5", 53, True), ("10.0.10.8", 445, False)]  # fmt: skip
    assert answer["device"]["name"] == "edge"

    def then(text):
        order, addresses, services = applied(text, before)
        rules(gate, order, **{
            "cmdb/firewall/address": OBJECTS["cmdb/firewall/address"] + addresses,
            "cmdb/firewall.service/custom": TABLES["cmdb/firewall.service/custom"] + services,
        })  # fmt: skip
        return check(hq)

    x = then(answer["lines"])
    assert x["state"] == "needed" and check(hq, CCTV)["state"] == "open"
    # The file server stays reachable when somebody ticks it.
    rules(gate, before)
    kept = plan(hq, keep="10.0.10.8|tcp|445").json()
    assert "seg-tcp-445" in kept["lines"] and "seg-udp-53" not in kept["lines"]
    x = then(kept["lines"])
    assert (x["state"], [p[:3] for p in x["opened"]]) == ("partly", [["tcp", 445, 445]])


def test_a_rule_that_allows_only_dns_stays_above_the_block(hq, gate):
    rules(gate, [between(2, "vlan30", "vlan10", service=("DNS",)), policy(7, srcintf=("any",), dstintf=("any",))])  # fmt: skip
    answer = plan(hq).json()
    assert "move 8 before 7" in answer["lines"]
    assert any(n.startswith("Left as it is") for n in answer["notes"])


@pytest.mark.parametrize("own", [True, False])
def test_the_lines_for_a_switch_close_the_gap(hq, core, own):
    import acl

    text = CONFIG.replace(" 20 deny ip any 10.0.10.0 0.0.0.255\n", "")
    backup(core, text)
    source = GUEST if own else CCTV
    assert check(hq, source)["state"] == "open"
    answer = plan(hq, source).json()
    lines = answer["lines"].splitlines()
    assert any("established" in x for x in lines)
    if own:
        # Between entry 10 and entry 30, into the list that is there.
        assert lines[0].endswith("GUEST-IN") and "access-group" not in answer["lines"]
        new = [x for x in lines if x[:1] == " "]
        assert all(10 < int(x.split()[0]) < 30 for x in new)
        text = text.replace(" 30 permit", "\n".join(new) + "\n 30 permit")
    else:
        assert (
            "SEG-VLAN40-IN" in lines[0] and " ip access-group SEG-VLAN40-IN in" in lines
        )
        text += "\n".join(lines) + "\n"
    assert acl.parse("ios", text)
    backup(core, text, 2)
    assert check(hq, source)["state"] in ("blocked", "needed")


# ------------------------------------------------------------ what each kind may reach


def test_every_kind_is_in_the_list_once_and_has_a_guess_or_is_chosen():
    listed = [r for _, group in seg.GROUPS for r in group]
    assert sorted(listed) == sorted(seg.ROLES)
    assert {r for r, _ in seg.WORDS} == set(seg.ROLES) - {"other"}
    assert all(set(kept) <= set(seg.ROLES) for kept in seg.LIMITS.values())


def chosen(client, **roles):
    """The pairs that are checked when networks have these purposes."""
    for name in NETS:
        body = {"site": SITE, "prefix": NETS[name][0], "role": roles.get(name, "other")}
        assert client.post("/segmentation/role", json=body).status_code == 200
    names = {v[0]: k for k, v in NETS.items()}
    return {(names[x["source"]], names[x["target"]]): x for x in report(client)["checks"]}  # fmt: skip


@pytest.mark.parametrize(
    "source,target,severity",
    [
        ("dmz", "database", "high"), ("dmz", "office", "medium"), ("untrusted", "office", "medium"),
        ("untrusted", "application", "high"), ("untrusted", "dmz", None), ("guest", "dmz", None),
        ("guest", "payment", "high"), ("office", "payment", "medium"), ("office", "application", None),
        ("remote", "server", None), ("remote", "payment", "medium"), ("lab", "storage", "medium"),
        ("industrial", "office", "medium"), ("payment", "office", "medium"), ("camera", "storage", "high"),
        ("camera", "office", None), ("quarantine", "office", "high"), ("quarantine", "other", "high"),
        ("quarantine", "guest", "high"), ("quarantine", "transit", None), ("untrusted", "transit", None),
        ("transit", "server", None), ("server", "quarantine", None),
    ],
)  # fmt: skip
def test_what_a_kind_of_network_should_not_reach(hq, gate, source, target, severity):
    rules(gate, [policy(1, srcintf=("any",), dstintf=("any",))])
    found = chosen(hq, Users=source, Servers=target)
    x = found.get(("Users", "Servers"))
    assert (x and x["severity"]) == severity
    if x:
        assert x["state"] == "open"


def test_a_quarantine_may_not_reach_a_network_nobody_described(hq, gate):
    rules(gate, [policy(1, srcintf=("any",), dstintf=("any",), service=("DNS", "SSH"))])
    with db.engine.begin() as c:
        db.run(c, "UPDATE ipam_subnets SET name='' WHERE id='Users'")
    assert hq.post("/segmentation/role", json={"site": SITE, "prefix": GUEST, "role": "quarantine"}).is_success  # fmt: skip
    assert check(hq, GUEST, USERS)["severity"] == "medium"


def test_the_quarantine_network_of_stratum_is_known(hq, gate):
    add("quarantine_networks", id="q", tenant="default", site=SITE, device=gate, name="stratum-quarantine", platform="fortigate", vlan=873, subnet="172.16.213.0/26", link="internal", task="{}", state="ready", created=1, actor="a")  # fmt: skip
    net = next(n for n in report(hq)["networks"] if n["prefix"] == "172.16.213.0/26")
    assert (net["role"], net["how"], net["vlan"]) == ("quarantine", "stratum", 873)
    assert ("172.16.213.0/26", SERVERS) in [(x["source"], x["target"]) for x in report(hq)["checks"]]  # fmt: skip


def test_no_lines_where_there_is_nothing_to_close(hq, gate):
    assert plan(hq).status_code == 409
    assert plan(hq, target="10.9.9.0/24").status_code == 404
    rules(gate, [between(1, "vlan30", "vlan10")])
    assert hq.get("/segmentation/plan", params={"site": "Elsewhere", "source": GUEST, "target": SERVERS}).status_code == 404  # fmt: skip


# ------------------------------------------------------------ meant to be so, and who sees it


def test_meant_to_be_so_until_more_opens(hq, gate):
    rules(gate, [between(1, "vlan40", "vlan10", service=("SSH",))])
    body = {"site": SITE, "source": CCTV, "target": SERVERS, "note": "Recorder"}
    assert len(hq.get("/segmentation/summary").json()["alerts"]) == 1
    assert hq.post("/segmentation/accept", json=body).status_code == 200
    assert check(hq, CCTV)["accepted"]["note"] == "Recorder"
    assert hq.get("/segmentation/summary").json()["alerts"] == []
    rules(gate, [between(1, "vlan40", "vlan10", service=("SSH", "HTTP"))])
    assert check(hq, CCTV)["accepted"] is None
    hq.post("/segmentation/accept", json=body)
    assert hq.post("/segmentation/accept", json=body | {"accept": False}).status_code == 200  # fmt: skip
    assert check(hq, CCTV)["accepted"] is None
    with db.engine.connect() as c:
        logged = db.run(c, "SELECT action FROM audit").scalars().all()
    assert "accept open networks" in logged


def test_the_summary_of_every_site(hq, gate):
    rules(gate, [policy(1, srcintf=("any",), dstintf=("any",))])
    found = hq.get("/segmentation/summary").json()
    assert (found["checked"], found["unknown"], len(found["alerts"])) == (4, 0, 4)
    alert = next(a for a in found["alerts"] if a["item"] == f"{GUEST}>{SERVERS}")
    assert (alert["site"], alert["severity"], alert["source"]) == (SITE, "high", "GUEST_WIFI (VLAN 30)")  # fmt: skip
    assert next(a for a in found["alerts"] if a["item"] == f"{VOICE}>{SERVERS}")["severity"] == "medium"  # fmt: skip
    answer = hq.post("/security-alerts/dismiss", json={"alerts": [{"page": "segmentation", "site": SITE, "item": alert["item"], "severity": "high"}]})  # fmt: skip
    assert answer.is_success, answer.text


def test_only_administrators_of_the_site(hq, gate):
    from fastapi import HTTPException

    admin = {"tenant": "default", "scope": "", "role": "admin", "name": "a", "platform_admin": False}  # fmt: skip
    for user, site, status in (
        ({**admin, "role": "viewer"}, SITE, 403),
        ({**admin, "scope": "Branch"}, SITE, 403),
    ):
        for call in (seg.report, seg.summary):
            with pytest.raises(HTTPException) as e:
                call(user, site)
            assert e.value.status_code == status
        with pytest.raises(HTTPException):
            seg.plan(user, site, GUEST, SERVERS)
        with pytest.raises(HTTPException):
            seg.set_role(user, seg.Purpose(site=site, prefix=GUEST, role="guest"))
        with pytest.raises(HTTPException):
            seg.accept(user, seg.Accept(site=site, source=GUEST, target=SERVERS))
    assert seg.report({**admin, "tenant": "other"}, "")["sites"] == []
    assert seg.report({**admin, "scope": "Branch"}, "")["sites"] == []


def test_a_renamed_site_keeps_what_was_said(hq, gate):
    hq.post(
        "/segmentation/role", json={"site": SITE, "prefix": USERS, "role": "server"}
    )
    with db.engine.begin() as c:
        db.run(c, "UPDATE sites SET name='Main' WHERE name=:s", s=SITE)
        assert db.run(c, "SELECT site FROM segment_roles").scalar() == "Main"
