"""Security > Exposure scan: the scanner against real local services, the way from the
console through a connector or this server, its boundaries, findings and alerts."""

import asyncio
import datetime
import json
import socket
import ssl
import sys
import threading
import time
import types

import httpx
import pytest

import site_scan_findings as findings
import site_scan_probe as probe
import site_scans
from conftest import site_exchange
from test_app import device, login
from test_connectors import EMPTY, SITE
from test_receiver_ports import paired

ANY = lambda address: True
HOME = (
    "8.8.4.4"  # a public address the tests give the site. Nothing is ever sent to it.
)


def sql(text, **values):
    import db

    with db.engine.begin() as c:
        return db.run(c, text, **values)


# ------------------------------------------------------------------ the scanner


@pytest.fixture
def serve():
    """serve(answer, tls) listens on loopback. answer(what was said) gives the reply;
    a bytes answer is a greeting. Returns the port."""
    socks = []

    def one(conn, answer, tls):
        try:
            conn.settimeout(3)
            if tls:
                conn = tls.wrap_socket(conn, server_side=True)
            if isinstance(answer, bytes):
                conn.sendall(answer)
            else:
                conn.sendall(answer(conn.recv(4096)))
        except OSError:
            pass
        finally:
            conn.close()

    def listen(answer, tls=None):
        sock = socket.create_server(("127.0.0.1", 0))
        socks.append(sock)

        def loop():
            while True:
                try:
                    conn = sock.accept()[0]
                except OSError:
                    return
                threading.Thread(
                    target=one, args=(conn, answer, tls), daemon=True
                ).start()

        threading.Thread(target=loop, daemon=True).start()
        return sock.getsockname()[1]

    yield listen
    for sock in socks:
        sock.close()


def line():
    return probe.Line(probe.Pace(1000, 4, 4, 1, False))


def identified(port, everything=False):
    return asyncio.run(probe.identify(line(), "127.0.0.1", port, everything))


def web(body, *fields, status="200 OK"):
    head = "\r\n".join(["HTTP/1.1 " + status, *fields])
    return lambda said: (head + "\r\n\r\n" + body).encode() if said else b""


def test_a_whole_scan_of_this_computer(serve, monkeypatch):
    ssh = serve(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4\r\n")
    page = serve(
        web(
            "<html><title>Printer\n admin</title><input type='password'>",
            "Server: nginx/1.18.0",
        )
    )
    with socket.create_server(("127.0.0.1", 0)) as s:
        closed = s.getsockname()[1]
    monkeypatch.setattr(probe, "COMMON", (ssh, page, closed))
    monkeypatch.setattr(probe, "KNOCK", (closed,))
    monkeypatch.setattr(probe, "GREETS", {ssh})
    told, found = [], []
    job = {"id": "a", "kind": "network", "networks": ["127.0.0.1/32"], "skip": []}
    scan = probe.Scan(
        job,
        ANY,
        lambda *x: told.append(x),
        found.append,
        line=line(),
        ping=lambda a: None,
        ask=lambda *a: None,
        names=lambda a: "here",
        neighbors=lambda: {"127.0.0.1": "00:11:22:33:44:55"},
    )
    assert asyncio.run(scan.run()) == {"scanned": 1, "cut": False}
    (host,) = found
    assert (host["name"], host["mac"], host["seen"], host["open"]) == (
        "here",
        "00:11:22:33:44:55",
        "refused",
        2,
    )
    by = {s["port"]: s for s in host["services"]}
    assert by[ssh]["banner"] == "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4"
    assert by[page]["http"] == {
        "status": 200,
        "server": "nginx/1.18.0",
        "title": "Printer admin",
        "flags": ["login"],
    }
    assert told[-1] == ("ports", 1, 1)
    # What the probe sends is what the hub takes.
    site_scans.Report.model_validate({"id": "a", "hosts": found, "done": True})


def test_questions_find_services_without_a_password(serve, monkeypatch):
    monkeypatch.setattr(probe, "SMB1", b"smb?")
    search = '{"cluster_name":"x","version":{"lucene_version":"9"}}'
    assert identified(serve(web(search)))["http"]["flags"] == ["elastic", "unlocked"]
    basic = serve(web("", 'WWW-Authenticate: Basic realm="x"', status="401 No"))
    assert identified(basic)["http"]["flags"] == ["basic"]
    assert identified(serve(b"hello there\r\n"), True)["banner"] == "hello there"
    # A silent service is open and nothing more.
    assert set(identified(serve(lambda said: b""))) == {"port", "proto"}
    assert probe.page(b"SSH-2.0") is None and probe.page(b"HTTP/1.1 x\r\n\r\n") is None


def test_tls_and_its_certificate(serve, tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "camera.example")])
    end = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(end - datetime.timedelta(days=9))
        .not_valid_after(end)
        .sign(key, hashes.SHA256())
    )
    file = tmp_path / "own.pem"
    file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(file)
    port = serve(web("<title>x</title>"), context)
    found = asyncio.run(probe.secured(line(), "127.0.0.1", port))
    assert found["http"]["title"] == "x"
    tls = found["tls"]
    assert tls["subject"] == "camera.example" and tls["own"] and not tls["old"]
    assert tls["expires"] == int(end.timestamp())


def test_answers_of_windows_and_udp_services():
    good = bytes(4) + b"\xffSMBr" + bytes(27) + b"\x11\x00\x00"
    assert probe.smb1(good) and not probe.smb1(good[:37] + b"\xff\xff")
    assert not probe.smb1(b"") and not probe.smb1(bytes(4) + b"\xfeSMB" + bytes(40))
    head = bytes.fromhex("030000130ed00000123400")
    assert probe.rdp(head + b"\x03\x00\x08\x00\x05\x00\x00\x00") == "nla"
    assert probe.rdp(head + b"\x02\x00\x08\x00\x00\x00\x00\x00") == "no-nla"
    assert probe.rdp(b"SSH-2.0-abcdefg") is None

    def agent(address, port, packet, wait=0):
        assert port == 161 and b"public" in packet
        ident = packet[packet.index(b"\x02\x04") : packet.index(b"\x02\x04") + 6]
        return b"0x" + ident + probe._DESCR + b"\x04\x09Switch OS"

    assert probe.snmp("192.0.2.1", agent)["banner"] == "Switch OS"
    assert probe.snmp("192.0.2.1", lambda *a: b"\x30\x02") is None

    def dns(bits, answers):
        return lambda a, p, q, wait=0: (
            q[:2] + bytes((0x81, bits, 0, 1, 0, answers)) + bytes(20)
        )

    assert probe.resolver("192.0.2.1", dns(0x80, 1))["flags"] == ["recursion"]
    assert probe.resolver("192.0.2.1", dns(0x85, 0))["flags"] == []
    assert probe.resolver("192.0.2.1", lambda *a: None) is None
    row = b"FILESERVER     \x00\x04\x00"
    said = probe.NETBIOS[:2] + bytes(54) + b"\x01" + row + b"\x00\x11\x22\x33\x44\x55"
    assert probe.netbios("192.0.2.1", lambda *a: said) == (
        "FILESERVER",
        "00:11:22:33:44:55",
    )


class Dumb:
    """A line that remembers every contact."""

    def __init__(self, opened=()):
        self.opened, self.knocked, self.said = set(opened), [], []

    async def turn(self):
        pass

    async def knock(self, address, port):
        self.knocked.append((address, port))
        return True if port in self.opened else None

    async def talk(self, address, port, say=None, **more):
        self.said.append(port)
        if more.get("tls"):
            raise OSError
        return b"", None


def dry(job, opened=(), permitted=ANY, **more):
    dumb, found = Dumb(opened), []
    more = {"ping": lambda a: None, "ask": lambda *a: None, "names": lambda a: None} | more  # fmt: skip
    scan = probe.Scan(job, permitted, lambda *x: None, found.append, line=dumb, neighbors=dict, **more)  # fmt: skip
    return asyncio.run(scan.run()), dumb, found


def test_printers_are_not_written_to_and_machine_controllers_not_touched():
    job = {"id": "a", "kind": "network", "networks": ["192.0.2.8/32"]}
    _, dumb, found = dry(job, {515, 9100, 80}, ping=lambda a: 0.001)
    assert {s["port"] for s in found[0]["services"]} == {80, 515, 9100}
    assert set(dumb.said) == {80}
    ports = {p for _, p in dumb.knocked}
    assert not ports & {102, 502, 1911, 4840, 20000, 44818, 47808}


def test_a_scan_stays_where_it_belongs():
    job = {"id": "a", "kind": "network", "networks": ["192.0.2.0/29"], "skip": ["192.0.2.4/31"]}  # fmt: skip
    end, dumb, found = dry(job)
    assert end["scanned"] == 4 and not found
    assert {a for a, _ in dumb.knocked} == {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.6"}  # fmt: skip
    for bad, code in (
        (job | {"networks": ["10.0.0.0/8"]}, "failed"),
        (job | {"networks": []}, "failed"),
        (job | {"networks": ["x"]}, "failed"),
        (job | {"ports": "all"}, "failed"),
        ({"kind": "public", "address": "192.168.1.1"}, "blocked"),
        ({"kind": "public", "address": "127.0.0.1"}, "blocked"),
        ({"kind": "public", "address": "example.com"}, "failed"),
        ({"kind": "other"}, "failed"),
    ):
        with pytest.raises(probe.Problem, match=code):
            dry(bad)
    with pytest.raises(probe.Problem, match="blocked"):
        dry(job, permitted=lambda a: a != "192.0.2.3")


def test_a_router_that_refuses_for_free_addresses_is_no_device():
    job = {"id": "a", "kind": "network", "networks": ["192.0.2.8/32"]}

    class Refuses(Dumb):
        async def knock(self, address, port):
            return False

    found = []
    scan = probe.Scan(
        job, ANY, lambda *x: None, found.append, line=Refuses(),
        ping=lambda a: None, ask=lambda *a: None, neighbors=dict,
    )  # fmt: skip
    asyncio.run(scan.run())
    assert not found


def test_the_pace_is_kept():
    async def go():
        slow = probe.Line(probe.Pace(50, 1, 1, 1, False))
        began = time.monotonic()
        await asyncio.gather(*(slow.turn() for _ in range(10)))
        return time.monotonic() - began

    assert asyncio.run(go()) >= 0.18


def ended(runner, test):
    until = time.monotonic() + 5
    while not test(runner.message()) and time.monotonic() < until:
        time.sleep(0.01)
    return runner.message()


def test_runner_hands_over_in_parts_and_stops():
    go = threading.Event()

    def scan(job, permitted, tell, found, stopped):
        for i in range(probe.SEND + 1):
            found({"address": str(i)})
        tell("ports", 1, 2)
        while not go.is_set() and not stopped():
            time.sleep(0.005)
        return {"scanned": 9, "cut": False}

    runner = probe.Runner(ANY, scan)
    assert runner.message() == {"busy": False, "report": None}
    assert not runner.start(None) and not runner.start({"id": 5})
    assert runner.start({"id": "a"}) and not runner.start({"id": "b"})
    first = ended(runner, lambda m: m["report"].get("progress"))
    assert first["busy"] and len(first["report"]["hosts"]) == probe.SEND
    go.set()
    # Not delivered: the same devices come again.
    assert runner.message()["report"]["hosts"] == first["report"]["hosts"]
    runner.delivered(first)
    last = ended(runner, lambda m: m["report"].get("done"))
    assert len(last["report"]["hosts"]) == 1 and last["report"]["scanned"] == 9
    runner.delivered(last)
    assert runner.message() == {"busy": False, "report": None}
    go.clear()
    assert runner.start({"id": "c"})
    runner.start({"stop": "a"})
    assert runner.message()["report"]
    runner.start({"stop": "c"})
    ended(runner, lambda m: not m["busy"])
    assert runner.message() == {"busy": False, "report": None}
    assert runner.start({"id": "d"}), "a stopped scan leaves room for the next"
    runner.stop("d")

    def broken(*_):
        raise ZeroDivisionError

    runner = probe.Runner(ANY, broken)
    runner.start({"id": "e"})
    assert ended(runner, lambda m: m["report"].get("done"))["report"]["error"] == "failed"  # fmt: skip


# ------------------------------------------------------------------ findings


def codes(service, public=False, cves=None):
    base = {"port": 80, "proto": "tcp", "banner": "", "flags": []}
    host = {"services": [base | service]}
    return {
        f["code"]: f["severity"]
        for f in findings.judge(host, public, 1_700_000_000, cves)
    }


def test_what_is_open_to_the_internet():
    assert codes({"port": 3389}, True)["open"] == "high"
    assert codes({"port": 5432}, True)["open"] == "high"
    assert codes({"port": 22, "banner": "SSH-2.0-x"}, True)["open"] == "medium"
    assert codes({"port": 443, "http": {"title": "Shop"}}, True) == {}
    assert codes({"port": 4242}, True) == {"open": "low"}
    page = {"port": 8443, "http": {"flags": ["login"]}, "tls": {"expires": 1}}
    assert codes(page, True) == {"open": "medium", "expired": "medium"}
    dns = {"port": 53, "proto": "udp", "flags": ["recursion"]}
    assert codes(dns, True) == {"resolver": "high"} and codes(dns) == {}


def test_weak_spots_inside():
    assert codes({"port": 445, "flags": ["smb1"]}) == {"smb1": "high"}
    assert codes({"port": 3389, "flags": ["no-nla"]}) == {"rdp": "medium"}
    assert codes({"port": 23, "flags": ["telnet"]}) == {"telnet": "medium"}
    assert codes({"port": 6379, "flags": ["unlocked"]}) == {"unlocked": "high"}
    assert codes({"port": 443, "tls": {"old": True}}) == {"tls": "low"}
    assert codes({"port": 3306}) == {}


def test_versions_become_products():
    (one,) = findings.products({"banner": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"})
    assert one == (
        "OpenSSH",
        "8.2p1",
        "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*",
        True,
    )
    both = findings.products(
        {"http": {"server": "Apache/2.4.49 (Unix) OpenSSL/1.1.1k"}}
    )
    assert [p[0] for p in both] == ["Apache web server", "OpenSSL"]
    assert not findings.products({"http": {"server": "nginx"}})
    records = [{"id": "CVE-1", "score": 9.8, "summary": "", "kev": False, "epss": None}]
    apache = {"http": {"server": "Apache/2.4.49"}}
    assert codes(apache, cves={both[0][2]: records}) == {
        "cve Apache web server 2.4.49": "high"
    }
    # A distribution repairs without a new version number.
    ubuntu = {"banner": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4", "port": 22}
    assert codes(ubuntu, cves={one[2]: records}) == {"cve OpenSSH 8.2p1": "low"}


# ------------------------------------------------------------ hub and console


@pytest.fixture
def site(client):
    """(client, connector id, function that runs one exchange, identity)."""
    uid, identity = paired(client)

    def said(report=None, busy=False, **more):
        message = {**EMPTY, "site_scan": {"busy": busy, "report": report}, **more}
        return site_exchange(identity, message)

    said()
    return client, uid, said, identity


def ask(client, **more):
    return client.post("/site-scans", json={"site": SITE, "kind": "network"} | more)


def seen(client, name=SITE):
    return client.get("/site-scans?site=" + name).json()


def holds(address=HOME, name=SITE, ago=0, tenant="default"):
    from db import now

    sql(
        """INSERT INTO site_isp(tenant,site,address,source,first_seen,last_seen)
        VALUES(:t,:s,:a,'wan',:at,:at)""",
        t=tenant,
        s=name,
        a=address,
        at=now() - ago,
    )


def host(address, *services, **more):
    return {"address": address, "seen": "ping", "open": len(services), "services": list(services)} | more  # fmt: skip


def tcp(port, **more):
    return {"port": port, "proto": "tcp"} | more


def scanned(site, *hosts, networks="192.0.2.0/28", **more):
    """A finished network scan with these devices."""
    client, _, said, _ = site
    made = ask(client, networks=networks, **more)
    assert made.status_code == 201, made.text
    job = said()["site_scan"]
    said({"id": job["id"], "hosts": list(hosts), "done": True, "scanned": 14})
    return job


def test_through_a_connector(site):
    client, _, said, identity = site
    made = ask(client, networks="192.0.2.0/28", skip="192.0.2.5/32")
    assert made.status_code == 201, made.text
    assert ask(client, networks="192.0.2.0/28").status_code == 409
    # A connector from before this feature, or a busy or restarting one, gets none.
    assert "site_scan" not in site_exchange(identity, EMPTY)
    assert "site_scan" not in said(busy=True) and "site_scan" not in said(hold=True)
    job = said()["site_scan"]
    assert job == {
        "id": made.json()["id"],
        "kind": "network",
        "ports": "common",
        "networks": ["192.0.2.0/28"],
        "skip": ["192.0.2.5/32"],
    }
    part = {"id": job["id"], "progress": {"phase": "ports", "done": 1, "total": 3}}
    said(part | {"hosts": [host("192.0.2.7", tcp(445, flags=["smb1"]))]}, busy=True)
    now = seen(client)["scans"][0]
    assert now["state"] == "running" and now["progress"]["total"] == 3
    assert now["found"] == 1 and now["connector"] == "branch-1"
    # Nothing outside what was asked for is taken.
    said(
        {
            "id": job["id"],
            "hosts": [host("192.0.2.8", tcp(23)), host("10.9.9.9", tcp(23))],
            "done": True,
            "scanned": 13,
        }
    )
    done = seen(client)["scans"][0]
    assert (done["state"], done["found"], done["scanned"]) == ("done", 2, 13)
    result = client.get("/site-scans/results?site=" + SITE).json()
    assert [h["address"] for h in result["hosts"]] == ["192.0.2.7", "192.0.2.8"]
    assert result["counts"] == {"high": 1, "medium": 1, "low": 0, "accepted": 0}
    # A late copy is told to stop and changes nothing.
    assert said({"id": job["id"], "error": "failed"})["site_scan"] == {
        "stop": job["id"]
    }
    assert seen(client)["scans"][0]["state"] == "done"
    assert any(a["action"] == "start exposure scan" for a in client.get("/audit").json())  # fmt: skip


def test_only_the_networks_of_the_site(site):
    client, _, said, _ = site
    for networks in ("10.0.0.0/24", "192.0.0.0/16", "0.0.0.0/0", "8.8.8.8/32"):
        refused = ask(client, networks=networks)
        assert refused.status_code == 422, networks
        assert "management networks" in refused.text or "more than" in refused.text
    for networks in ("printer", "::1/128", "192.0.2.1/24"):
        assert ask(client, networks=networks).status_code == 422
    assert ask(client, ports="all").status_code == 422
    assert client.post("/site-scans", json={"site": "Nowhere", "kind": "network"}).status_code == 404  # fmt: skip
    # Networks taken from the site while the scan waited count too.
    assert ask(client, networks="192.0.2.0/28").is_success
    sql("UPDATE sites SET networks='198.51.100.0/24' WHERE name=:s", s=SITE)
    assert "site_scan" not in said()
    assert seen(client)["scans"][0]["error"] == "blocked"


@pytest.mark.parametrize(
    "report,error",
    [
        ({"hosts": [{"address": "192.0.2.7"}]}, "failed"),
        ({"hosts": [host("name")]}, "failed"),
        ({"hosts": [host("192.0.2.7", tcp(70000))]}, "failed"),
        ({"hosts": [host("192.0.2.7", tcp(80, banner="x" * 201))]}, "failed"),
        ({"hosts": [host("192.0.2.7")] * (probe.SEND + 1)}, "failed"),
        ({"text": "raw"}, "failed"),
        ({"error": "a sentence"}, "failed"),
        ({"error": "blocked"}, "blocked"),
    ],
)
def test_reports_are_checked(site, report, error):
    client, _, said, _ = site
    assert ask(client, networks="192.0.2.0/28").is_success
    job = said()["site_scan"]
    said({"id": job["id"], **report})
    row = seen(client)["scans"][0]
    assert (row["state"], row["error"], row["found"]) == ("failed", error, 0)


def test_stop_and_scans_that_never_come_back(site):
    client, _, said, _ = site
    made = ask(client, networks="192.0.2.0/28").json()["id"]
    job = said()["site_scan"]
    said({"id": job["id"], "hosts": [host("192.0.2.7", tcp(23))]}, busy=True)
    login(client, "viewer")
    assert client.post(f"/site-scans/{made}/stop", json={}).status_code == 403
    login(client)
    assert client.post(f"/site-scans/{made}/stop", json={}).is_success
    assert client.post("/site-scans/nothing/stop", json={}).status_code == 404
    assert said({"id": job["id"], "hosts": []}, busy=True)["site_scan"] == {"stop": job["id"]}  # fmt: skip
    row = seen(client)["scans"][0]
    assert (row["state"], row["found"]) == ("stopped", 0)

    assert ask(client, networks="192.0.2.0/28").is_success
    sql("UPDATE site_scans SET created=created-:s WHERE state='queued'", s=site_scans.QUEUE_SECONDS)  # fmt: skip
    assert "waiting" in {s["error"] for s in seen(client)["scans"]}
    assert ask(client, networks="192.0.2.0/28").is_success
    assert said()["site_scan"]
    # One that waits for a running scan of the same connector is not given up.
    assert ask(client, networks="192.0.2.16/28").is_success
    sql("UPDATE site_scans SET created=created-:s WHERE state='queued'", s=site_scans.QUEUE_SECONDS)  # fmt: skip
    assert sum(s["state"] == "queued" for s in seen(client)["scans"]) == 1
    sql("UPDATE site_scans SET lease_until=1 WHERE state='running'")
    assert "lost" in {s["error"] for s in seen(client)["scans"]}


def test_who_may_scan(site):
    client, _, _, _ = site
    sql("UPDATE site_connectors SET last_seen=1")
    refused = ask(client, networks="192.0.2.0/28")
    assert refused.status_code == 409 and "not connected" in refused.text
    assert "not connected" in seen(client)["problem"]
    login(client, "viewer")
    assert ask(client).status_code == 403
    for path in ("", "/results"):
        assert client.get(f"/site-scans{path}?site={SITE}").status_code == 403
    for path, body in (
        ("plan", {"site": SITE, "kind": "network", "every": 1}),
        ("accept", {"site": SITE, "finding": "network/x"}),
    ):
        assert client.post("/site-scans/" + path, json=body).status_code == 403


def test_a_connector_from_before_updates_is_named(site):
    client, uid, _, _ = site
    sql("UPDATE site_connectors SET runtime_api=1 WHERE id=:i", i=uid)
    refused = ask(client, networks="192.0.2.0/28")
    assert refused.status_code == 409 and "Install the current Stratum Relay" in refused.text  # fmt: skip


# ------------------------------------------------------------------ public address


def outside(client, **more):
    return ask(client, kind="public", address=HOME, **more)


def perform(job, *services, mine="8.8.8.8"):
    def scan(job, permitted, tell, found, stopped):
        found(host(job["address"], *services, seen="public"))
        return {"scanned": 1, "cut": False}

    asyncio.run(
        site_scans.perform(job, probe.Runner(ANY, scan), lambda: mine, every=0.01)
    )


def test_a_public_address_must_be_the_sites_own(site):
    client, _, _, _ = site
    # Never seen, long ago, another site's, or not public at all.
    assert outside(client, mine=True).status_code == 422
    holds(ago=site_scans.CURRENT + 60)
    assert outside(client, mine=True).status_code == 422
    sql("DELETE FROM site_isp")
    holds()
    asked = outside(client)
    assert asked.status_code == 422 and "Confirm" in asked.text
    assert not seen(client)["public"][0]["confirmed"]
    assert outside(client, mine=True).status_code == 201
    assert seen(client)["public"][0]["confirmed"]
    # The line got another address while the scan waited.
    sql("DELETE FROM site_isp")
    assert site_scans._take() is None
    assert seen(client)["scans"][0]["error"] == "blocked"
    login(client, "viewer")
    assert outside(client, mine=True).status_code == 403


def test_the_server_looks_from_outside(site):
    client, _, said, _ = site
    holds()
    assert outside(client, mine=True, ports="all").is_success
    assert "site_scan" not in said(), "the site itself would only see its inside"
    job = site_scans._take()
    assert (job["address"], job["ports"]) == (HOME, "all")
    perform(job, tcp(3389), tcp(443))
    row = seen(client)["scans"][0]
    assert (row["state"], row["trust"]) == ("done", "outside")
    all_ = client.get("/site-scans/summary").json()
    assert (all_["scanned"], all_["open_public"], all_["high"]) == (1, 2, 1)
    # One alert for each of the two ports. Remote Desktop is the serious one.
    assert {(a["port"], a["severity"]) for a in all_["alerts"]} == {
        (3389, "high"),
        (443, "medium"),
    }
    sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    # A later look from behind the same address says nothing about the outside.
    assert outside(client).is_success
    perform(site_scans._take(), mine=HOME)
    assert seen(client)["scans"][0]["trust"] == "same"
    assert client.get("/site-scans/summary").json()["open_public"] == 2


def test_a_scan_that_only_saw_itself_counts_for_nothing(site):
    client, _, _, _ = site
    holds()
    assert outside(client, mine=True).is_success
    perform(site_scans._take(), tcp(3389), mine=HOME)
    (one,) = client.get("/site-scans/results?site=" + SITE).json()["hosts"]
    assert one["trust"] == "same"
    said = client.get("/site-scans/summary").json()
    assert (said["open_public"], said["high"], said["alerts"]) == (0, 0, [])


def test_another_sites_connector_can_look(site):
    client, uid, said, _ = site
    # The scanned site is another one. This connector's site has its own address.
    sql("""INSERT INTO sites(tenant,name) VALUES('default','Harbor')""")
    holds(name="Harbor")
    path = seen(client, "Harbor")["public"][0]
    assert path["vantages"] == [], "it could sit behind the same address"
    holds("8.8.8.8")
    path = seen(client, "Harbor")["public"][0]
    assert path["vantages"] == [{"id": uid, "name": "branch-1", "site": SITE}]
    body = {"site": "Harbor", "kind": "public", "address": HOME, "mine": True}
    assert client.post("/site-scans", json=body | {"vantage": "x"}).status_code == 409
    assert client.post("/site-scans", json=body | {"vantage": uid}).status_code == 201
    assert site_scans._take() is None
    job = said()["site_scan"]
    assert (job["kind"], job["address"]) == ("public", HOME)
    said({"id": job["id"], "hosts": [host(HOME, tcp(23), seen="public")], "done": True})
    row = seen(client, "Harbor")["scans"][0]
    assert (row["state"], row["trust"], row["found"]) == ("done", "outside", 1)


# ------------------------------------------------------------------ what is current


def test_new_devices_and_ports(site):
    client = site[0]
    scanned(site, host("192.0.2.7", tcp(80)))
    first = client.get("/site-scans/results?site=" + SITE).json()["hosts"]
    assert not first[0].get("new") and not first[0]["services"][0].get("new")
    sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    scanned(site, host("192.0.2.7", tcp(23), tcp(80)), host("192.0.2.9", tcp(80)))
    seven, nine = client.get("/site-scans/results?site=" + SITE).json()["hosts"]
    assert [s["new"] for s in seven["services"]] == [True, False]
    assert nine["new"] and not seven["new"] and seven["findings"][0]["new"]
    sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    # A scan elsewhere says nothing about these. One that finds nobody there does.
    scanned(site, networks="192.0.2.16/28")
    assert len(client.get("/site-scans/results?site=" + SITE).json()["hosts"]) == 2
    sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    scanned(site, host("192.0.2.9", tcp(80)), skip="192.0.2.7/32")
    assert len(client.get("/site-scans/results?site=" + SITE).json()["hosts"]) == 2
    sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    scanned(site, host("192.0.2.9", tcp(80)))
    (only,) = client.get("/site-scans/results?site=" + SITE).json()["hosts"]
    assert only["address"] == "192.0.2.9"


def test_decoys_are_no_findings(site, monkeypatch):
    client = site[0]
    decoys = types.ModuleType("decoys")
    decoys.open_ports = lambda c, tenant, site: {"192.0.2.5": {23, 445}}
    monkeypatch.setitem(sys.modules, "decoys", decoys)
    scanned(site, host("192.0.2.5", tcp(22), tcp(23)), host("192.0.2.6", tcp(23)))
    box, other = client.get("/site-scans/results?site=" + SITE).json()["hosts"]
    assert [s["port"] for s in box["services"]] == [22] and not box["findings"]
    assert other["findings"]


def test_old_scans_are_dropped(site, monkeypatch):
    client = site[0]
    monkeypatch.setattr(site_scans, "KEEP", 2)
    for _ in range(4):
        scanned(site, host("192.0.2.7", tcp(80)))
        sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    assert len(seen(client)["scans"]) == 2
    assert sql("SELECT count(*) FROM site_scan_hosts").scalar() == 2


def test_accept_a_finding(site):
    client = site[0]
    scanned(site, host("192.0.2.7", tcp(445, flags=["smb1"])))
    results = lambda: client.get("/site-scans/results?site=" + SITE).json()
    (found,) = results()["hosts"][0]["findings"]
    body = {"site": SITE, "finding": found["id"], "note": "Old scanner"}
    assert client.post("/site-scans/accept", json=body | {"finding": "nothing"}).status_code == 404  # fmt: skip
    assert client.post("/site-scans/accept", json=body).is_success
    now = results()
    assert now["counts"]["high"] == 0 and now["counts"]["accepted"] == 1
    held = now["hosts"][0]["findings"][0]["accepted"]
    assert (held["note"], held["actor"]) == ("Old scanner", "admin")
    assert client.get("/site-scans/summary?site=" + SITE).json()["high"] == 0
    assert client.post("/site-scans/accept", json=body | {"accepted": False}).is_success
    assert results()["counts"]["high"] == 1


def test_alerts(site):
    import db

    def alerts(old=None):
        with db.engine.connect() as c:
            return {k: (label, down) for k, label, down, _ in site_scans.alerts(c, "default", SITE, old)}  # fmt: skip

    assert alerts() == {}
    scanned(site, *(host(f"192.0.2.{i}", tcp(445, flags=["smb1"])) for i in (3, 4)))
    ((key, (label, down)),) = alerts().items()
    assert down and "2 devices" in label
    sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    scanned(site, host("192.0.2.3", tcp(445)))
    assert alerts({key: True})[key][1] is False
    assert alerts({key: False}) == {}


def test_new_devices(site, monkeypatch):
    import alerts
    import db
    from db import now

    client = site[0]
    real = lambda n: {"mac": f"00:11:22:33:44:{n:02x}"}
    fresh = lambda: [d["address"] for d in client.get("/site-scans/results?site=" + SITE).json()["new"]]  # fmt: skip

    def again(*hosts, **more):
        sql("UPDATE site_scans SET finished=finished-60,created=created-60")
        scanned(site, *hosts, **more)

    printer, unnamed = host("192.0.2.3", tcp(80), **real(3)), host("192.0.2.4", tcp(80))
    scanned(site, printer, unnamed)
    assert fresh() == [], "the first scan is the baseline"
    phone = host("192.0.2.6", tcp(62078), mac="da:11:22:33:44:55")
    # A new address of a known device, a made-up hardware address, and a device whose
    # hardware address was not known last time are not new.
    again(printer | {"address": "192.0.2.9"}, unnamed | real(4), phone)
    assert fresh() == []
    # Nor what Stratum already saw at a switch before the scan before this one.
    sql(
        """INSERT INTO ip_sightings(tenant,site,ip,mac,source,since,last_seen)
        VALUES('default',:s,'192.0.2.7',:m,'wired',5,:now)""",
        s=SITE,
        now=now(),
        m=real(7)["mac"],
    )
    # A subnet scanned for the first time is its own baseline.
    again(host("192.0.2.7", tcp(80)), host("192.0.2.8", tcp(80), name="cam", **real(8)))
    again(host("192.0.2.20", tcp(80), **real(20)), networks="192.0.2.16/28")
    assert fresh() == ["192.0.2.8"]
    client.post("/alerts", json={"site": SITE, "kind": "newcomer", "channels": ["email"], "enabled": True})  # fmt: skip
    alerts.evaluate()
    snapshot = "SELECT snapshot FROM alert_rules WHERE kind='newcomer'"
    assert json.loads(sql(snapshot).scalar()) == {real(8)["mac"]: True}
    with db.engine.connect() as c:
        events = [
            e
            for e in site_scans.incident_events(c, "default", 0, now())
            if e["key"].startswith("new/")
        ]
    assert [e["ip"] for e in events] == ["192.0.2.8"]
    with db.engine.connect() as c:
        # Who also looks for unknown switches asks first, and is asked.
        both = {"192.0.2.8", real(8)["mac"]}
        assert site_scans.alerted(c, "default", SITE) == both
        switches = types.ModuleType("lan_switches")
        switches.listed = lambda c, tenant, site: {real(8)["mac"]}
        monkeypatch.setitem(sys.modules, "lan_switches", switches)
        assert site_scans.alerted(c, "default", SITE) == set()
        assert not list(site_scans.device_alerts(c, "default", SITE))
        monkeypatch.delitem(sys.modules, "lan_switches")
    # Its next scan tells nothing new, and somebody who knows it ends the alert.
    again(host("192.0.2.8", tcp(80), **real(8)))
    assert fresh() == ["192.0.2.8"]
    body = {"site": SITE, "macs": [real(8)["mac"], "nothing"]}
    login(client, "viewer")
    assert client.post("/site-scans/devices", json=body).status_code == 403
    login(client)
    assert client.post("/site-scans/devices", json=body).json() == {"confirmed": 1}
    sql("UPDATE alert_rules SET due=0")
    alerts.evaluate()
    assert fresh() == [] and json.loads(sql(snapshot).scalar()) == {real(8)["mac"]: False}  # fmt: skip


def test_what_incidents_hear(site):
    import db
    from db import now

    client = site[0]

    def events(since=0, until=None, tenant="default"):
        with db.engine.connect() as c:
            return list(site_scans.incident_events(c, tenant, since, until or now()))

    scanned(site, host("192.0.2.7", tcp(23)))
    assert events() == [], "a first scan tells how things are"
    sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    scanned(site, host("192.0.2.7", tcp(23), tcp(445, flags=["smb1"])))
    (one,) = events()
    assert (one["site"], one["ip"], one["severity"]) == (SITE, "192.0.2.7", "high")
    assert one["ended"] is None and events(tenant="other") == []
    sql("UPDATE site_scans SET finished=finished-60,created=created-60")
    scanned(site, host("192.0.2.7", tcp(23)))
    (again,) = events()
    assert again["ended"] > again["at"] and events(since=now() - 30) == []
    assert client.get("/site-scans/summary").json()["high"] == 0


def test_the_alert_rule(site):
    import alerts

    client = site[0]
    scanned(site, host("192.0.2.3", tcp(445, flags=["smb1"])))
    rule = {"site": SITE, "kind": "exposure", "channels": ["email"], "enabled": True}
    made = client.post("/alerts", json=rule)
    assert made.is_success, made.text
    alerts.evaluate()
    assert sql("SELECT snapshot FROM alert_rules WHERE kind='exposure'").scalar().count("network/smb1") == 1  # fmt: skip


# ------------------------------------------------------------------ schedule


def test_next_due_follows_the_sites_clock():
    at = lambda *x: int(datetime.datetime(*x, tzinfo=datetime.UTC).timestamp())
    zone = "America/Chicago"
    assert site_scans.next_due(at(2026, 12, 1, 7), 2, zone) == at(2026, 12, 1, 8)
    assert site_scans.next_due(at(2026, 12, 1, 8), 2, zone) == at(2026, 12, 2, 8)
    assert site_scans.next_due(at(2026, 12, 1, 9), 2, zone, 7) == at(2026, 12, 8, 8)
    # Over the change to summer time the hour stays.
    assert site_scans.next_due(at(2026, 3, 7, 9), 3, zone, 1) == at(2026, 3, 8, 8)
    assert site_scans.next_due(0, 5, "nowhere") == 5 * 3600


def test_a_schedule(site):
    client, _, said, _ = site
    plan = {"site": SITE, "kind": "network", "every": 7, "hour": 3, "networks": "192.0.2.0/28"}  # fmt: skip
    post = lambda body: client.post("/site-scans/plan", json=body)
    assert post(plan | {"networks": "10.0.0.0/24"}).status_code == 422
    assert post(plan | {"every": 3}).status_code == 422
    assert post(plan | {"kind": "public"}).status_code == 409, "not confirmed yet"
    assert post(plan).is_success
    due = seen(client)["plans"]["network"]["due"]
    import db

    def launch(at):
        with db.engine.begin() as c:
            site_scans.launch(c, at)

    launch(due - 1)
    assert not seen(client)["scans"]
    # A site that is away is scanned once it is back.
    from db import now

    sql("UPDATE site_scan_plans SET due=:t", t=now() - 5)
    sql("UPDATE site_connectors SET last_seen=1")
    launch(now())
    assert not seen(client)["scans"]
    said()
    launch(now())
    (one,) = seen(client)["scans"]
    assert one["planned"] and one["actor"] == "admin" and one["target"] == "192.0.2.0/28"  # fmt: skip
    assert seen(client)["plans"]["network"]["due"] > now() + 6 * 86400 - 7200
    launch(now())
    assert len(seen(client)["scans"]) == 1
    assert post(plan | {"every": 0}).is_success and not seen(client)["plans"]


def test_a_planned_public_scan_leaves_a_new_address_alone(site):
    import db
    from db import now

    client = site[0]
    holds()
    assert outside(client, mine=True).is_success
    perform(site_scans._take(), tcp(443))
    plan = {"site": SITE, "kind": "public", "every": 1}
    assert client.post("/site-scans/plan", json=plan).is_success
    sql("DELETE FROM site_isp")
    holds("8.8.8.8")
    sql("UPDATE site_scan_plans SET due=1")
    with db.engine.begin() as c:
        site_scans.launch(c, now())
    assert len(seen(client)["scans"]) == 1
    holds()
    with db.engine.begin() as c:
        site_scans.launch(c, now())
    assert [s["target"] for s in seen(client)["scans"]] == [HOME, HOME]


# ------------------------------------------------------------------ this server


def test_a_site_without_a_connector_is_scanned_by_the_server(client):
    login(client)
    client.post("/devices", json=device)
    name = device["site"]
    sql("UPDATE organizations SET networks='192.0.2.0/24' WHERE id='default'")
    sql("UPDATE sites SET networks='192.0.2.0/24' WHERE name=:s", s=name)
    assert not seen(client, name)["remote"]
    body = {"site": name, "kind": "network", "networks": "192.0.2.0/29"}
    made = client.post("/site-scans", json=body)
    assert made.status_code == 201, made.text
    job = site_scans._take()

    def scan(job, permitted, tell, found, stopped):
        assert permitted("192.0.2.1") and not permitted("10.0.0.1")
        for i in range(1, 7):
            found(host(f"192.0.2.{i}", tcp(22)))
        return {"scanned": 6, "cut": False}

    from drivers import permitted

    asyncio.run(site_scans.perform(job, probe.Runner(permitted, scan), every=0.01))
    assert seen(client, name)["scans"][0]["found"] == 6


def test_organizations_are_apart(site):
    client = site[0]
    scanned(site, host("192.0.2.3", tcp(445, flags=["smb1"])))
    uid = seen(client)["scans"][0]["id"]
    other = {"tenant": "other", "scope": None, "name": "x", "role": "admin", "platform": False}  # fmt: skip
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as refused:
        site_scans.stop(other, uid)
    assert refused.value.status_code == 404
    for look in (site_scans.report, site_scans.results):
        with pytest.raises(HTTPException) as refused:
            look(other, SITE)
        assert refused.value.status_code == 404
    assert site_scans.summary(other)["scanned"] == 0
    scoped = other | {"tenant": "default", "scope": "Elsewhere"}
    for look in (site_scans.report, site_scans.results, site_scans.summary):
        with pytest.raises(HTTPException) as refused:
            look(scoped, SITE)
        assert refused.value.status_code == 403
    assert site_scans.summary(scoped)["scanned"] == 0


# ------------------------------------------------------------------ versions and CVEs


def test_versions_are_looked_up_once(site, monkeypatch):
    client = site[0]
    scanned(site, host("192.0.2.3", tcp(80, http={"status": 200, "server": "Apache/2.4.49"})))  # fmt: skip
    asked = []

    def answer(request):
        url = str(request.url)
        asked.append(url)
        assert SITE not in url and "192.0.2" not in url
        if "nvd.nist.gov" in url:
            return httpx.Response(200, json={"totalResults": 1, "vulnerabilities": [{"cve": {
                "id": "CVE-2021-41773", "descriptions": [{"lang": "en", "value": "Path traversal."}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
                "published": "2021-10-05T00:00:00", "references": []}}]})  # fmt: skip
        if "cisa.gov" in url:
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2021-41773", "dateAdded": "2021-11-03"}]})  # fmt: skip
        return httpx.Response(200, json={"data": [{"cve": "CVE-2021-41773", "epss": "0.97", "percentile": "0.99"}]})  # fmt: skip

    monkeypatch.setattr(site_scans.threat_intel, "enabled", lambda: False)
    assert site_scans.learn(httpx.MockTransport(answer), lambda s: None) == 0
    monkeypatch.setattr(site_scans.threat_intel, "enabled", lambda: True)
    assert site_scans.learn(httpx.MockTransport(answer), lambda s: None) == 1
    count = len(asked)
    assert site_scans.learn(httpx.MockTransport(answer), lambda s: None) == 0
    assert len(asked) == count
    (one,) = client.get("/site-scans/results?site=" + SITE).json()["hosts"]
    (found,) = [f for f in one["findings"] if f["code"].startswith("cve")]
    assert found["severity"] == "high" and found["cves"][0]["kev"]
    assert found["cves"][0]["id"] == "CVE-2021-41773"
    assert json.dumps(found)
