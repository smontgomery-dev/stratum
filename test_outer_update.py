"""The outer install: two signatures, who may go when, download and hand-over.

Temporary keys and made-up installers; nothing here installs anything.
"""

import asyncio
import base64
import hashlib
import json
import sys
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import connector_updates
import db
import outer_update
from conftest import site_exchange
from outer_update import Refused, canonical
from test_app import login
from test_connector_updates import modules, report  # noqa: F401 - fixture
from test_connectors import EMPTY, PAIR, SITE, STATUS, prepare

NEW, OLD = "2026.12.30.2", "2026.12.24.1"
FIRST = b"connector installer" * 5000
SECOND = b"agent installer" * 5000


def public(key):
    return base64.b64encode(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode()


class Signer:
    def __init__(self):
        self.owner = ec.generate_private_key(ec.SECP256R1())
        self.server = Ed25519PrivateKey.generate()
        self.server_key = base64.b64encode(
            self.server.public_key().public_bytes_raw()
        ).decode()

    def manifest(self, version=NEW, kind="windows", files=None):
        given = files or (
            {"connector.msi": FIRST, "agent.msi": SECOND}
            if kind == "windows"
            else {outer_update.FILES[kind][0]: FIRST}
        )
        return {
            "format": 1,
            "kind": kind,
            "version": version,
            "files": {
                n: {"sha256": hashlib.sha256(d).hexdigest(), "size": len(d)}
                for n, d in given.items()
            },
        }

    def sign(self, manifest, key=None):
        made = (key or self.owner).sign(canonical(manifest), ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(made).decode()

    def offer(self, version=NEW, issued=1000, owner=None, server=None, **kw):
        manifest = self.manifest(version, **kw)
        body = {"manifest": manifest, "issued": issued}
        return {
            **body,
            "signature": self.sign(manifest, owner),
            "server": base64.b64encode(
                (server or self.server).sign(canonical(body))
            ).decode(),
        }


@pytest.fixture
def signer(monkeypatch):
    made = Signer()
    monkeypatch.setattr(outer_update, "PUBLISHERS", (public(made.owner),))
    return made


def staged(folder, offer, data=FIRST):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / hashlib.sha256(data).hexdigest()).write_bytes(data)
    (folder / "offer.json").write_text(json.dumps(offer))
    return folder


def test_both_signatures_are_needed(signer, tmp_path):
    target = tmp_path / "protected"
    target.mkdir()

    def take(offer, key=signer.server_key, **limits):
        source = staged(tmp_path / "state", offer)
        return outer_update.take(
            source, target, "windows", "connector.msi", key, **limits
        )

    manifest, path, issued = take(signer.offer())
    assert manifest["version"] == NEW and issued == 1000 and path.read_bytes() == FIRST
    path.unlink()
    other = Signer()
    changed = signer.offer()
    changed["manifest"]["files"]["connector.msi"]["size"] += 1
    later = dict(signer.offer(), issued=2000)
    for offer, limits, words in (
        (signer.offer(owner=other.owner), {}, "publisher key"),
        (signer.offer(server=other.server), {}, "paired"),
        (changed, {}, "publisher key"),
        (later, {}, "paired"),  # the time is signed too
        (signer.offer(issued=999), {"issued": 1000}, "older"),
        (signer.offer("2026.12.1.1"), {"minimum": OLD}, "too old"),
        (signer.offer(kind="docker"), {}, "malformed"),
        ([], {}, "could not be read"),
        ({"manifest": 5, "signature": 7}, {}, "could not be read"),
    ):
        with pytest.raises(Refused, match=words):
            take(offer, **limits)
    with pytest.raises(Refused):
        take(signer.offer(), key=None)
    assert list(target.iterdir()) == []


def test_nothing_is_accepted_without_a_publisher_key(signer, monkeypatch):
    monkeypatch.setattr(outer_update, "PUBLISHERS", ())
    with pytest.raises(Refused, match="publisher"):
        outer_update.check_offer(signer.offer(), "windows", signer.server_key)


def test_the_copy_is_what_gets_checked(signer, tmp_path):
    source, target = staged(tmp_path / "s", signer.offer()), tmp_path / "t"
    target.mkdir()
    name = hashlib.sha256(FIRST).hexdigest()

    def refused(words):
        with pytest.raises(Refused, match=words):
            outer_update.take(
                source, target, "windows", "connector.msi", signer.server_key
            )
        assert list(target.iterdir()) == []

    (source / name).write_bytes(FIRST[:-1] + b"x")
    refused("does not match")
    (source / name).write_bytes(FIRST + b"more")
    refused("does not match")
    # A link out of the connector's folder is not followed.
    (source / name).unlink()
    (tmp_path / "elsewhere").write_bytes(FIRST)
    try:
        (source / name).symlink_to(tmp_path / "elsewhere")
    except OSError:
        pytest.skip("this Windows account may not make links")
    refused("copied")


def test_courier_goes_on_and_checks(signer, tmp_path):
    status = tmp_path / "status.json"
    courier = outer_update.Courier(tmp_path / "state", "windows", status)
    assert courier.apply(signer.offer(), "connector.msi")
    partial, offset = courier.prepare()
    assert offset == 0
    partial.write_bytes(FIRST[:100])
    partial, offset = courier.prepare()
    assert offset == 100 and courier.report()["state"] == "downloading"
    partial.write_bytes(b"x" * len(FIRST))
    with pytest.raises(OSError, match="intact"):
        courier.finish(partial)
    assert not partial.exists() and not courier.ready
    partial.write_bytes(FIRST)
    courier.finish(partial)
    assert courier.ready and courier.holding()
    assert not (courier.folder / "offer.json").exists()
    courier.hand_over()
    assert (courier.folder / "offer.json").is_file()
    status.write_text(json.dumps({"at": time.time(), "state": "installing"}))
    assert courier.holding()
    # An updater that refused it, or never came, does not stop the connector's work.
    status.write_text(json.dumps({"at": time.time(), "state": "refused"}))
    assert not courier.holding(lambda: time.monotonic() + 200)
    status.write_text(json.dumps({"at": time.time(), "state": "idle"}))
    assert not courier.holding(lambda: time.monotonic() + 7200)
    for bad in (None, {}, {"manifest": {"files": {"connector.msi": {"sha256": "../x", "size": 1}}}}):  # fmt: skip
        assert not courier.apply(bad, "connector.msi")


# The server's side ----------------------------------------------------------


@pytest.fixture
def server(client, signer, monkeypatch, tmp_path):
    """A release that ships signed outer installs, on temporary files."""
    import outer_release

    root = tmp_path / "ship"
    root.mkdir()
    for name, data in (
        ("connector.msi", FIRST),
        ("agent.msi", SECOND),
        ("outer.tar.gz", FIRST),
        ("linux.tar.gz", FIRST),
    ):
        (root / outer_update.SOURCES[name]).write_bytes(data)

    def ship(version=NEW, key=None):
        for kind in ("windows", "docker", "native"):
            manifest = signer.manifest(version, kind)
            (root / f"outer-{kind}.json").write_text(
                json.dumps(
                    {"manifest": manifest, "signature": signer.sign(manifest, key)}
                )
            )
        outer_release._read.cache_clear()

    monkeypatch.setattr(outer_release, "ROOT", root)
    ship()
    signer.ship, signer.root = ship, root
    return signer


def outer(version=OLD, kind="windows", **extra):
    return {
        "kind": kind,
        "version": version,
        "updater": True,
        "state": "idle",
        "problem": None,
        "rejected": [],
        "wants": outer_update.FILES[kind][0],
        **extra,
    }


def runs(kind="windows", **extra):
    """A connector whose own code already matches the server."""
    import connector_release

    return report(connector_release.version(2), mode="current", api=2, kind=kind, **extra)  # fmt: skip


def says(around=None, kind="windows", **code):
    message = dict(EMPTY, version=runs(kind, **code))
    if around:
        message["outer"] = around
    return message


def pair(client, name="branch-2", site=SITE):
    import connectors

    made = client.post("/connectors", json=dict(PAIR, name=name, site=site)).json()
    return connectors.authenticate("cert-" + name, made["code"])


def test_only_a_signed_install_is_offered(client, server):
    import connector_release
    import connectors
    import outer_release

    a = connectors.authenticate("cert-a", prepare(client)["code"])
    # An install without an updater is told what to do and offered nothing.
    assert "outer" not in site_exchange(a, says())
    shown = client.get(STATUS).json()["connectors"][0]
    assert shown["update"] == "installer" and "once" in shown["update_note"]
    server.ship(key=Signer().owner)  # signed by somebody else
    assert outer_release.target("windows") is None
    assert "outer" not in site_exchange(a, says(outer()))
    server.ship()
    path = server.root / outer_update.SOURCES["agent.msi"]
    path.write_bytes(SECOND + b"!")  # not the signed file
    assert outer_release.target("windows") is None
    path.write_bytes(SECOND)
    assert outer_release.target("windows") == NEW
    jobs = site_exchange(a, says(outer()))
    key = base64.b64encode(
        connector_release.signing_key()[0].public_key().public_bytes_raw()
    ).decode()
    made = outer_update.check_offer(jobs["outer"], "windows", key)
    assert made["version"] == NEW
    found, size = outer_release.file(made["files"]["connector.msi"]["sha256"])
    assert found.read_bytes() == FIRST and size == len(FIRST)
    assert outer_release.file("0" * 64) is None
    # Not twice, and it shows.
    assert "outer" not in site_exchange(a, says(outer(state="downloading")))
    assert client.get(STATUS).json()["connectors"][0]["update"] == "updating"
    site_exchange(a, says(outer(NEW)))
    assert client.get(STATUS).json()["connectors"][0]["update"] == "current"
    # Garbage from a site is ignored, not stored and not an error.
    for bad in ("x", {"kind": "mac"}, outer(problem=5)):
        assert "outer" not in site_exchange(a, says(bad))


def test_the_linux_service_gets_its_own_install(client, server):
    import connectors

    a = connectors.authenticate("cert-a", prepare(client)["code"])
    b = pair(client)
    # Python run by hand has no such install: nothing to offer, nothing to nag about.
    assert "outer" not in site_exchange(a, says(kind="native"))
    assert client.get(STATUS).json()["connectors"][0]["update"] == "current"
    # The first of its kind goes, whatever Windows computers do.
    assert site_exchange(b, says(outer()))["outer"]
    site_exchange(b, says(outer(NEW)))
    offer = site_exchange(a, says(outer(kind="native"), "native"))["outer"]
    assert offer["manifest"]["kind"] == "native"
    assert set(offer["manifest"]["files"]) == {"linux.tar.gz"}
    note = client.get(STATUS).json()["connectors"][0]["update_note"]
    assert note == f"Installing the Linux service {NEW}."
    site_exchange(a, says(outer(NEW, "native"), "native"))
    assert client.get(STATUS).json()["connectors"][0]["update"] == "current"


def test_the_linux_updater_checks_what_it_takes(signer, tmp_path, monkeypatch, capsys):
    import outer_linux

    source, target = tmp_path / "outer", tmp_path / "work"
    source.mkdir()
    target.mkdir()
    key = tmp_path / "server.pub"
    key.write_text(signer.server_key + "\n")
    monkeypatch.setattr(outer_update, "PUBLISHERS", (public(signer.owner),))
    (source / hashlib.sha256(FIRST).hexdigest()).write_bytes(FIRST)

    def take(offer, issued="0"):
        (source / "offer.json").write_text(json.dumps(offer))
        code = outer_linux.main(
            ["take", str(source), str(target), "--key", str(key), "--issued", issued]
        )
        lines = capsys.readouterr().out.splitlines()
        return code, dict(line.split("=", 1) for line in lines)

    code, said = take(signer.offer(kind="native"))
    assert code == 0 and said["version"] == NEW and said["retry"] == "0"
    assert said["installed"] == outer_linux.VERSION
    assert (target / "linux.tar.gz").read_bytes() == FIRST
    for offer, issued, words in (
        (signer.offer(kind="docker"), "0", "malformed"),
        (signer.offer(kind="native"), "1001", "older"),
        (signer.offer("2026.1.1.1", kind="native"), "0", "too old"),
        (signer.offer(kind="native", owner=Signer().owner), "0", "publisher key"),
    ):
        code, said = take(offer, issued)
        assert code == 1 and words in said["problem"] and "version" not in said


def test_one_computer_first_then_one_per_site(client, server, monkeypatch):
    import connectors
    import outer_release

    a = connectors.authenticate("cert-a", prepare(client)["code"])
    b = pair(client)
    client.post("/sites", json={"name": "far", "location": "", "networks": "10.9.0.0/24"})  # fmt: skip
    d = pair(client, "far-1", "far")
    for who in (a, b, d):
        site_exchange(who, says())
    assert site_exchange(a, says(outer()))["outer"]
    # Nobody else, at this site or another, until the first one runs it.
    assert "outer" not in site_exchange(b, says(outer()))
    assert "outer" not in site_exchange(d, says(outer()))
    # The first went back: the others stay where they are.
    site_exchange(a, says(outer(rejected=[NEW], problem="It did not confirm in time.")))
    assert "outer" not in site_exchange(d, says(outer()))
    shown = client.get(STATUS).json()["connectors"][0]
    assert shown["update"] == "rolled_back" and OLD in shown["update_note"]
    # Retry tries it again, and says so to the site.
    uid = shown["id"]
    assert client.post(f"/connectors/{uid}/update").status_code == 200
    again = site_exchange(a, says(outer(rejected=[NEW])))["outer"]
    assert again["retry"] is True
    site_exchange(a, says(outer(NEW)))
    # Now each site goes, one computer at a time.
    assert site_exchange(b, says(outer()))["outer"]
    assert site_exchange(d, says(outer()))["outer"]
    # An older server release takes the installs back with it.
    server.ship("2026.12.29.1")
    assert outer_release.target("windows") == "2026.12.29.1"


def test_code_first_standby_first_and_manual(client, server):
    import connectors

    a = connectors.authenticate("cert-a", prepare(client)["code"])
    b = pair(client)
    # The connector's own code is behind: that comes first.
    old = dict(EMPTY, version=report(api=2, kind="windows"), outer=outer())
    jobs = site_exchange(a, old)
    assert jobs["update"] and "outer" not in jobs
    site_exchange(a, says(outer(NEW)))
    client.post("/connectors/failover", json={"site": SITE, "mode": "standby"})
    client.post("/connectors/updates", json={"site": SITE, "mode": "manual"})
    site_exchange(a, says(outer()))
    site_exchange(b, says(outer()))
    assert "outer" not in site_exchange(a, says(outer()))
    assert "outer" not in site_exchange(b, says(outer()))
    states = {c["update"] for c in client.get(STATUS).json()["connectors"]}
    assert states == {"available"}
    # One Update covers the code and the install, still one computer at a time.
    client.post("/connectors/patch", json={"site": SITE})
    got = [who for who in (a, b, a) if "outer" in site_exchange(who, says(outer()))]
    assert len(got) == 1


def dhcp(client, name="DC01"):
    import db

    login(client)
    made = client.post("/dhcp-servers", json={"site": SITE, "name": name}).json()
    with db.engine.begin() as c:
        db.run(
            c,
            "UPDATE dhcp_servers SET paired=:t,last_seen=:t WHERE id=:i",
            t=db.now(),
            i=made["id"],
        )
    return made["id"]


def relays(seen, release="x"):
    return {
        "digest": None,
        "release": release,
        "agents_seen": {
            uid: {"address": "10.0.0.5", "agent": "2.2.0", "release": "", "outer": o}
            for uid, o in seen.items()
        },
    }


def test_agents_follow_their_connector(client, server):
    import connectors

    a = connectors.authenticate("cert-a", prepare(client)["code"])
    one, two = dhcp(client), dhcp(client, "DC02")
    old = outer(None, wants="agent.msi")
    seen = {one: old, two: old}
    first = site_exchange(a, dict(says(outer()), dhcp=relays(seen)))
    assert first["outer"] and "outer" not in first["dhcp"]
    after = site_exchange(a, dict(says(outer(NEW)), dhcp=relays(seen)))["dhcp"]["outer"]
    assert after["agent"] in seen and after["name"] == "agent.msi"
    again = site_exchange(a, dict(says(outer(NEW)), dhcp=relays(seen)))["dhcp"]
    assert "outer" not in again
    seen[after["agent"]] = outer(NEW)
    last = site_exchange(a, dict(says(outer(NEW)), dhcp=relays(seen)))["dhcp"]["outer"]
    assert last["agent"] in seen and last["agent"] != after["agent"]
    # An agent of another site, or a made-up one, changes nothing.
    site_exchange(a, dict(says(outer(NEW)), dhcp=relays({"nobody": old, "x" * 99: 5})))  # fmt: skip


def test_agents_at_a_manual_site_do_not_get_ahead(client):
    import connector_release
    import connectors

    a = connectors.authenticate("cert-a", prepare(client)["code"])
    dhcp(client)
    behind = dict(EMPTY, version=report(api=2), dhcp=relays({}, None))
    current = dict(says(kind="docker"), dhcp=relays({}, None))
    assert site_exchange(a, behind)["dhcp"]["release"]
    client.post("/connectors/updates", json={"site": SITE, "mode": "manual"})
    assert "release" not in site_exchange(a, behind)["dhcp"]
    given = site_exchange(a, current)["dhcp"]["release"]
    assert given["manifest"]["version"] == connector_release.version(2)


# From the connector to an agent, over the real link --------------------------


def test_an_agent_gets_its_app_through_the_connector(tmp_path, monkeypatch, signer):
    import dhcp_role
    from test_agent_hardening import agents, linked, once

    monkeypatch.setattr(dhcp_role, "OUTER_BLOCK", 7001)
    started = []
    monkeypatch.setattr(outer_update, "bootstrap", started.append)
    said = {**outer(None, wants="agent.msi"), "handed": False}
    monkeypatch.setattr(dhcp_role, "outer_state", lambda state: said)

    async def scenario(listener, config):
        listener.apply(agents())
        assert (await once(config, tmp_path))["ok"]
        seen = next(iter(listener.seen.values()))
        assert seen["outer"]["wants"] == "agent.msi"
        assert not started
        uid = next(iter(listener.seen))
        offer = signer.offer()
        listener.apply({"outer": {"agent": uid, "name": "agent.msi", "offer": offer}})
        assert listener.outer.pop("fresh")
        listener.courier = outer_update.Courier(tmp_path / "for", "windows")
        listener.courier.apply(offer, "agent.msi")
        partial, _ = listener.courier.prepare()
        partial.write_bytes(SECOND)
        listener.courier.finish(partial)
        assert (await once(config, tmp_path))["ok"]

    linked(tmp_path, monkeypatch, scenario)
    assert len(started) == 1
    folder = started[0] / "updates" / "outer"
    target = tmp_path / "mine"
    target.mkdir()
    manifest, path, _ = outer_update.take(
        folder, target, "windows", "agent.msi", signer.server_key
    )
    assert manifest["version"] == NEW and path.read_bytes() == SECOND


def test_the_agent_brings_its_first_installer(tmp_path, monkeypatch, signer):
    monkeypatch.setattr(outer_update, "can_bootstrap", lambda: True)
    monkeypatch.setattr(outer_update, "outer", lambda kind: None)
    staged(tmp_path / "updates" / "outer", signer.offer(), SECOND)
    calls = []

    def start(*args):
        calls.append(args)

    with pytest.raises(Refused):  # no key from the setup code: nothing runs
        outer_update.bootstrap(tmp_path, start)
    assert not calls and outer_update.agent_report(tmp_path)["problem"]
    (tmp_path / "release.pub").write_text(signer.server_key)
    assert outer_update.bootstrap(tmp_path, start)
    assert "/qn /norestart" in calls[0][2]
    said = outer_update.agent_report(tmp_path)
    assert said["updater"] and said["handed"] and said["state"] == "installing"
    late = outer_update.agent_report(tmp_path, lambda: time.time() + 5000)
    assert late["rejected"] == [NEW] and "did not finish" in late["problem"]


def test_the_agent_asks_again_after_an_update_ended(tmp_path, monkeypatch, signer):
    """The offer file stays behind: it must not keep the next version away."""
    running, state = [OLD], tmp_path / "status.json"
    monkeypatch.setattr(outer_update, "outer", lambda kind: running[0])
    monkeypatch.setattr(outer_update, "status_path", lambda kind: state)

    def handed(word, later=0):
        t = time.time() + later
        outer_update.write_json(state, {"at": t, "state": word})
        return outer_update.agent_report(tmp_path, lambda: t)["handed"]

    assert not handed("idle")
    staged(tmp_path / "updates" / "outer", signer.offer(), SECOND)
    assert handed("idle") and handed("installing", 600)
    # "refused" may be about an earlier offer until the updater had time to look.
    assert handed("refused") and not handed("refused", 200)
    running[0] = NEW
    assert not handed("idle")


def test_the_connector_waits_for_the_updater_to_look(tmp_path, signer):
    status = tmp_path / "status.json"
    courier = outer_update.Courier(tmp_path, "windows", status)
    assert courier.apply(signer.offer(), "connector.msi")
    courier.folder.mkdir()
    courier.hand_over(lambda: 0)
    outer_update.write_json(status, {"at": time.time(), "state": "refused"})
    assert courier.holding(lambda: 60) and not courier.holding(lambda: 200)


def test_download_over_a_real_hub(client, server, monkeypatch, tmp_path):
    """The connector's download from the hub's stream, cut once in the middle."""
    from contextlib import asynccontextmanager

    import connector
    import connector_hub as hub
    import connectors

    monkeypatch.setattr(hub, "FILE_BLOCK", 9000)
    monkeypatch.setattr(connectors, "known", lambda f: True)
    cuts = [2]

    class Wire:
        def __init__(self):
            self.queue = asyncio.Queue()

        async def send(self, frame):
            await self.queue.put(frame)

    @asynccontextmanager
    async def outbound(*_):
        wire = Wire()

        class Site:
            async def send(self, hello):
                await hub.outer_stream(wire, b"cert", hello)

            async def recv(self):
                if cuts[0] == 0:
                    cuts[0] = -1
                    raise OSError("cut", "twice")
                cuts[0] -= 1
                return await wire.queue.get()

        yield Site()

    real = asyncio.sleep
    monkeypatch.setattr(connector, "outbound", outbound)
    monkeypatch.setattr(connector.asyncio, "sleep", lambda s: real(0))
    courier = outer_update.Courier(tmp_path / "state", "windows")
    courier.apply(server.offer(), "connector.msi")
    asyncio.run(connector.outer_fetch("h", 443, None, tmp_path, courier))
    assert courier.ready
    assert (courier.folder / courier.entry["sha256"]).read_bytes() == FIRST


def test_update_pressed_while_one_is_under_way(client, server):
    """Pressing Update just after the offer went out does not hide what happens."""
    import connectors

    a = connectors.authenticate("cert-a", prepare(client)["code"])

    def native(**said):
        return says(outer(kind="native", **said), kind="native")

    assert site_exchange(a, native())["outer"]
    uid = client.get(STATUS).json()["connectors"][0]["id"]
    assert client.post(f"/connectors/{uid}/update").status_code == 200
    assert "outer" not in site_exchange(a, native())
    assert client.get(STATUS).json()["connectors"][0]["update"] == "updating"
    # The site could not install it: the page says why, and Update tries again.
    failed = native(state="refused", problem="Could not download uv from github.com.")
    site_exchange(a, failed)
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET outer_offered_at=outer_offered_at-300")
        db.run(c, "UPDATE site_connectors SET outer_requested=NULL")
    assert "outer" not in site_exchange(a, failed)
    shown = client.get(STATUS).json()["connectors"][0]
    assert shown["update"] == "queued"
    assert "github.com" in shown["update_note"]
    assert "sudo stratum-site update" in shown["update_note"]
    assert client.post(f"/connectors/{uid}/update").status_code == 200
    assert site_exchange(a, failed)["outer"]


def test_matching_code_carries_the_version_of_the_server(client, server, monkeypatch):
    """Two Stratum versions in a row can ship the same code for the sites."""
    import connectors

    a = connectors.authenticate("cert-a", prepare(client)["code"])
    monkeypatch.setenv("STRATUM_VERSION", "2026.12.26.4")
    site_exchange(a, says(outer(NEW)))
    with db.engine.begin() as c:
        connector_updates.remember(c)
    monkeypatch.setenv("STRATUM_VERSION", "2026.12.26.6")
    shown = client.get(STATUS).json()["connectors"][0]
    assert (shown["version"], shown["update"]) == ("2026.12.26.6", "current")


def test_the_linux_service_keeps_reporting_after_a_code_update(tmp_path, monkeypatch):
    """The launcher swaps in the outer_update of a release and keeps the installed
    outer_linux, in one process: the Linux service must still say what it runs."""
    import importlib.util
    from types import SimpleNamespace

    import connector
    import outer_linux

    spec = importlib.util.spec_from_file_location("outer_update", outer_update.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    assert "native" not in fresh.FILES
    monkeypatch.setitem(sys.modules, "outer_update", fresh)
    monkeypatch.setattr(connector, "outer_update", fresh)
    monkeypatch.setenv("OUTER_STATUS", str(tmp_path / "status.json"))
    try:
        connector.outer_ready(
            SimpleNamespace(kind="native", writable=True, state=tmp_path)
        )
        said = connector.OUTER["own"].report()
        assert (said["kind"], said["version"]) == ("native", outer_linux.VERSION)
    finally:
        monkeypatch.undo()
        importlib.reload(outer_linux)
        connector.OUTER.update(own=None, agents=None, tasks={})
