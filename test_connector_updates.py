"""Signed connector updates: offers from the hub, staging, trial and rollback.

Everything runs on loopback with temporary keys and simulated devices.
"""

import asyncio
import base64
import importlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import site_exchange
from test_app import device, login
from test_connectors import EMPTY, PAIR, SITE, STATUS, prepare

OLD = "0" * 64


def report(code=OLD, **extra):
    return {
        "code": code,
        "mode": "installed",
        "api": 1,
        "kind": "docker",
        "updates": True,
        "problem": None,
        "rejected": [],
        **extra,
    }


def said(info):
    return dict(EMPTY, version=info)


def resign(offer, manifest, key=None):
    """Sign a changed manifest with the central key (or another key)."""
    import connector_release
    import connector_runtime

    signer = key or connector_release.signing_key()[0]
    raw = signer.public_key().public_bytes_raw()
    return dict(
        offer,
        manifest=manifest,
        key=base64.b64encode(raw).decode(),
        signature=base64.b64encode(
            signer.sign(connector_runtime.canonical(manifest))
        ).decode(),
    )


@pytest.fixture
def modules():
    """Leave the connector modules as they were for the other tests."""
    import connector_release
    import connector_runtime

    names = (*connector_runtime.modules(), *connector_release.ADDED)
    saved = {m: sys.modules.get(m) for m in names}
    finders = list(sys.meta_path)
    yield
    sys.meta_path[:] = finders
    for name, module in saved.items():
        if module is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = module
    # The update loaded outer_linux again, with an outer_update that is gone now.
    linux = sys.modules.get("outer_linux")
    if linux and linux.outer_update is not sys.modules.get("outer_update"):
        importlib.reload(linux)


def test_hub_offers_one_connector_at_a_time(client, monkeypatch):
    import connector_release
    import connectors
    import outer_release

    # The code only: the signed installs around it have test_outer_update.py.
    monkeypatch.setattr(outer_release, "target", lambda kind: None)
    first = prepare(client)
    second = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()
    a = connectors.authenticate("cert-a", first["code"])
    b = connectors.authenticate("cert-b", second["code"])
    target = connector_release.version()

    # Older site services report nothing and are never offered code.
    assert "update" not in site_exchange(a, EMPTY)
    view = client.get(STATUS).json()
    assert view["connectors"][0]["update"] == "unknown"
    assert view["release"]["version"] == target
    assert "PRIVATE" not in client.get(STATUS).text

    # The first connector gets the signed release and claims no new work meanwhile.
    jobs = site_exchange(a, said(report()))
    offer = jobs["update"]
    assert offer["manifest"]["version"] == target and "poll" not in jobs
    assert set(offer["files"]) == set(connector_release.FILES)
    assert len(client.get(STATUS).json()["release"]["key"]) == 64  # fingerprint only
    assert client.get(STATUS).json()["connectors"][0]["update"] == "updating"
    # Not twice in a row, and not to the second connector at the same time.
    assert "update" not in site_exchange(a, said(report()))
    assert "update" not in site_exchange(b, said(report()))
    # A holding connector finishes what it has and takes nothing new.
    assert "poll" not in site_exchange(b, dict(said(report()), hold=True))

    # The second waits for a confirmed update, even after a trial reports the target.
    site_exchange(a, said(report(target, mode="trial")))
    assert "update" not in site_exchange(b, said(report()))
    assert client.get(STATUS).json()["connectors"][0]["update"] == "updating"
    site_exchange(a, said(report(target, mode="current")))
    assert site_exchange(b, said(report()))["update"]
    site_exchange(b, said(report(target, mode="current")))
    view = client.get(STATUS).json()
    assert [c["update"] for c in view["connectors"]] == ["current", "current"]
    # Connectors are named by the Stratum release their code shipped with.
    assert view["connectors"][0]["version"] == connector_release.label()
    assert view["connectors"][0]["code"] == target[:12]

    # A rolled-back release is not offered again and shows on the site.
    site_exchange(
        a,
        said(
            report(
                OLD,
                rejected=[target],
                problem="The update did not start and was rolled back.",
            )
        ),
    )
    assert client.get(STATUS).json()["connectors"][0]["update"] == "rolled_back"
    import db

    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET offered_at=0")
    assert "update" not in site_exchange(a, said(report(OLD, rejected=[target])))

    # An incompatible site says why once and is not sent the same release again.
    site_exchange(
        b,
        said(
            report(
                OLD,
                problem="Incompatible: reinstall the connector to update httpx 9.9.",
            )
        ),
    )
    view = client.get(STATUS).json()
    assert view["connectors"][1]["update"] == "incompatible"
    assert "httpx 9.9" in view["connectors"][1]["update_note"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET offered_at=0")
    assert "update" not in site_exchange(
        b, said(report(OLD, problem="Incompatible: x"))
    )

    # A connector that cannot write its update folder is never offered.
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET offered=NULL,offered_at=NULL")
    assert "update" not in site_exchange(b, said(report(updates=False)))
    assert client.get(STATUS).json()["connectors"][1]["update"] == "blocked"

    # Malformed reports close the session, like any rejected report.
    with pytest.raises(ValueError):
        site_exchange(a, said(report(code="not-hex")))

    # Updates can be turned off on the hub.
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    assert "update" not in site_exchange(b, said(report()))
    assert client.get(STATUS).json()["release"]["enabled"] is False


def test_standby_first_and_manual_policy(client):
    import connectors
    import db

    first = prepare(client)
    second = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()
    a = connectors.authenticate("cert-a", first["code"])
    b = connectors.authenticate("cert-b", second["code"])
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET connected_at=0,relay_seen=:t", t=db.now())
    assert client.post(
        "/connectors/failover", json={"site": SITE, "mode": "standby"}
    ).is_success
    site_exchange(b, said(report()))  # the standby reports its version
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET offered=NULL,offered_at=NULL")
    # The active connector waits while an eligible standby has not updated.
    assert "update" not in site_exchange(a, said(report()))
    assert site_exchange(b, said(report()))["update"]

    # Manual: nothing is offered until an administrator asks for this connector.
    bad = {"site": SITE, "mode": "sometimes"}
    assert client.post("/connectors/updates", json=bad).status_code == 422
    assert client.post(
        "/connectors/updates", json={"site": SITE, "mode": "manual"}
    ).is_success
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET offered=NULL,offered_at=NULL")
    assert "update" not in site_exchange(b, said(report()))
    assert client.get(STATUS).json()["connectors"][1]["update"] == "available"
    assert client.post(f"/connectors/{second['id']}/update", json={}).is_success
    assert site_exchange(b, said(report()))["update"]
    assert "request connector update" in client.get("/audit").text

    # Other organizations and viewers cannot change updates.
    org = client.post(
        "/organizations", json={"name": "Other", "collector": "east"}
    ).json()
    client.headers["X-Stratum-Organization"] = org["id"]
    assert client.post(f"/connectors/{second['id']}/update", json={}).status_code == 404
    assert (
        client.post(
            "/connectors/updates", json={"site": SITE, "mode": "auto"}
        ).status_code
        == 404
    )
    del client.headers["X-Stratum-Organization"]
    login(client, "viewer")
    assert client.post(f"/connectors/{second['id']}/update", json={}).status_code == 403


def test_a_release_brings_modules_the_install_does_not_list(
    client, tmp_path, modules, monkeypatch
):
    import connector_release
    import connector_runtime

    # What came after the last signed installs.
    # The signed install lists them (connector_runtime.EXTRA).
    assert {"sealed", "site_box", "lan_watch", "decoy", "dns_watch"} <= set(
        connector_runtime.EXTRA
    )
    monkeypatch.setattr(connector_release, "ADDED", ("firewall_tunnel",))
    monkeypatch.delitem(sys.modules, "firewall_tunnel", raising=False)
    # So a new site-side module needs no new signed install (connector_release.ADDED).
    assert not set(connector_release.ADDED) & set(connector_runtime.modules())
    offer = connector_release.current(2)
    runtime = connector_runtime.Runtime(tmp_path / "state")
    assert runtime.stage(offer)
    version, mode = runtime.choose()
    assert (version, mode) == (offer["manifest"]["version"], "trial")
    loaded = runtime.activate(version)
    served = tmp_path / "state" / "releases" / version
    assert served in connector_runtime.Path(loaded.__file__).parents
    added = importlib.import_module("firewall_tunnel")
    assert served in connector_runtime.Path(added.__file__).parents


def test_a_release_fits_the_launchers_in_the_field():
    """Launchers installed before 2026-12-26 refuse a release of more than 32 files.
    They move on only with a new signed install, so more modules would strand them."""
    import connector_release

    assert len(connector_release.files(2)) <= 32


def test_runtime_verifies_stages_and_rolls_back(client, tmp_path, modules, monkeypatch):
    import connector_release
    import connector_runtime

    # This checkout as both the install and the release.
    monkeypatch.setattr(connector_release, "ADDED", ())

    # This launcher is API 2: it runs the release with the site-side modules too.
    offer = connector_release.current(2)
    runtime = connector_runtime.Runtime(tmp_path / "state")
    assert runtime.base == connector_release.version(2)
    assert set(offer["files"]) == set(connector_release.files(2))
    # The installed code already matches, so there is nothing to stage.
    assert not runtime.stage(offer)

    # A release with a changed module, signed by central.
    files = dict(offer["files"])
    source = connector_runtime.zlib.decompress(base64.b64decode(files["connector.py"]))
    changed = source + b"\nRELEASE_MARKER = 'trial'\n"
    files["connector.py"] = base64.b64encode(
        connector_runtime.zlib.compress(changed)
    ).decode()
    hashes = dict(offer["manifest"]["files"])
    hashes["connector.py"] = connector_runtime.hashlib.sha256(changed).hexdigest()
    manifest = dict(
        offer["manifest"], files=hashes, version=connector_runtime.digest(hashes)
    )
    release = resign(dict(offer, files=files), manifest)
    version = manifest["version"]

    # Tampered files, another signing key and mismatched packages are refused.
    with monkeypatch.context() as patch:
        patch.setattr(connector_runtime, "MAX_BYTES", 1)
        assert not runtime.stage(release) and "do not match" in runtime.problem
    broken = dict(release, files=dict(files, **{"drivers.py": files["routing.py"]}))
    assert not runtime.stage(broken) and "do not match" in runtime.problem
    unsigned = dict(release, manifest=dict(manifest, label="changed"))
    assert not runtime.stage(unsigned) and "signature" in runtime.problem
    other = resign(dict(offer, files=files), manifest, Ed25519PrivateKey.generate())
    needs = dict(manifest, requires=dict(manifest["requires"], httpx="9.9"))
    assert not runtime.stage(resign(dict(offer, files=files), needs))
    assert runtime.problem.startswith("Incompatible") and "httpx 9.9" in runtime.problem
    assert not (
        tmp_path / "state" / "release.pub"
    ).exists()  # refused offers pin nothing

    # A good release is staged, pinned to the key, and first runs on trial.
    assert runtime.stage(release)
    assert (tmp_path / "state" / "release.pub").is_file()
    assert not runtime.stage(other)
    assert "different release key" in runtime.problem
    assert runtime.choose() == (version, "trial")
    module = runtime.activate(version)
    assert module.RELEASE_MARKER == "trial"
    # A start that never confirms is rolled back and never tried again.
    assert runtime.choose() == (None, "installed")
    assert version in runtime.rejected()
    assert not runtime.stage(release)
    assert not hasattr(runtime.activate(None), "RELEASE_MARKER")

    # Confirmed releases become current, and survive a restart.
    fresh = connector_runtime.Runtime(tmp_path / "again")
    assert fresh.stage(release)
    fresh.version, fresh.mode = fresh.choose()
    fresh.healthy()
    assert fresh.choose() == (version, "current")
    assert fresh.describe()["code"] == version
    # A current release whose files change on disk is not loaded.
    (tmp_path / "again" / "releases" / version / "drivers.py").write_text(
        "raise SystemExit"
    )
    assert fresh.choose() == (None, "installed")


def test_serve_falls_back_from_a_broken_release(tmp_path, monkeypatch):
    import connector_runtime

    runtime = connector_runtime.Runtime(tmp_path)
    version = "a" * 64
    runtime.write("trial.json", {"version": version, "tries": 0})
    monkeypatch.setattr(runtime, "verify_folder", lambda v: {"version": v})
    ran = []

    class Broken:
        @staticmethod
        async def run(host, folder, **options):
            ran.append("release")
            raise RuntimeError("bad release")

    class Installed:
        @staticmethod
        async def run(host, folder, **options):
            ran.append("installed")
            assert options["runtime"] is runtime

    monkeypatch.setattr(runtime, "activate", lambda v: Broken if v else Installed)
    asyncio.run(runtime.serve("hub.example.net", tmp_path))
    assert ran == ["release", "installed"]
    assert version in runtime.rejected()

    # A release that never reaches the hub is stopped after the trial period.
    ran.clear()
    later = "b" * 64
    runtime.write("trial.json", {"version": later, "tries": 0})
    monkeypatch.setattr(connector_runtime, "TRIAL_SECONDS", 0.2)

    class Silent:
        @staticmethod
        async def run(host, folder, **options):
            ran.append("silent")
            await asyncio.sleep(30)

    monkeypatch.setattr(runtime, "activate", lambda v: Silent if v else Installed)
    asyncio.run(runtime.serve("hub.example.net", tmp_path))
    assert ran == ["silent", "installed"] and later in runtime.rejected()

    # A trial that returns early must also restore the service.
    ran.clear()
    stopped = "c" * 64
    runtime.write("trial.json", {"version": stopped, "tries": 0})

    class Stopped:
        @staticmethod
        async def run(host, folder, **options):
            ran.append("stopped")

    monkeypatch.setattr(runtime, "activate", lambda v: Stopped if v else Installed)
    asyncio.run(runtime.serve("hub.example.net", tmp_path))
    assert ran == ["stopped", "installed"] and stopped in runtime.rejected()


def test_update_over_loopback(client, monkeypatch, tmp_path, modules):
    """A connector on the old code takes the central release, restarts and confirms it."""
    import connector
    import connector_hub
    import connector_lab
    import connector_release
    import connector_runtime

    pairing = prepare(client)
    host = "127.0.0.1"
    root = tmp_path / "pki"
    connector_lab.generate(root, host, 1)
    site = root / "site"
    (site / "pairing-code").write_text(pairing["code"])

    # Central runs newer connector code than the site.
    central = tmp_path / "central"
    central.mkdir()
    for name in connector_release.files(2):
        shutil.copy(connector_release.ROOT / name, central / name)
    with (central / "connector.py").open("a") as out:
        out.write("\nRELEASE_MARKER = 'central'\n")
    shutil.copy(connector_release.ROOT / "requirements-connector.txt", central)
    monkeypatch.setattr(connector_release, "ROOT", central)

    def responder(request):
        body = {
            "chassis_id": "Lab-N9K",
            "proc_board_id": "SIM-20",
            "kickstart_ver_str": "10.3(4)",
        }
        if "interface" in request.content.decode():
            body = {
                "TABLE_interface": {
                    "ROW_interface": {"interface": "Eth1/1", "state": "connected"}
                }
            }
        return httpx.Response(
            200,
            json={"ins_api": {"outputs": {"output": {"body": body, "code": "200"}}}},
        )

    transport = httpx.MockTransport(responder)
    real = connector_runtime.Runtime.activate

    def activate(self, version):
        module = real(self, version)
        # The freshly loaded drivers module still reads simulated devices only.
        monkeypatch.setitem(
            sys.modules["drivers"].DRIVERS,
            "nxos",
            lambda: sys.modules["drivers"].Nexus(transport),
        )
        return module

    monkeypatch.setattr(connector_runtime.Runtime, "activate", activate)
    state = tmp_path / "state"
    runtime = connector_runtime.Runtime(
        state, kind="native", pinned=site / "release.pub"
    )
    # The launcher is API 2, so the hub offers the release with the site modules.
    target = connector_release.version(2)
    assert runtime.base != target

    async def wait_for(fn):
        async with asyncio.timeout(40):
            while not fn():
                await asyncio.sleep(0.1)

    async def exercise():
        async with connector_hub.listener(host, 0, root / "hub") as server:
            bound = server.sockets[0].getsockname()[1]
            task = asyncio.create_task(runtime.serve(host, site, port=bound))
            try:
                await wait_for(lambda: runtime.mode == "current" or task.done())
                if task.done():
                    task.result()
                assert runtime.version == target
                assert sys.modules["connector"].RELEASE_MARKER == "central"
                assert (
                    json.loads((state / "current.json").read_text())["version"]
                    == target
                )

                def caught_up():
                    rows = client.get(STATUS).json()["connectors"]
                    return rows[0]["update"] == "current"

                await wait_for(caught_up)
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    asyncio.run(exercise())
    assert connector  # the installed module object is untouched
    assert device["password"] not in (state / "current.json").read_text()


def test_patch_site_and_retry_from_health(client, tmp_path, modules):
    import connector_release
    import connector_runtime
    import connectors
    import db

    first = prepare(client)
    second = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()
    a = connectors.authenticate("cert-a", first["code"])
    b = connectors.authenticate("cert-b", second["code"])
    target = connector_release.version()
    assert client.post(
        "/connectors/updates", json={"site": SITE, "mode": "manual"}
    ).is_success
    # a rolled the release back once; b is simply behind.
    site_exchange(a, said(report(rejected=[target], problem="Rolled back.")))
    site_exchange(b, said(report()))
    states = [c["update"] for c in client.get(STATUS).json()["connectors"]]
    assert states == ["rolled_back", "available"]

    # Patch site asks every connector that is behind, and they go one at a time.
    patched = client.post("/connectors/patch", json={"site": SITE})
    assert patched.json() == {"requested": 2}
    view = client.get(STATUS).json()
    assert [c["update"] for c in view["connectors"]] == ["requested", "requested"]
    retry = site_exchange(a, said(report(rejected=[target])))["update"]
    assert retry["retry"] is True  # the rolled-back release is tried once more
    assert "update" not in site_exchange(b, said(report()))  # waits for a
    site_exchange(a, said(report(target)))
    assert "retry" not in site_exchange(b, said(report()))["update"]
    assert "patch connectors" in client.get("/audit").text

    # The site clears its rejection only for an explicit retry that verifies.
    runtime = connector_runtime.Runtime(tmp_path / "state")
    offer = connector_release.current()
    files = dict(offer["files"])
    source = connector_runtime.zlib.decompress(base64.b64decode(files["connector.py"]))
    changed = source + b"\n# patched\n"
    files["connector.py"] = base64.b64encode(
        connector_runtime.zlib.compress(changed)
    ).decode()
    hashes = dict(
        offer["manifest"]["files"],
        **{"connector.py": connector_runtime.hashlib.sha256(changed).hexdigest()},
    )
    manifest = dict(
        offer["manifest"], files=hashes, version=connector_runtime.digest(hashes)
    )
    release = resign(dict(offer, files=files), manifest)
    runtime.write("rejected.json", [manifest["version"]])
    assert not runtime.stage(release)
    assert not runtime.stage(dict(release, retry=True, signature=release["key"]))
    assert manifest["version"] in runtime.rejected()
    assert runtime.stage(dict(release, retry=True))
    assert manifest["version"] not in runtime.rejected()

    # Viewers and other organizations cannot patch.
    org = client.post(
        "/organizations", json={"name": "Other", "collector": "east"}
    ).json()
    client.headers["X-Stratum-Organization"] = org["id"]
    assert client.post("/connectors/patch", json={"site": SITE}).status_code == 404
    del client.headers["X-Stratum-Organization"]
    login(client, "viewer")
    assert client.post("/connectors/patch", json={"site": SITE}).status_code == 403
    with db.engine.connect() as c:
        assert db.run(c, "SELECT COUNT(*) FROM site_connectors").scalar() == 2


def test_connectors_follow_central_after_a_rollback(client):
    """The updater's follow-up asks every connector behind central to switch,
    even at a manual site, and leaves connectors already on it alone."""
    import connector_release
    import connectors
    import updater

    first = prepare(client)
    second = client.post("/connectors", json=dict(PAIR, name="branch-2")).json()
    a = connectors.authenticate("cert-a", first["code"])
    b = connectors.authenticate("cert-b", second["code"])
    central = connector_release.version()
    assert client.post(
        "/connectors/updates", json={"site": SITE, "mode": "manual"}
    ).is_success
    # A runs newer code than central now runs; B already runs central's code.
    site_exchange(a, said(report()))
    site_exchange(b, said(report(code=central)))
    assert "update" not in site_exchange(a, said(report()))
    # The same command the updater runs inside the API container.
    done = subprocess.run(
        [sys.executable, "-c", updater.FOLLOW],
        cwd=Path(updater.__file__).parent,
        capture_output=True,
        text=True,
        check=True,
    )
    result = json.loads(done.stdout.strip().splitlines()[-1])
    assert result == {"version": central, "requested": 1}
    offer = site_exchange(a, said(report()))["update"]
    assert offer["manifest"]["version"] == central
    assert "update" not in site_exchange(b, said(report(code=central)))
