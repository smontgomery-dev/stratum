"""./stratumctl console-grant: one switch, a confirmed host key, files only the API reads."""

import json

import asyncssh
import pytest

import console_grants
import db
from test_app import device, login


@pytest.fixture
def out(tmp_path, monkeypatch):
    monkeypatch.setattr(console_grants, "OUT", tmp_path)
    key = asyncssh.generate_private_key("ssh-ed25519")

    async def host_key(address, port=22):
        return key

    monkeypatch.setattr(console_grants, "host_key", host_key)
    answers = iter(["yes", "netops"])
    monkeypatch.setattr(
        console_grants,
        "ask",
        lambda prompt, secret=False: "console-only" if secret else next(answers),
    )
    return tmp_path, key


def enrolled(client, **extra):
    login(client)
    return client.post(
        "/devices", json={**device, "platform": "iosxe", **extra}
    ).json()["id"]


def test_grant_writes_grants_and_known_hosts(client, out, monkeypatch):
    folder, _ = out
    uid = enrolled(client)
    assert console_grants.main(["lab", "--days", "7"]) == 0
    grants = json.loads((folder / "grants.json").read_text())
    assert [g["actor"] for g in grants] == ["admin"]
    entry = grants[0]
    assert entry["device"] == uid and entry["address"] == device["address"]
    assert entry["access"] == "configure" and entry["username"] == "netops"
    assert entry["password"] == "console-only"
    assert entry["known_hosts"] == "/console-secrets/known_hosts"
    assert 6 * 86400 < entry["expires"] - db.now() <= 7 * 86400
    line = (folder / "known_hosts").read_text().strip()
    assert line.startswith(device["address"] + " ssh-ed25519 ")
    assert oct((folder / "grants.json").stat().st_mode & 0o777) == "0o600"
    # Running again replaces this switch's grant and key instead of adding more.
    monkeypatch.setattr(
        console_grants, "ask", lambda prompt, secret=False: "x" if secret else "yes"
    )
    assert console_grants.main(["192.0.2.20"]) == 0
    assert len(json.loads((folder / "grants.json").read_text())) == 1
    assert len((folder / "known_hosts").read_text().splitlines()) == 1
    assert console_grants.main(["lab", "--remove"]) == 0
    assert json.loads((folder / "grants.json").read_text()) == []


def test_unconfirmed_key_changes_nothing(client, out, monkeypatch):
    folder, _ = out
    enrolled(client)
    monkeypatch.setattr(console_grants, "ask", lambda prompt, secret=False: "no")
    assert console_grants.main(["lab"]) == 1
    assert not (folder / "grants.json").exists()


def test_connector_sites_and_unknown_switches_are_refused(client, out, monkeypatch):
    folder, _ = out
    enrolled(client)
    # Polled by another collector, as a connector site's switches are.
    monkeypatch.setenv("COLLECTOR", "site-a")
    assert console_grants.main(["lab"]) == 3
    assert console_grants.main(["missing"]) == 2
    assert not (folder / "grants.json").exists()


def test_grant_matches_what_the_gateway_accepts(client, out, monkeypatch):
    folder, _ = out
    uid = enrolled(client)
    assert console_grants.main(["lab"]) == 0
    hosts = folder / "known_hosts"
    grants = json.loads((folder / "grants.json").read_text())
    grants[0]["known_hosts"] = str(hosts)
    (folder / "grants.json").write_text(json.dumps(grants))
    monkeypatch.setenv("STRATUM_CONSOLE_GRANTS", str(folder / "grants.json"))
    access = client.get(f"/devices/{uid}/access").json()
    assert access == {"access": "configure"}


def test_host_key_is_read_from_a_real_ssh_server():
    import asyncio

    async def scenario():
        key = asyncssh.generate_private_key("ssh-ed25519")
        server = await asyncssh.listen(
            "127.0.0.1", 0, server_host_keys=[key], process_factory=lambda p: None
        )
        port = server.sockets[0].getsockname()[1]
        try:
            found = await console_grants.host_key("127.0.0.1", port)
        finally:
            server.close()
            await server.wait_closed()
        assert found.get_fingerprint("sha256") == key.get_fingerprint("sha256")
        line = console_grants.known_hosts_line("127.0.0.1", found)
        assert asyncssh.import_known_hosts(line + "\n")

    asyncio.run(asyncio.wait_for(scenario(), 20))
