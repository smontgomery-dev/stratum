"""Connector traffic (2026-12-19): the hub counts what each site connector sends
and the Connector traffic page ranks sites by it. Documentation addresses only."""

import shutil
import subprocess
from pathlib import Path

import pytest

import hub_traffic
from conftest import site_exchange
from test_connectors import EMPTY, PAIR, SITE
from test_firewall_logs import TRAFFIC, site_with_firewall


def test_counts_split_syslog_traps_firewall_and_results():
    message = dict(
        EMPTY,
        poll={"id": "job"},
        check="busy",
        scan=None,
        syslog=[
            {"source": "192.0.2.20", "raw": "<187>link down"},
            {"source": "192.0.2.20", "raw": "<187>link up"},
            {"source": "192.0.2.21", "trap": {"oid": "1.3.6.1.6.3.1.1.5.3"}},
            {"source": "192.0.2.1", "raw": "<134>filterlog"},
        ],
    )
    measured = hub_traffic.counts(message, firewall_lines=1)
    assert measured["syslog"] == 2 and measured["traps"] == 1
    assert measured["firewall"] == 1 and measured["results"] == 1
    assert measured["bytes"] > 100
    idle = hub_traffic.counts(dict(EMPTY))
    assert idle == {**idle, "syslog": 0, "traps": 0, "firewall": 0, "results": 0}


def test_loudest_site_ranks_first(client, monkeypatch, tmp_path):
    import connector_pki
    import connectors
    from test_tunnel import site_folder

    monkeypatch.setenv("CONNECTOR_HOST", "hub.example.net")
    connector_pki.hub_folder()
    site_with_firewall(client)
    added = client.post("/sites", json={"name": "quiet", "networks": "192.0.2.224/28"})
    assert added.is_success, added.text

    def pair(site, name, folder):
        code = client.post("/connectors", json=dict(PAIR, site=site, name=name)).json()[
            "code"
        ]
        _, fingerprint = site_folder(folder, connector_pki)
        return connectors.authenticate(fingerprint, code)

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    loud = pair(SITE, "loud-1", tmp_path / "a")
    quiet = pair("quiet", "quiet-1", tmp_path / "b")

    lines = [TRAFFIC["pfsense"][0]] * 40
    records = [
        {"source": "192.0.2.1", "raw": line, "transport": "udp"} for line in lines
    ]
    records += [
        {
            "source": "192.0.2.20",
            "raw": "<187>%LINK-3-UPDOWN: Gi1/0/1 down",
            "transport": "udp",
        }
    ] * 5
    site_exchange(loud, dict(EMPTY, syslog=records))
    site_exchange(loud, dict(EMPTY))
    site_exchange(quiet, dict(EMPTY))

    data = client.get("/traffic/connectors?hours=1").json()
    sites = {s["site"]: s for s in data["sites"]}
    assert [s["site"] for s in data["sites"]] == [SITE, "quiet"]
    assert sites[SITE]["exchanges"] == 2 and sites["quiet"]["exchanges"] == 1
    assert sites[SITE]["firewall"] == 40 and sites[SITE]["syslog"] == 5
    assert sites[SITE]["lines"] == 45 and sites["quiet"]["lines"] == 0
    assert sites[SITE]["share"] > 0.9
    assert data["connectors"][0]["name"] == "loud-1"
    assert data["connectors"][0]["last_seen"]
    assert {t["site"] for t in data["timeline"]} == {SITE, "quiet"}
    # One site only, and nothing for a window with no exchanges.
    only = client.get("/traffic/connectors?site=quiet").json()
    assert [s["site"] for s in only["sites"]] == ["quiet"]
    # Older than a day: outside the default window. Older than the keep time: pruned.
    with hub_traffic.db.engine.begin() as c:
        hub_traffic.run(c, "UPDATE connector_traffic SET bucket=bucket-90000")
    assert client.get("/traffic/connectors").json()["sites"] == []
    assert client.get("/traffic/connectors?hours=48").json()["sites"]
    with hub_traffic.db.engine.begin() as c:
        hub_traffic.run(c, "UPDATE connector_traffic SET bucket=bucket-400*86400")
        hub_traffic.prune(c)
        assert not hub_traffic.run(c, "SELECT COUNT(*) FROM connector_traffic").scalar()


def test_scoped_user_cannot_read_another_site():
    with pytest.raises(Exception) as refused:
        hub_traffic.summary({"tenant": "default", "scope": "branch"}, site="other")
    assert getattr(refused.value, "status_code", None) == 403


def test_only_global_administrators_see_connector_traffic(client):
    from test_tenant_isolation import TEST_PASS, login, provision

    provision(client)
    for body in (
        {"access": "read", "username": "alpha-viewer"},
        {
            "access": "none",
            "username": "site-admin",
            "sites": [{"site": "alphasite", "privilege": "full"}],
        },
    ):
        added = client.post("/members", json=dict(body, password=TEST_PASS))
        assert added.is_success, added.text
    assert client.get("/traffic/connectors").status_code == 200
    for name in ("alpha-admin", "site-admin", "alpha-viewer", "bravo-admin"):
        login(client, name)
        assert client.get("/inventory").status_code == 200
        assert client.get("/traffic/connectors").status_code == 403, name


# Application icons -----------------------------------------------------------

ROOT = Path(__file__).parent


def test_colour_logos_are_inert_and_belong_to_products():
    import re

    text = (ROOT / "app_logos.js").read_text()
    assert "const appColourLogos" in text
    section = text.split("const appColourLogos", 1)[1]
    import app_logos

    assert not app_logos.UNSAFE.search(section)
    names = set(re.findall(r'^"([^"]+)":"<svg', section, re.MULTILINE))
    assert {
        "Microsoft",
        "Microsoft 365",
        "Microsoft Teams",
        "Gmail",
        "Google Search",
    } <= names
    assert "Private Internet Access" in names and "Netflix" in names
    products = (ROOT / "app_icons.js").read_text()
    for name in names:
        assert f"['{name}'," in products or f'["{name}",' in text, name


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_app_names_and_hosts_resolve_to_logos():
    script = """
    const fs = require('fs');
    const src = fs.readFileSync('app_logos.js', 'utf8') + '\\n' + fs.readFileSync('app_icons.js', 'utf8')
      + '\\nmodule.exports = appIcons;';
    const m = {exports: {}}; new Function('module', src)(m); const a = m.exports;
    const out = {};
    for (const n of process.argv.slice(1)) {
      const r = n.includes('.') && !/[A-Z]/.test(n) ? a.resolveHost(n) : a.resolve(n);
      out[n] = [r, a.kind(r)];
    }
    out.html = a.app('Microsoft.Teams');
    console.log(JSON.stringify(out));
    """
    import json

    cases = {
        "Microsoft.Teams": ["Microsoft Teams", "colour"],
        "Microsoft.Office.365": ["Microsoft 365", "colour"],
        "Microsoft.Outlook": ["Outlook", "colour"],
        "Gmail": ["Gmail", "colour"],
        "Google.Search": ["Google Search", "colour"],
        "Netflix": ["Netflix", "colour"],
        "Private.Internet.Access": ["Private Internet Access", "colour"],
        "CDK": ["CDK Global", "initials"],
        "login.microsoftonline.com": ["Microsoft 365", "colour"],
        "www.google.com": ["Google Search", "colour"],
        "mail.google.com": ["Gmail", "colour"],
        "api.fortellis.io": ["CDK Global", "initials"],
        "www.privateinternetaccess.com": ["Private Internet Access", "colour"],
    }
    run = subprocess.run(
        ["node", "-e", script, *cases],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    found = json.loads(run.stdout)
    assert {k: found[k] for k in cases} == cases
    # Drawn as an image from a data: URL: nothing is fetched and no script can run.
    assert '<img src="data:image/svg+xml,' in found["html"]
