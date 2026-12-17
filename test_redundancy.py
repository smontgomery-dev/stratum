"""No network calls. Credentials are generated only under pytest's temp root."""

import base64
import os
import stat

import pytest
from cryptography import x509

import redundancy

DATA = {
    "nodes": "10.80.0.11,10.80.0.12,10.80.0.13",
    "vip": "10.80.0.20/24",
    "host": "hub.example.invalid",
    "networks": "192.0.2.0/24",
    "vrid": 51,
}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("nodes", "10.80.0.11,10.80.0.11,10.80.0.13"),
        ("nodes", "10.80.0.11,10.80.0.12,10.80.1.13"),
        ("vip", "10.80.0.11/24"),
        ("vip", "10.80.0.255/24"),
        ("vip", "10.80.0.1/0"),
        ("host", "hub.test;id"),
        ("host", "hub.example.net\nSTRATUM_KEY=x"),
        ("networks", "0.0.0.0/0"),
        ("vrid", 256),
    ],
)
def test_bad_plan(key, value):
    with pytest.raises(ValueError):
        redundancy.plan(**{**DATA, key: value})


def test_plan_admin_only(client):
    def login(name):
        assert (
            client.post(
                "/login", json={"username": name, "password": "only-for-testing"}
            ).status_code
            == 200
        )

    path = "/system/ha/plan"
    login("viewer")
    assert client.post(path, json=DATA).status_code == 403
    login("admin")
    assert client.post(path, json=DATA).json() == DATA
    routed = {
        "nodes": "10.10.0.1,10.20.0.1,10.30.0.1",
        "host": DATA["host"],
        "networks": DATA["networks"],
    }
    assert client.post(path, json=routed).json()["vip"] == ""
    assert client.post(path, json={**DATA, "vip": "10.80.0.12/24"}).status_code == 422
    assert client.post(path, json={**DATA, "extra": "x"}).status_code == 422


def test_routed_witness_has_no_database_or_app_credentials(tmp_path):
    folder = tmp_path / "routed"
    config = redundancy.plan(
        **{**DATA, "vip": "", "nodes": "10.10.0.1,10.20.0.1,10.30.0.1"}
    )
    redundancy.generate(folder, config)

    def read(label):
        return dict(
            line.split("=", 1)
            for line in (folder / label / ".env").read_text().splitlines()
        )

    a, b, c = map(read, "abc")
    assert a["DATABASE_URL"] == b["DATABASE_URL"]
    assert a["COMPOSE_PROFILES"] == "pair"
    assert "10.30.0.1" not in a["DATABASE_URL"]
    assert a["HA_REPLICAS"] == "1"
    assert c["COMPOSE_FILE"] == "compose.witness.yaml"
    assert (
        not {
            "STRATUM_KEY",
            "DATABASE_URL",
            "HA_SUPER",
            "HA_DATABASE",
            "HA_REPL",
            "HA_REST",
        }
        & c.keys()
    )


def test_bundle_identity_and_separation(tmp_path):
    folder = tmp_path / "ha-secrets"
    redundancy.generate(folder, redundancy.plan(**DATA))
    bundles = []
    for label in "abc":
        f = folder / label / ".env"
        if os.name == "posix":
            assert stat.S_IMODE(f.stat().st_mode) == 0o600
        data = dict(line.split("=", 1) for line in f.read_text().splitlines())
        bundles.append(data)
        leaf = x509.load_pem_x509_certificate(base64.b64decode(data["HA_CERT"]))
        ca = x509.load_pem_x509_certificate((f.parent / "cluster-ca.pem").read_bytes())
        leaf.verify_directly_issued_by(ca)
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert str(san.get_values_for_type(x509.IPAddress)[0]) == data["HA_BIND"]
    a, b, c = bundles
    assert a["STRATUM_KEY"] == b["STRATUM_KEY"] != c["STRATUM_KEY"]
    assert len({s["HA_KEY"] for s in bundles}) == 3
    assert a["DATABASE_URL"] == b["DATABASE_URL"]
    assert "sslmode=verify-full" in a["DATABASE_URL"]
    assert "target_session_attrs=read-write" in b["DATABASE_URL"]
    assert c["COMPOSE_PROFILES"] == ""
    with pytest.raises(FileExistsError):
        redundancy.generate(folder, DATA)
