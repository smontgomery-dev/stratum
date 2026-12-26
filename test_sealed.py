import pytest
from cryptography.fernet import Fernet

import sealed

SECRET = b"login failed for user Winter2026! from 192.0.2.4"


@pytest.fixture(autouse=True)
def installation(monkeypatch):
    monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())


def test_round_trip_and_nothing_readable():
    blob = sealed.seal(SECRET, sealed.target("box-1"))
    assert b"Winter2026" not in blob and len(blob) == len(SECRET) + sealed.OVERHEAD
    assert sealed.open_sealed(blob, "box-1") == SECRET
    assert sealed.seal(SECRET, sealed.target("box-1")) != blob


def test_a_chunk_belongs_to_one_connector_and_one_server(monkeypatch):
    blob = sealed.seal(SECRET, sealed.target("box-1"))
    with pytest.raises(ValueError):
        sealed.open_sealed(blob, "box-2")
    monkeypatch.setenv("STRATUM_KEY", Fernet.generate_key().decode())
    with pytest.raises(ValueError):
        sealed.open_sealed(blob, "box-1")


@pytest.mark.parametrize("at", [0, 10, 45, -1])
def test_a_changed_chunk_is_refused(at):
    blob = bytearray(sealed.seal(SECRET, sealed.target("box-1")))
    blob[at] ^= 1
    with pytest.raises(ValueError):
        sealed.open_sealed(bytes(blob), "box-1")


@pytest.mark.parametrize("blob", [b"", b"STRSEAL1", None, "text", b"x" * 200])
def test_other_data_is_refused(blob):
    with pytest.raises(ValueError):
        sealed.open_sealed(blob, "box-1")


def test_all_zero_public_key_is_refused():
    with pytest.raises(ValueError):
        sealed.open_sealed(sealed.MAGIC + bytes(80), "box-1")


@pytest.mark.parametrize(
    "target", [None, "", {}, "v1.short.box", "v2." + "A" * 43 + ".b"]
)
def test_no_target_no_seal(target):
    assert not sealed.usable(target)
    with pytest.raises(ValueError):
        sealed.seal(SECRET, target)


def test_target_is_stable_and_holds_no_private_part():
    assert sealed.target("box-1") == sealed.target("box-1")
    assert sealed.usable(sealed.target("box-1"))
    private = sealed._private().private_bytes_raw()
    assert sealed._parse(sealed.target("box-1"))[0] != private
