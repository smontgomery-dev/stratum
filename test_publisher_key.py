"""Making the owner's publisher key, against a made-up Windows key storage."""

import base64
import ctypes
import sys
import types
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

import connector_keys
import outer_build

sys.path.insert(0, str(Path(__file__).resolve().parent / "windows"))
import publisher_key

GOOD = "a long enough passphrase"


class Storage:
    """Like Windows: a key with a password cannot be opened without a window."""

    c = ctypes

    def __init__(self):
        self.lib, self.key, self.asks = self, None, True

    def NCryptOpenKey(self, provider, handle, name, spec, flags):
        if self.key is None:
            return publisher_key.NO_KEY - 2**32
        if flags and self.asks:
            return publisher_key.MUST_ASK - 2**32
        return 0

    def NCryptCreatePersistedKey(self, *_):
        return 0

    NCryptSetProperty = NCryptCreatePersistedKey

    def NCryptFinalizeKey(self, *_):
        self.key = ec.generate_private_key(ec.SECP256R1())
        return 0

    def NCryptSignHash(self, key, padding, digest, length, out, room, size, flags):
        how = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        r, s = utils.decode_dss_signature(self.key.sign(digest, how))
        out.raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        size._obj.value = 64
        return 0

    def provider(self, name):
        return 1

    def free(self, handle):
        pass

    def export(self, key, kind):
        return None

    def public(self, key):
        return self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )


@pytest.fixture
def storage(monkeypatch):
    made = Storage()
    monkeypatch.setattr(connector_keys, "_Ncrypt", lambda: made)

    def apart(command, data=b""):
        if command == "state":
            out = publisher_key.state(made).encode()
        else:
            out = base64.b64encode(publisher_key._sign_here(data))
        return types.SimpleNamespace(stdout=out, returncode=0)

    monkeypatch.setattr(publisher_key, "_apart", apart)
    return made


@pytest.mark.parametrize("earlier", [False, True])
def test_both_keys_are_made(storage, monkeypatch, tmp_path, earlier):
    if earlier:  # a try that stopped halfway left its key
        storage.NCryptFinalizeKey()
    before, published = storage.key, []
    typed = iter(["short", GOOD, GOOD + "?", GOOD, GOOD])
    monkeypatch.setattr("getpass.getpass", lambda _: next(typed))
    monkeypatch.setattr(outer_build, "set_publishers", published.extend)
    monkeypatch.setattr(outer_build.outer_update, "PUBLISHERS", ())
    outer_build.make_keys(tmp_path / "spare.pem")
    assert published[0] == base64.b64encode(storage.public(None)).decode()
    assert len(set(published)) == 2 and (tmp_path / "spare.pem").is_file()
    assert storage.key is before or not earlier


def test_a_key_that_windows_uses_without_asking_is_refused(storage):
    storage.asks = False
    with pytest.raises(SystemExit, match="does not ask"):
        publisher_key.create()
    with pytest.raises(SystemExit, match="not usable: signs"):
        publisher_key.create()
