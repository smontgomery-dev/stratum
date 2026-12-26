"""The outer installs of this checkout are signed for exactly these files."""

import base64
import re
import runpy

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

import connector_release
import connector_runtime
import outer_build
import outer_update
import site_install


@pytest.mark.skipif(not outer_update.PUBLISHERS, reason="no publisher key yet")
@pytest.mark.parametrize("kind", outer_update.FILES)
def test_the_shipped_install_is_signed_and_current(kind):
    """Fails when a file of the outer install changed: raise its version in
    outer_version.py, then build and sign it (outer_build.py says how)."""
    assert outer_build.problems(kind) == []


def test_every_file_a_release_does_not_replace_is_watched():
    replaced = {
        f"{m}.py"
        for m in connector_runtime.MODULES
        + connector_runtime.EXTRA
        + connector_release.ADDED
    }
    watched = {*outer_build.inputs("docker"), *outer_build.inputs("native")}
    unwatched = set(site_install.BUNDLE) - replaced - watched
    # The names and versions the .lock file was made from.
    assert unwatched == {"requirements-connector.txt"}


def test_the_image_is_pinned():
    text = (outer_build.ROOT / "Dockerfile.connector").read_text()
    assert outer_build.BASE.search(text) and "--require-hashes" in text
    lock = (outer_build.ROOT / "requirements-connector.lock").read_text()
    wanted = (outer_build.ROOT / "requirements-connector.txt").read_text().split()
    for line in wanted:
        assert re.search(rf"^{re.escape(line)} ", lock, re.MULTILINE), line


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    for name in {*outer_build.inputs("docker"), *outer_build.inputs("native")}:
        (tmp_path / name).write_bytes((outer_build.ROOT / name).read_bytes())
    monkeypatch.setattr(outer_build, "ROOT", tmp_path)
    key = ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(outer_update, "PUBLISHERS", (public(key),))
    outer_build.build_package("docker")
    return tmp_path, lambda data: key.sign(data, ec.ECDSA(hashes.SHA256()))


def public(key):
    from cryptography.hazmat.primitives import serialization

    return base64.b64encode(
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode()


def test_a_change_needs_a_new_signature(checkout, monkeypatch):
    root, signer = checkout
    assert "not signed" in outer_build.problems("docker")[0]
    outer_build.sign("docker", signer)
    assert outer_build.problems("docker") == []

    script = root / "site-update.sh"
    script.write_bytes(script.read_bytes().replace(b"\n", b"\r\n"))
    assert outer_build.problems("docker") == []  # a Windows checkout
    script.write_bytes(script.read_bytes() + b"# changed\n")
    assert "site-update.sh" in outer_build.problems("docker")[0]
    with pytest.raises(SystemExit, match="Build docker again"):
        outer_build.sign("docker", signer)

    outer_build.build_package("docker")
    other = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(outer_update.Refused):
        outer_build.sign("docker", lambda d: other.sign(d, ec.ECDSA(hashes.SHA256())))
    outer_build.sign("docker", signer)
    (root / "stratum-outer-docker.tar.gz").write_bytes(b"swapped")
    assert "not the signed file" in outer_build.problems("docker")[0]


def test_the_keys_go_into_the_source(checkout, tmp_path, monkeypatch):
    root, _ = checkout
    first = public(ec.generate_private_key(ec.SECP256R1()))
    second = outer_build.make_spare(tmp_path / "spare.pem", "a long enough phrase")
    outer_build.set_publishers([first, second])
    made = runpy.run_path(str(root / "outer_update.py"), run_name="made")
    assert made["PUBLISHERS"] == (first, second)

    monkeypatch.setattr("getpass.getpass", lambda _: "a long enough phrase")
    sign = outer_build.spare_signer(tmp_path / "spare.pem")
    monkeypatch.setattr(outer_update, "PUBLISHERS", (first, second))
    outer_build.build_package("docker")
    outer_build.sign("docker", sign)
    assert outer_build.problems("docker") == []
    with pytest.raises(FileExistsError):
        outer_build.make_spare(tmp_path / "spare.pem", "a long enough phrase")
