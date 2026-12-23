"""The Windows updater's decisions, against a made-up computer.

What touches Windows itself is checked by windows/verify_install.py.
"""

import os
import sys
import time
from pathlib import Path

import pytest

import outer_version
from test_outer_update import FIRST, NEW, OLD, signer, staged  # noqa: F401 - fixture

sys.path.insert(0, str(Path(__file__).resolve().parent / "windows"))
import installer_names
import site_updater


class PowerCut(Exception):
    pass


class Computer:
    """Installs what it is told, and counts every step so a test can cut the power."""

    def __init__(self, tmp_path, key):
        self.installed, self.time = OLD, time.time()
        self.key = tmp_path / "release.pub"
        self.key.write_text(key)
        self.works = {OLD, NEW}
        self.roles = {"connector"}
        self.hub = True
        self.codes, self.installs, self.launched = [], [], 0
        self.word_at = self.time
        self.on = True
        self.cut = None

    # Time
    def clock(self):
        return self.time

    def sleep(self, seconds):
        self.step()
        self.time += seconds

    def step(self):
        if self.cut is not None:
            self.cut -= 1
            if self.cut < 0:
                self.cut = None
                raise PowerCut

    # Host
    def version(self):
        return self.installed

    running_version = version

    def wants(self):
        return "connector.msi"

    def allowed(self):
        return self.on

    def server_keys(self):
        return (self.key,)

    def keep(self, work):
        (work / "previous.msi").write_bytes(b"old")
        return work / "previous.msi"

    def install(self, path, back=False):
        self.step()
        self.installs.append(Path(path).name)
        code = self.codes.pop(0) if self.codes else 0
        if code == 0:
            self.installed = OLD if back else NEW
        self.time += 60
        self.step()
        return code

    def start(self):
        pass

    def healthy(self, role, since):
        up = role in self.roles and self.hub and self.installed in self.works
        return up and self.time >= since

    def launch(self):
        self.launched += 1

    def running(self):
        return False


@pytest.fixture
def pc(signer, tmp_path):  # noqa: F811 - the fixture
    computer = Computer(tmp_path, signer.server_key)
    folder = tmp_path / "Updater"
    folder.mkdir()
    source = tmp_path / "Site" / "updates" / "outer"
    computer.folder, computer.source = folder, source
    computer.watch = site_updater.Watch(folder, [source], computer, computer.clock)
    computer.job = site_updater.Installation(
        folder, computer, computer.clock, computer.sleep, computer.clock
    )
    staged(source, signer.offer())
    return computer


def test_a_good_update_is_installed_once(pc):
    assert pc.watch.step() and pc.launched == 1
    assert pc.watch.status()["state"] == "installing"
    pc.job.run()
    assert pc.installed == NEW and pc.installs == ["connector.msi"]
    said = pc.watch.status()
    assert (said["state"], said["problem"], said["rejected"]) == ("idle", None, [])
    assert not pc.watch.step()


def test_a_version_that_does_not_connect_goes_back(pc, signer):  # noqa: F811
    pc.works = {OLD}
    assert pc.watch.step()
    pc.job.run()
    assert pc.installed == OLD and pc.installs == ["connector.msi", "previous.msi"]
    said = pc.watch.status()
    assert said["rejected"] == [NEW] and "10 minutes" in said["problem"]
    # Not again by itself, whatever is offered, until an administrator retries.
    staged(pc.source, signer.offer(issued=2000))
    assert not pc.watch.step()
    staged(pc.source, {**signer.offer(), "retry": True})
    assert not pc.watch.step(), "an old offer with an added retry"
    pc.works = {OLD, NEW}
    staged(pc.source, {**signer.offer(issued=3000), "retry": True})
    assert pc.watch.step()
    pc.job.run()
    assert pc.installed == NEW and pc.watch.status()["rejected"] == []


def test_an_outage_does_not_count_against_the_version(pc, signer):  # noqa: F811
    assert pc.watch.step()
    pc.hub = False
    pc.job.run()
    said = pc.watch.status()
    assert pc.installed == OLD and said["rejected"] == []
    assert "could not be reached" in said["problem"]
    pc.hub = True
    staged(pc.source, signer.offer(issued=2000))
    assert not pc.watch.step()  # not at once
    pc.time += site_updater.RETRY_SECONDS
    os.utime(pc.source / "offer.json", (pc.time, pc.time))  # offered again since
    assert pc.watch.step()
    pc.job.run()
    assert pc.installed == NEW


def test_a_failed_installation_leaves_the_old_version(pc):
    pc.codes = [1603]
    assert pc.watch.step()
    pc.job.run()
    said = pc.watch.status()
    assert pc.installed == OLD and said["rejected"] == [NEW]
    assert "1603" in said["problem"]


def test_another_installation_is_waited_for(pc):
    pc.codes = [site_updater.BUSY] * 5
    assert pc.watch.step()
    pc.job.run()
    assert pc.installed == NEW
    assert pc.installs == ["connector.msi"] * 6


@pytest.mark.parametrize("works", [True, False])
def test_the_power_may_go_at_any_step(pc, works):
    if not works:
        pc.works = {OLD}
    assert pc.watch.step()
    start = (pc.folder / "journal.json").read_text()
    state = (pc.folder / "state.json").read_text()
    for cut in range(60):
        (pc.folder / "journal.json").write_text(start)
        (pc.folder / "state.json").write_text(state)
        pc.installed, pc.cut = OLD, cut
        try:
            pc.job.run()
        except PowerCut:
            pc.time += 86400 * (cut % 2)  # the computer was off for a while
            assert pc.watch.step() is False and pc.launched >= 2
            pc.job.run()
        pc.cut = None
        assert pc.installed == (NEW if works else OLD), cut
        assert pc.watch.status()["rejected"] == ([] if works else [NEW]), cut


def test_nothing_unsigned_is_installed(pc, signer, tmp_path):  # noqa: F811
    from cryptography.hazmat.primitives.asymmetric import ec

    stranger = ec.generate_private_key(ec.SECP256R1())
    staged(pc.source, signer.offer(owner=stranger))
    assert not pc.watch.step()
    assert "publisher" in pc.watch.status()["problem"]
    # The connector swaps its own copy of the server's key: this one is kept.
    pc.key.write_text("AAAA")
    staged(pc.source, signer.offer(issued=2000))
    assert pc.watch.step()


def test_an_agent_that_never_worked_is_not_replaced(pc):
    pc.roles = set()
    assert not pc.watch.step() and pc.watch.status()["problem"] is None
    pc.time += site_updater.PATIENCE + 1
    assert not pc.watch.step()
    assert "not working yet" in pc.watch.status()["problem"]
    # The connector took new work since: this offer is not acted on any more.
    pc.roles = {"connector"}
    assert not pc.watch.step()


def test_a_short_restart_does_not_lose_the_offer(pc):
    pc.roles = set()
    assert not pc.watch.step()
    pc.roles = {"connector"}
    pc.time += 30
    assert pc.watch.step()


def test_an_offer_from_long_ago_is_not_taken(pc):
    pc.time += 86400
    assert not pc.watch.step()
    assert pc.watch.status()["problem"] is None


def test_updates_can_be_turned_off_here(pc):
    pc.on = False
    assert not pc.watch.step()
    assert pc.watch.status()["state"] == "off"


def test_windows_versions_go_up_with_stratum_versions():
    def number(version):
        return tuple(int(p) for p in installer_names.msi_version(version).split("."))

    order = ["2026.12.9.30", "2026.12.23.22", "2026.12.24.1", "2027.1.1.0"]
    assert [number(v) for v in order] == sorted(number(v) for v in order)
    assert installer_names.msi_version("2026.12.23.22") == "26.12.23022"
    assert number(outer_version.WINDOWS) > (0, 10, 1)


def test_the_shown_version_comes_from_the_signed_release(tmp_path):
    sha = "a" * 64
    (tmp_path / "releases" / sha).mkdir(parents=True)
    (tmp_path / "current.json").write_text(f'{{"version": "{sha}"}}')
    manifest = tmp_path / "releases" / sha / "manifest.json"
    manifest.write_text('{"label": "2026.12.23.22"}')
    assert site_updater.code_version(tmp_path) == "2026.12.23.22"
    manifest.write_text('{"label": "Run me & <b>"}')
    assert site_updater.code_version(tmp_path) is None
    (tmp_path / "current.json").write_text('{"version": "../../x"}')
    assert site_updater.code_version(tmp_path) is None
