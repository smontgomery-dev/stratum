"""The platform registry is the single source of truth. Copies elsewhere must match it."""

from pathlib import Path

import config_reader
import discovery_scans
import drivers
import offboard
import platforms
import site_jobs
import wizard_reference

ROOT = Path(__file__).parent


def test_every_driver_is_registered():
    assert set(drivers.DRIVERS) == set(platforms.REGISTRY)
    for p in platforms.REGISTRY.values():
        assert p.role in (
            "switch",
            "controller",
            "member",
            "firewall",
            "ups",
            "host",
        ) and p.capabilities <= set(platforms.CAPABILITIES), p.id
        assert p.label and p.api, p.id


def test_connector_copies_match_registry():
    # Connector modules cannot import the registry (fixed over-the-air module set).
    backups = {
        p.id: p.release
        for p in platforms.REGISTRY.values()
        if p.has(platforms.BACKUP) and p.release
    }
    # Release patterns live only in config_reader.RELEASES; the registry reads them.
    assert config_reader.RELEASES == backups
    assert set(config_reader.CLI) == {
        p
        for p, spec in platforms.REGISTRY.items()
        if spec.has(platforms.BACKUP) and spec.config == "cli"
    }
    assert site_jobs.SCAN_PORTS == {
        p: platforms.get(p).port for p in platforms.with_capability(platforms.SCAN)
    }
    assert set(platforms.CONTROLLERS) == {
        "c9800",
        "unifi",
        "aos8",
        "meraki",
        "fortiap",
    }  # drivers.observe keeps this tuple
    for module in (drivers, config_reader):
        assert "import platforms" not in Path(module.__file__).read_text(
            encoding="utf-8"
        )


def test_shared_lists_come_from_registry():
    assert discovery_scans.PLATFORMS == platforms.with_capability(platforms.SCAN)
    assert offboard.PLATFORMS == platforms.ENROLLABLE
    assert wizard_reference.NAMES is platforms.NAMES
    assert set(wizard_reference.LOOPBACK) <= set(
        platforms.with_capability(platforms.REFERENCE)
    )


def test_generated_files_are_current():
    assert (ROOT / "platforms.js").read_text(encoding="utf-8") == platforms.js()
    doc = (ROOT / "docs" / "drivers.md").read_text(encoding="utf-8")
    start = doc.index(platforms.MATRIX_START) + len(platforms.MATRIX_START) + 1
    assert doc[start : doc.index(platforms.MATRIX_END)] == platforms.matrix()


def test_wizard_eligibility():
    import workflows

    assert workflows.eligible("wireless", "unifi") and workflows.eligible(
        "wireless", "c9800"
    )
    assert not workflows.eligible("wireless", "aos8") and not workflows.eligible(
        "vlan", "aos8"
    )
    assert workflows.eligible("acl", "unifi-device") and not workflows.eligible(
        "acl", "unifi"
    )
    assert all(
        workflows.eligible("acl", p)
        for p in platforms.SWITCHES
        if platforms.has(p, platforms.ACL_PLAN)
    )
    # Switches polled over SNMP have no ACL dialect.
    assert not workflows.eligible("acl", "snmp") and workflows.eligible("vlan", "snmp")
    assert workflows.eligible("restart", "c9800")
