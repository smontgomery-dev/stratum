"""Software lifecycle milestones for the release trains Stratum polls.

Each entry is copied from the vendor's own bulletin, linked in ``source``. Review
the table when a vendor publishes a new end-of-life notice and update ``REVIEWED``.
A train that is not listed is "unknown": no lifecycle finding is raised for it,
except that a train older than every listed train of the same platform is flagged
for review, because vendors retire trains in order.

Milestones (ISO dates, UTC):
- ``maintenance``: last date for bug-fix (maintenance) releases.
- ``security``: last date for security fixes. After it, new vulnerabilities stay open.
- ``support``: last date the vendor's support organization takes cases.
"""

import datetime
import re

REVIEWED = "2026-12-16"

CISCO_NXOS_93 = "https://www.cisco.com/c/en/us/products/collateral/switches/nexus-9000-series-switches/nexus-3000-9000-releases-9-3x-eol.html"
CISCO_XE_179 = "https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-17/ios-xe-17-9-x-eol.html"
CISCO_XE_1712 = "https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-17/ios-xe-17-12-x-eol.html"
JUNIPER = "https://www.juniper.net/support/eol/junos.html"
ARISTA_430 = "https://www.arista.com/en/support/advisories-notices/end-of-support/23728-end-of-software-support-for-eos-4-30"

# (platforms, train, maintenance, security, support, source)
TRAINS = [
    (
        ("nxos",),
        "9.3",
        "2024-01-10",
        "2025-04-10",
        "2025-10-31",
        CISCO_NXOS_93,
    ),
    (
        ("iosxe", "c9800"),
        "17.9",
        "2025-03-30",
        "2026-09-30",
        "2027-03-31",
        CISCO_XE_179,
    ),
    (
        ("iosxe", "c9800"),
        "17.12",
        "2026-03-30",
        "2027-09-30",
        "2028-03-31",
        CISCO_XE_1712,
    ),
    # Juniper publishes End of Engineering (bug fixes) and End of Support.
    (("junos",), "21.2", "2024-06-29", "2024-12-29", "2024-12-29", JUNIPER),
    (("junos",), "21.4", "2024-12-20", "2025-06-20", "2025-06-20", JUNIPER),
    (("junos",), "22.2", "2025-06-23", "2025-12-23", "2025-12-23", JUNIPER),
    (("junos",), "22.4", "2025-12-22", "2026-06-22", "2026-06-22", JUNIPER),
    (("junos",), "23.2", "2028-06-23", "2028-12-23", "2028-12-23", JUNIPER),
    (("junos",), "23.4", "2028-12-26", "2029-06-26", "2029-06-26", JUNIPER),
    (("junos",), "24.2", "2029-07-19", "2030-01-19", "2030-01-19", JUNIPER),
    (("junos",), "24.4", "2029-12-29", "2030-06-29", "2030-06-29", JUNIPER),
    # Arista: 36 months from first release, one End of Software Support date.
    (("eos",), "4.30", "2026-04-14", "2026-04-14", "2026-04-14", ARISTA_430),
]

NUMBERS = re.compile(r"(\d+)\.(\d+)")


def train(platform, release):
    """The major.minor train of a release string, as a tuple, or None."""
    if not release:
        return None
    m = NUMBERS.search(str(release))
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def _day(value):
    return datetime.date.fromisoformat(value)


def status(platform, release, today=None):
    """Lifecycle of a running release.

    Returns None when nothing is known, otherwise a dict with ``state`` one of
    ``supported``, ``ending`` (security support ends within 180 days),
    ``maintenance_ended``, ``security_ended``, ``older`` (older than every listed
    train), plus the train, milestones and source.
    """
    today = today or datetime.datetime.now(datetime.UTC).date()
    running = train(platform, release)
    if running is None:
        return None
    rows = [r for r in TRAINS if platform in r[0]]
    if not rows:
        return None
    for platforms, name, maintenance, security, support, source in rows:
        if train(platform, name) != running:
            continue
        info = {
            "train": name,
            "maintenance": maintenance,
            "security": security,
            "support": support,
            "source": source,
            "reviewed": REVIEWED,
        }
        if today > _day(security):
            state = "security_ended"
        elif today > _day(maintenance):
            state = "maintenance_ended"
        elif (_day(security) - today).days <= 180:
            state = "ending"
        else:
            state = "supported"
        return dict(info, state=state)
    oldest = min(rows, key=lambda r: train(platform, r[1]))
    if running < train(platform, oldest[1]):
        return {
            "train": f"{running[0]}.{running[1]}",
            "state": "older",
            "oldest_listed": oldest[1],
            "source": oldest[5],
            "reviewed": REVIEWED,
        }
    return None
