"""Lifecycle milestones: software release trains, and hardware models (``HARDWARE``).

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


# --------------------------------------------------------------------- hardware
#
# Only dates a vendor publishes itself, on the linked page. Resellers' tables are not a
# source. A model that is not listed is unknown, never "supported": the vendor may have
# no notice, or publish it behind a login (Fortinet), and an administrator adds the date
# under Administration > Lifecycle. Patterns must not catch a successor with a similar
# name: C93180YC-FX is not C93180YC-FX3, C9364C is not C9364C-GX.

HARDWARE_REVIEWED = "2026-12-22"

_CISCO = "https://www.cisco.com/c/en/us/products/collateral/switches/"
_N9K = _CISCO + "nexus-9000-series-switches/"
_WLC = "https://www.cisco.com/c/en/us/products/collateral/wireless/catalyst-9800-series-wireless-controllers/"
_ASA = "https://www.cisco.com/c/en/us/products/collateral/security/asa-5500-series-next-generation-firewalls/eos-eol-notice-c51-744797.html"
_ASA_08 = "https://www.cisco.com/site/us/en/products/collateral/firewalls/asa-5500-series-next-generation-firewalls/eos-eol-notice-c51-744798.html"
_MERAKI = "https://documentation.meraki.com/Platform_Management/Product_Information/End-of-Life_Notices/Meraki_End-of-Life_%28EOL%29_Products_and_Dates"
_ARISTA = "https://www.arista.com/en/support/advisories-notices/end-of-sale/"
_ARUBA_3810 = (
    "https://asp-documents.arubanetworks.com/portals/0/el/EOS_Notice_3810-Switches.pdf"
)
_PALO = "https://www.paloaltonetworks.com/services/support/end-of-life-announcements/hardware-end-of-life-dates"

_END = r"(?![A-Z0-9])"  # the model name ends here; a -suffix may follow
_ONLY = r"(?![-A-Z0-9])"  # nothing may follow

# (name, pattern on the upper-case model, end of sale, end of security fixes when the
# vendor states another date than the end of support, end of support, source)
HARDWARE: list[tuple[str, str, str | None, str | None, str, str]] = [
    (
        "Catalyst 2960-X",
        r"^(?:WS-)?C2960R?X-(?!24PSQ)",
        "2022-10-31",
        None,
        "2027-10-31",
        _CISCO + "catalyst-2960-x-series-switches/eos-eol-notice-c51-744432.html",
    ),
    (
        "Catalyst 2960-XR",
        r"^(?:WS-)?C2960XR-",
        "2022-10-31",
        None,
        "2027-10-31",
        _CISCO + "catalyst-2960-xr-series-switches/eos-eol-notice-c51-744422.html",
    ),
    (
        "Catalyst 3560-X and 3750-X",
        r"^(?:WS-)?C3[57][65]0X-",
        "2016-10-30",
        None,
        "2021-10-31",
        _CISCO + "catalyst-3560-x-series-switches/eos-eol-notice-c51-736139.html",
    ),
    (
        "Catalyst 3650",
        r"^(?:WS-)?C3650-",
        "2021-10-31",
        None,
        "2026-10-31",
        _CISCO + "catalyst-3650-series-switches/eos-eol-notice-c51-744426.html",
    ),
    (
        "Catalyst 3850 fiber",
        r"^(?:WS-)?C3850-(?:12S|24S|12XS|16XS|24XS|32XS|48XS)" + _END,
        "2022-04-30",
        None,
        "2027-04-30",
        _CISCO + "catalyst-3850-series-switches/eos-eol-notice-c51-2438804.html",
    ),
    (
        "Catalyst 3850 copper",
        r"^(?:WS-)?C3850R?-(?:24[PTU]|48[FPTUW]|24XU|12X48U)",
        "2020-10-30",
        None,
        "2025-10-31",
        _CISCO + "catalyst-3850-series-switches/eos-eol-notice-c51-743072.html",
    ),
    (
        "Catalyst 9500-12Q, 24Q and 40X",
        r"^C9500-(?:12Q|24Q|40X)" + _END,
        "2024-04-30",
        None,
        "2029-04-30",
        _CISCO + "catalyst-9500-series-switches/c9500-12q-c9500-24q-c9500-40x-eol.html",
    ),
    (
        "Catalyst 9500-16X",
        r"^C9500-16X" + _END,
        "2026-04-30",
        None,
        "2031-04-30",
        _CISCO
        + "catalyst-9500-series-switches/c9500-16x-switch-nm-c9500-nm-8x-nm-2q-eol.html",
    ),
    (
        "Nexus 93180YC-EX and 93108TC-EX",
        r"\bC(?:93180YC|93108TC)-EX" + _END,
        "2022-08-09",
        "2025-08-08",
        "2027-08-31",
        _N9K + "n9k-c93180yc-c93108tc-ex-eol.html",
    ),
    (
        "Nexus 93180YC-FX and 93108TC-FX",
        r"\bC(?:93180YC|93108TC)-FX" + _END,
        "2024-07-31",
        None,
        "2029-07-31",
        _N9K + "nexus-c93180yc-fx-c93108tc-fx-fixed-switches-eol.html",
    ),
    (
        "Nexus 93180LC-EX",
        r"\bC93180LC-EX" + _END,
        "2020-08-30",
        None,
        "2025-08-31",
        _N9K + "eos-eol-notice-c51-742775.html",
    ),
    (
        "Nexus 9332C and 9364C",
        r"\bC(?:9332C|9364C)" + _ONLY,
        "2024-01-30",
        None,
        "2029-01-31",
        _N9K + "nexus-9332c-9364c-fixed-spine-switch-eol.html",
    ),
    (
        "Nexus 92348GC-X",
        r"\bC92348GC-X" + _END,
        "2025-09-01",
        None,
        "2030-08-31",
        _N9K + "nexus-n9k-c92348gc-x-fixed-switch-eol.html",
    ),
    (
        "Nexus 9372PX-E and 9372TX-E",
        r"\bC9372[PT]X-E" + _END,
        "2018-10-30",
        None,
        "2023-10-31",
        _N9K + "eos-eol-notice-c51-740713.html",
    ),
    (
        "Nexus 9372PX and 9372TX",
        r"\bC9372[PT]X" + _ONLY,
        "2018-02-03",
        None,
        "2023-02-28",
        _N9K + "eos-eol-notice-c51-739451.html",
    ),
    (
        "Catalyst 9800-40 and 9800-80",
        r"^C9800-[48]0" + _END,
        "2025-12-31",
        None,
        "2030-12-31",
        _WLC + "catalyst-c9800-wireless-lan-controller-eol.html",
    ),
    (
        "Catalyst 9800-L",
        r"^C9800-L" + _END,
        "2027-06-30",
        None,
        "2032-06-30",
        _WLC + "catalyst-9800-l-wireless-controller-eol.pdf",
    ),
    (
        "ASA 5506-X",
        r"^ASA ?5506",
        "2021-08-02",
        None,
        "2026-08-31",
        _ASA,
    ),
    (
        "ASA 5508-X and 5516-X",
        r"^ASA ?55(?:08|16)",
        "2021-08-02",
        None,
        "2026-08-31",
        _ASA_08,
    ),
    # Arista ends software fixes and TAC support on different days.
    (
        "Arista 7050TX",
        r"^(?:DCS-)?7050TX(?:-48|-64|-72Q|2-128)" + _END,
        "2022-06-13",
        "2025-03-20",
        "2025-06-13",
        _ARISTA + "13430-end-of-sale-7050tx-copper-switches",
    ),
    (
        "Arista 7050SX and 7050QX2",
        r"^(?:DCS-)?7050(?:SX-64|SX2-72Q|SX2-128|QX2-32S)" + _END,
        "2022-03-20",
        None,
        "2025-03-20",
        _ARISTA + "13079-end-of-sale-7050sx-fiber-switches",
    ),
    (
        "Arista 7050QX-32S",
        r"^(?:DCS-)?7050QX-32S" + _END,
        "2022-12-13",
        "2025-03-20",
        "2025-12-13",
        _ARISTA + "13429-end-of-sale-7050qx-32s",
    ),
    (
        "Arista 7280QRA-C36S",
        r"^(?:DCS-)?7280QRA-C36SM?" + _END,
        "2021-09-03",
        "2026-12-20",
        "2026-12-30",
        _ARISTA + "12908-end-of-sale-7280qra-c36s",
    ),
    (
        "Aruba 3810M",
        r"\b(?:ARUBA ?)?3810M" + _END + r"|\bJL(?:07[1-6]|428|429|430)A\b",
        "2023-06-30",
        None,
        "2028-06-30",
        _ARUBA_3810,
    ),
]

# Meraki and Palo Alto Networks keep one table each: (models, end of sale, end of support).
# The end of sale is left out where it differs within a line.
for _names, _sale, _support in (
    ("MS210 MS225", "2026-04-30", "2031-04-30"),
    ("MS250", "2025-08-08", "2030-08-08"),
    ("MS350 MS355", None, "2030-08-08"),
    ("MS120", None, "2030-03-28"),
    ("MS125", "2025-03-28", "2030-03-28"),
    ("MS410", "2024-09-28", "2029-09-28"),
    ("MS425", "2024-06-24", "2029-09-28"),
    ("MS390-48UX2", "2025-02-13", "2032-04-04"),
    ("MS390", "2025-03-08", "2032-03-28"),
    ("MS450-12", "2026-10-29", "2031-10-31"),
    ("MS220-8 MS220-8P", "2018-09-21", "2025-09-21"),
    ("MS220", "2017-07-29", "2024-07-29"),
    ("MS320", "2017-03-31", "2024-03-31"),
    ("MS420", "2016-10-31", "2023-10-31"),
    ("MS22 MS22P MS42 MS42P", "2014-04-26", "2021-04-26"),
    ("MR36 MR36H MR44 MR46 MR46E", "2026-12-31", "2031-12-31"),
    ("MR56", "2025-08-07", "2030-08-07"),
    ("MR70", "2024-02-19", "2029-02-19"),
    ("MR20", "2023-06-01", "2028-06-13"),
    ("MR30H", "2022-05-31", "2027-07-26"),
    ("MR55", "2022-04-07", "2027-08-01"),
    ("MR42", "2022-07-14", "2026-07-21"),
    ("MR42E", "2022-04-22", "2026-07-21"),
    ("MR52 MR53E", "2022-04-07", "2026-07-21"),
    ("MR45 MR74", "2021-07-21", "2026-07-21"),
    ("MR33 MR53 MR84", "2021-05-07", "2026-07-21"),
    ("MR32", "2017-04-30", "2024-07-31"),
    ("MR72", "2017-04-30", "2024-04-30"),
    ("MR66", "2017-06-09", "2024-06-09"),
    ("MR62", "2017-11-15", "2024-11-15"),
    ("MR18", "2017-02-13", "2024-03-31"),
    ("MR34", "2016-10-31", "2023-10-31"),
    ("MR26", "2016-05-09", "2023-05-09"),
    ("MX67C MX68CW", "2026-11-27", "2031-11-30"),
    ("MX64 MX64W", "2022-07-26", "2027-07-26"),
    ("MX100", "2022-02-01", "2027-02-01"),
    ("MX84", "2021-10-31", "2026-10-31"),
    ("MX65 MX65W", "2019-05-28", "2026-05-28"),
    ("MX400 MX600", "2018-05-20", "2025-05-20"),
    ("MX80", "2016-08-30", "2023-08-30"),
    ("MX60 MX60W", "2015-10-24", "2022-10-24"),
    ("Z3", "2024-09-04", "2029-09-04"),
    ("Z3C", None, "2029-02-11"),
    ("Z1", "2018-07-27", "2025-07-27"),
    ("MG51 MG51E", "2025-11-28", "2030-05-30"),
    ("MG21 MG21E", None, "2029-09-18"),
):
    HARDWARE.append(
        (
            "Meraki " + _names.replace(" ", ", "),
            f"^(?:{_names.replace(' ', '|')})" + _END,
            _sale,
            None,
            _support,
            _MERAKI,
        )
    )
for _names, _sale, _support in (
    ("PA-410 PA-415", "2027-03-22", "2032-03-21"),
    ("PA-440 PA-445 PA-450 PA-455 PA-460", "2027-03-22", "2032-03-21"),
    ("PA-5450", "2026-11-22", "2031-11-21"),
    ("PA-220R", "2025-01-31", "2030-01-31"),
    ("PA-820 PA-850", "2024-08-31", "2029-08-31"),
    ("PA-3220 PA-3250 PA-3260", "2023-08-31", "2028-08-31"),
    ("PA-5220 PA-5250 PA-5260 PA-5280", "2023-08-31", "2028-08-31"),
    ("PA-220", "2023-01-31", "2028-01-31"),
    ("PA-3020 PA-3050 PA-3060", "2019-10-31", "2024-10-31"),
    ("PA-5020 PA-5050 PA-5060", "2019-01-31", "2024-01-31"),
    ("PA-200 PA-500", "2018-10-31", "2023-10-31"),
):
    HARDWARE.append(
        (
            "Palo Alto Networks " + _names.replace(" ", ", "),
            f"^(?:{_names.replace(' ', '|')})" + _ONLY,
            _sale,
            None,
            _support,
            _PALO,
        )
    )

_MODELS = [(re.compile(row[1]), row) for row in HARDWARE]
ENDING = 365  # days before the end of support when a replacement should be planned


def hardware(model):
    """The vendor's dates for a model as a device reports it, or None when not listed."""
    text = " ".join(str(model or "").upper().split())
    if not text:
        return None
    for pattern, (name, _, sale, security, support, source) in _MODELS:
        if pattern.search(text):
            return {
                "name": name,
                "sale": sale,
                "security": security,
                "support": support,
                "source": source,
            }
    return None


def hardware_state(dates, today):
    """``ended``, ``security_ended``, ``ending`` (within a year), ``supported`` or None."""
    if not dates or not (dates.get("support") or dates.get("security")):
        return None
    support, security = dates.get("support"), dates.get("security")
    if support and today > _day(support):
        return "ended"
    if security and today > _day(security):
        return "security_ended"
    if (_day(support or security) - today).days <= ENDING:
        return "ending"
    return "supported"
